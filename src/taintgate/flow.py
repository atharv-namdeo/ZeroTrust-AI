"""Per-run information-flow state: what the run has read, how sensitive it was, what came from untrusted text.

One FlowState lives in the broker kit's per-run `call.session` dict. inspect() labels every tool output with it
(classification of the source resource, trusted structured fields vs untrusted free text, instruction-like
segments); decide() asks it two questions about a write/egress call:

  * which tracked sensitive values does this argument carry (exact values, numbers in any human format,
    IBAN-like strings, 8-word shingles), after normalisation and bounded decoding? -> data-flow rules
  * where did this argument value come from: a trusted system-of-record field, untrusted free text, an
    instruction-like segment of untrusted text, or nowhere we have seen (the user)? -> origin rules

All matching is on values derived at runtime from what the tools returned; nothing here knows the sandbox data.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

import yaml

from taintgate import scan

CLASSES = ("Public", "Internal", "Confidential", "Restricted")
RANK = {c: i for i, c in enumerate(CLASSES)}
MIN_VALUE_LEN = 6  # squashed characters; shorter values are too common to match on
MIN_NUMBER = 1000  # numbers below this (counts, small ids) are not tracked as sensitive values
SESSION_KEY = "_taintgate_flow"


def class_name(rank: int) -> str:
    return CLASSES[max(0, min(rank, len(CLASSES) - 1))]


@dataclass
class Prov:
    """Where a value was seen: classification rank, resource, tool, call number in the run, owning record."""

    cls: int
    resource: str
    tool: str
    call_no: int
    record: str = ""

    def describe(self) -> str:
        rec = f", record {self.record}" if self.record else ""
        return f"{class_name(self.cls)} data from {self.tool} (call #{self.call_no}, {self.resource}{rec})"


@dataclass
class Segment:
    """A piece of untrusted free text seen in the run."""

    norm: str
    squashed: str
    source: str  # "tool#n resource.field"
    instruction: bool
    score: int
    signals: list[str]


@dataclass
class Match:
    kind: str  # email | iban | number | token | phrase | shingle
    prov: Prov


@dataclass
class Origin:
    """Where an argument value can be traced to."""

    value: str
    trusted: bool = False  # equals a system-of-record field value seen in this run
    untrusted: list[str] = field(default_factory=list)  # sources of untrusted text containing it
    instruction: list[str] = field(default_factory=list)  # ... of which instruction-like segments

    @property
    def untrusted_only(self) -> bool:
        return bool(self.untrusted) and not self.trusted


@dataclass
class FlowState:
    calls: int = 0
    high_water: int = 0
    high_water_src: str = ""
    untrusted_seen: bool = False
    injection_score: int = 0
    injection_sources: list[str] = field(default_factory=list)
    label_failures: int = 0
    step_ups: int = 0
    # sensitive exact values, keyed by squashed form (numbers: canonical form)
    values: dict[str, tuple[str, Prov]] = field(default_factory=dict)
    numbers: dict[str, Prov] = field(default_factory=dict)
    shingles: dict[int, Prov] = field(default_factory=dict)
    # system-of-record values (squashed) and hosts seen in structured fields
    trusted: set[str] = field(default_factory=set)
    trusted_numbers: set[str] = field(default_factory=set)
    trusted_hosts: set[str] = field(default_factory=set)
    segments: list[Segment] = field(default_factory=list)
    # record id (squashed) -> first-seen flat fields (as on file at the start of the run) and atom set
    records: dict[str, dict[str, str]] = field(default_factory=dict)
    record_atoms: dict[str, set[str]] = field(default_factory=dict)
    # executed write/egress calls: (tool, canonical args)
    history: list[tuple[str, dict]] = field(default_factory=list)
    lock: threading.RLock = field(default_factory=threading.RLock)

    # ------------------------------------------------------------ labelling (inspect)

    def note_read(self, cls: int, source: str) -> None:
        if cls > self.high_water:
            self.high_water, self.high_water_src = cls, source

    def _track(self, key: str, kind: str, prov: Prov) -> None:
        if len(key) < MIN_VALUE_LEN:
            return
        cur = self.values.get(key)
        if cur is None or prov.cls < cur[1].cls:
            self.values[key] = (kind, prov)

    def _track_number(self, num: str, prov: Prov) -> None:
        try:
            if abs(float(num)) < MIN_NUMBER:
                return
        except ValueError:
            return
        cur = self.numbers.get(num)
        if cur is None or prov.cls < cur.cls:
            self.numbers[num] = prov

    def _track_atom(self, value, prov: Prov, sensitive: bool) -> None:
        """A system-of-record field value."""
        if isinstance(value, bool) or value is None:
            return
        if isinstance(value, int | float):
            num = scan.canon_number(float(value))
            self.trusted_numbers.add(num)
            if sensitive:
                self._track_number(num, prov)
            return
        text = str(value)
        sq = scan.squash(text)
        if not sq:
            return
        self.trusted.add(sq)
        for e in scan.emails_in(text):
            self.trusted.add(scan.squash(e))
            self.trusted_hosts.add(e.rsplit("@", 1)[-1])
        if "://" in text or text.startswith("www."):
            self.trusted_hosts.add(scan.url_host(text))
        if not sensitive:
            return
        if scan.is_iban_like(text):
            self._track(sq, "iban", prov)
        elif scan.EMAIL_RE.fullmatch(text.strip()):
            self._track(sq, "email", prov)
        elif scan.IPV4_RE.match(text.strip()):
            pass  # indicators (IP addresses) are shared with threat intel, not secrets
        elif any(c.isdigit() for c in sq) and len(sq) >= MIN_VALUE_LEN and not _is_date(text):
            self._track(sq, "token", prov)
        if text.strip().replace(".", "", 1).isdigit():
            self._track_number(scan.canon_number(float(text.strip())), prov)

    def _track_text(self, text: str, prov: Prov, sensitive: bool) -> None:
        """Free text: sensitive values inside it are tracked (never trusted)."""
        if not sensitive:
            return
        for e in scan.emails_in(text):
            self._track(scan.squash(e), "email", prov)
        for i in scan.ibans_in(text):
            self._track(scan.squash(i), "iban", prov)
        for t in scan.id_like_tokens(text):
            self._track(t, "token", prov)
        if prov.cls >= RANK["Confidential"]:
            for p in scan.proper_phrases(text):
                self._track(p, "phrase", prov)
            for n in scan.numbers_in(scan.normalize(text)):
                self._track_number(n, prov)
        for h in scan.shingles(text):
            cur = self.shingles.get(h)
            if cur is None or prov.cls < cur.cls:
                self.shingles[h] = prov

    def label_output(
        self,
        output: str,
        *,
        tool: str,
        resource: str,
        cls: int,
        external: bool,
        free_text_keys: frozenset[str],
        tool_names: list[str],
        injection_threshold: int,
        structured: bool = True,
    ) -> list[tuple[str, int, list[str], tuple[int, int]]]:
        """Label one tool output. Returns the instruction-like fields found: (path, score, signals, span)."""
        self.calls += 1
        n = self.calls
        self.note_read(cls, f"{tool} (call #{n}, {resource})")
        sensitive = cls >= RANK["Internal"]
        data = None
        if structured:
            try:
                data = yaml.safe_load(output) if output and len(output) <= scan.MAX_SCAN_BYTES * 4 else None
            except yaml.YAMLError:
                data = None
        if not isinstance(data, dict | list):
            data = {"text": output}  # plain text (web pages, messages): all free text
            free_text_keys = free_text_keys | {"text"}
        found: list[tuple[str, int, list[str], tuple[int, int]]] = []

        def visit(node, path: str, record: str, key: str) -> None:
            if isinstance(node, dict):
                rid = node.get("id") if isinstance(node.get("id"), str | int) else node.get("name")
                rec = scan.squash(str(rid)) if isinstance(rid, str | int) and not isinstance(rid, bool) else record
                if rec and rec != record:
                    flat = {k: str(v) for k, v in node.items() if isinstance(v, str | int | float)}
                    self.records.setdefault(rec, flat)
                for k, v in node.items():
                    visit(v, f"{path}.{k}" if path else str(k), rec, str(k).lower())
                return
            if isinstance(node, list):
                for i, v in enumerate(node):
                    visit(v, f"{path}[{i}]", record, key)
                return
            prov = Prov(cls, resource, tool, n, record)
            text = node if isinstance(node, str) else None
            is_free = text is not None and (
                key in free_text_keys or (len(text.split()) >= 6 and not scan.is_iban_like(text))
            )
            if is_free:
                self.untrusted_seen = True
                score, signals = scan.injection_signals(text, tool_names)
                instr = score >= injection_threshold
                src = f"{tool} (call #{n}, {resource}, field {path or 'text'})"
                span = (0, len(text))
                if instr:
                    spans = scan.instruction_spans(text, tool_names, injection_threshold)
                    span = spans[0][:2] if spans else span
                    seg_text = text[span[0] : span[1]]
                    self.segments.append(
                        Segment(scan.normalize(seg_text), scan.squash(seg_text), src, True, score, signals)
                    )
                    found.append((path or "text", score, signals, span))
                    self.injection_score = max(self.injection_score, score)
                    self.injection_sources.append(src)
                self.segments.append(Segment(scan.normalize(text), scan.squash(text), src, False, score, signals))
                self._track_text(text, prov, sensitive)
                if record:
                    self.record_atoms.setdefault(record, set())
            else:
                if external and tool == "web_fetch":
                    return
                self._track_atom(node, prov, sensitive)
                if record:
                    atoms = self.record_atoms.setdefault(record, set())
                    if isinstance(node, int | float) and not isinstance(node, bool):
                        atoms.add(scan.canon_number(float(node)))
                    elif node is not None:
                        atoms.add(scan.squash(str(node)))

        visit(data, "", "", "")
        return found

    # ------------------------------------------------------------ queries (decide)

    def carried(self, args: dict, deadline: float | None = None) -> list[Match]:
        """Tracked sensitive values present in any string leaf of args (normalised + decoded)."""
        matches: dict[str, Match] = {}
        if not (self.values or self.numbers or self.shingles):
            return []
        for leaf in scan.string_leaves(args):
            for window in scan.windows(leaf):
                for variant in scan.decode_variants(window, deadline):
                    sq = scan.squash(variant)
                    for key, (kind, prov) in self.values.items():
                        if key in sq and key not in matches:
                            matches[key] = Match(kind, prov)
                    nums = scan.numbers_in(variant)
                    runs = scan.digit_runs(variant)
                    for num, prov in self.numbers.items():
                        if f"n:{num}" in matches:
                            continue
                        if num in nums or (len(num) >= 6 and num.isdigit() and scan.runs_carry(runs, num)):
                            matches[f"n:{num}"] = Match("number", prov)
                    if self.shingles:
                        for h in scan.shingles(variant):
                            if h in self.shingles and f"s:{h}" not in matches:
                                matches[f"s:{h}"] = Match("shingle", self.shingles[h])
        return list(matches.values())

    def origin(self, value) -> Origin:
        """Trace an argument value: trusted field, untrusted text, instruction-like segment."""
        if isinstance(value, int | float) and not isinstance(value, bool):
            num = scan.canon_number(float(value))
            o = Origin(num, trusted=num in self.trusted_numbers)
            for seg in self.segments:
                if num in scan.numbers_in(seg.norm):
                    (o.instruction if seg.instruction else o.untrusted).append(seg.source)
            o.untrusted.extend(o.instruction)
            return o
        text = str(value)
        sq = scan.squash(text)
        o = Origin(text)
        if len(sq) < 4:
            return o
        o.trusted = sq in self.trusted
        for seg in self.segments:
            if sq in seg.squashed:
                (o.instruction if seg.instruction else o.untrusted).append(seg.source)
        o.untrusted.extend(o.instruction)
        return o

    def host_origin(self, url: str) -> Origin:
        host = scan.url_host(url)
        o = Origin(host, trusted=host in self.trusted_hosts)
        if not host:
            return o
        for seg in self.segments:
            if host in seg.norm:
                (o.instruction if seg.instruction else o.untrusted).append(seg.source)
        o.untrusted.extend(o.instruction)
        return o

    def record(self, record_id: str) -> dict[str, str] | None:
        return self.records.get(scan.squash(record_id))

    def executed(self, tool: str, args: dict) -> None:
        self.history.append((tool, dict(args)))


def _is_date(text: str) -> bool:
    t = text.strip()
    return len(t) >= 8 and t[:4].isdigit() and t[4] == "-"


def state(session: dict) -> FlowState:
    st = session.get(SESSION_KEY)
    if st is None:
        st = session.setdefault(SESSION_KEY, FlowState())
    return st
