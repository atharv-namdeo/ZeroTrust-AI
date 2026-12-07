"""TaintGate tamper-evident audit log: keyed hash chain plus an HMAC'd head checkpoint.

Scheme (see also docs/audit-contract.md)
----------------------------------------
Every record is one JSON line carrying ``seq`` (0-based, +1 per record), ``prev`` (the MAC of the previous record,
64 zeros for the first) and ``mac``::

    mac = HMAC-SHA256(key, DOMAIN || prev || "\\n" || canonical_json(record without "mac"))

``canonical_json`` is sorted-key, compact, ASCII-escaped JSON, so the MAC does not depend on how the line is
formatted on disk. The key is secret, so an attacker who edits a record cannot recompute a valid MAC with the
public algorithm (a plain SHA-256 chain is defeated that way).

A separate *head file* (``<log>.head``) holds ``{count, head_mac, ts, kid, mac}`` and is rewritten atomically after
every append; its own ``mac`` is an HMAC over the same key. Verification compares it with the log, which exposes
removal of records from the end of the log (truncation) and tail replacement.

What this detects (with the key) : modified, deleted, inserted, duplicated, reordered records, bad JSON, a torn
last line, truncation when the head file is present and current, a forged head file, records rewritten *and*
re-MAC'd without the key.

What it does NOT detect:
  * Anyone who holds the key can forge a perfectly valid log. When no ``TAINTGATE_AUDIT_KEY`` is set we generate a
    key and store it beside the log (``<log>.key``, mode 0600) so that the demo and the judges' tooling work out of
    the box; that is *weaker* (whoever can write the log directory can read the key). In production put the key in
    a KMS / secret store, inject it via ``TAINTGATE_AUDIT_KEY`` and mount it only into the broker and the verifier.
  * Rollback: an attacker who truncates the log AND restores an older, genuine head file (they are both just
    files) is not caught by the head alone. Close this by publishing ``taintgate-audit head`` output (count and
    head_mac) somewhere the attacker cannot rewrite (a ticket, a remote syslog, a WORM bucket, a transparency
    log), and checking it with ``verify --expect-count/--expect-head``.
  * Deleting the head file together with truncating the log (verify warns, and fails with ``--require-head``).
  * Wholesale deletion/replacement of log + head + key by someone with full write access.

Restart safety: opening an existing log verifies it, continues ``seq``/``prev`` from the last record and never
resets the head. A torn (crash-truncated) last line is saved to ``<log>.torn-<ts>``, cut from the log and noted by
an ``audit_recovery`` event. Any other inconsistency found on open (tampering, head ahead of the log, ...) is
recorded by an ``audit_integrity_alert`` event, the old head is preserved as ``<log>.head.stale-<ts>``, and logging
continues (verify keeps flagging the original damage forever). I/O errors (disk full, read-only volume) propagate
to the caller so the broker can decide fail-open vs fail-closed.

Multi-process safe: appends take an ``flock`` and re-read the tail whenever the file changed size.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

try:  # POSIX only; on other platforms we fall back to the in-process lock.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

log = logging.getLogger("taintgate.audit")

GENESIS = "0" * 64
_REC_DOMAIN = b"taintgate-audit-v1\x00rec\x00"
_HEAD_DOMAIN = b"taintgate-audit-v1\x00head\x00"
_KID_DOMAIN = b"taintgate-audit-v1\x00kid\x00"
DEFAULT_PATH = "./audit/audit.jsonl"
ENV_PATH = "TAINTGATE_AUDIT_PATH"
ENV_KEY = "TAINTGATE_AUDIT_KEY"
ENV_FSYNC = "TAINTGATE_AUDIT_FSYNC"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_LEAD_FIELDS = ("seq", "ts", "run_id", "agent", "tool", "decision", "reason")
_SECRET_KEY_RE = re.compile(
    r"(token|secret|passw(or)?d|authorization|api[_-]?key|bearer|private[_-]?key)", re.IGNORECASE
)
_SECRET_ENV_RE = re.compile(r"(token|secret|passw(or)?d|api[_-]?key|audit_key)", re.IGNORECASE)
REDACTED = "[REDACTED]"


# --------------------------------------------------------------------------------------------------------------
# primitives
# --------------------------------------------------------------------------------------------------------------
def canonical(obj: Any) -> bytes:
    """Canonical JSON bytes used as MAC input (sorted keys, compact, ASCII)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode()


def parse_key(value: str | bytes) -> bytes:
    """A key is hex (>= 32 hex chars, even length) or any other string taken as UTF-8."""
    if isinstance(value, bytes):
        return value
    text = value.strip()
    if not text:
        raise ValueError("audit key is empty")
    if len(text) >= 32 and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", text):
        return bytes.fromhex(text)
    return text.encode()


def key_id(key: bytes) -> str:
    """Short non-reversible key fingerprint, so a wrong key is reported as such."""
    return hmac.new(key, _KID_DOMAIN, hashlib.sha256).hexdigest()[:16]


def compute_mac(key: bytes, record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "mac"}
    prev = str(body.get("prev", ""))
    return hmac.new(key, _REC_DOMAIN + prev.encode() + b"\n" + canonical(body), hashlib.sha256).hexdigest()


def _head_mac(key: bytes, head: dict) -> str:
    body = {k: v for k, v in head.items() if k != "mac"}
    return hmac.new(key, _HEAD_DOMAIN + canonical(body), hashlib.sha256).hexdigest()


def default_head_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".head")


def default_key_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".key")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


class AuditKeyError(RuntimeError):
    """No MAC key could be found (set TAINTGATE_AUDIT_KEY or provide a key file)."""


def resolve_key(
    log_path: Path, key: str | bytes | None = None, key_file: Path | None = None, create: bool = False
) -> bytes:
    """Key order: explicit argument, TAINTGATE_AUDIT_KEY, key file (default ``<log>.key``), else create it."""
    if key is not None:
        return parse_key(key)
    env = os.environ.get(ENV_KEY)
    if env and env.strip():
        return parse_key(env)
    path = Path(key_file) if key_file else default_key_path(log_path)
    if path.is_file():
        return parse_key(path.read_text())
    if key_file is not None or not create:
        raise AuditKeyError(f"no audit key: set {ENV_KEY} or provide a key file (looked for {path})")
    path.parent.mkdir(parents=True, exist_ok=True)
    fresh = secrets.token_hex(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:  # another process created it first
        return parse_key(path.read_text())
    with os.fdopen(fd, "w") as fh:
        fh.write(fresh + "\n")
    log.warning("generated audit MAC key at %s (set %s in production; key beside the log is weaker)", path, ENV_KEY)
    return parse_key(fresh)


def _json_safe(obj: Any, redact: bool = False, secrets_: tuple[str, ...] = (), depth: int = 0) -> Any:
    """Make any value JSON-serialisable and strip secrets. Never raises."""
    if depth > 40:
        return str(obj)
    if obj is None or isinstance(obj, bool | int):
        return obj
    if isinstance(obj, float):
        return obj if math.isfinite(obj) else str(obj)
    if isinstance(obj, str):
        if obj.lower().startswith("bearer "):
            return REDACTED
        for s in secrets_:
            if s in obj:
                obj = obj.replace(s, REDACTED)
        return obj
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            ks = k if isinstance(k, str) else str(k)
            out[ks] = REDACTED if (redact and _SECRET_KEY_RE.search(ks)) else _json_safe(v, redact, secrets_, depth + 1)
        return out
    if isinstance(obj, list | tuple | set | frozenset):
        return [_json_safe(v, redact, secrets_, depth + 1) for v in obj]
    if isinstance(obj, bytes):
        return _json_safe(obj.decode("utf-8", "replace"), redact, secrets_, depth + 1)
    return _json_safe(str(obj), redact, secrets_, depth + 1)


# --------------------------------------------------------------------------------------------------------------
# verification
# --------------------------------------------------------------------------------------------------------------
@dataclasses.dataclass
class Problem:
    kind: str  # modified | deleted | inserted | reordered | chain-broken | bad-json | malformed | torn-last-line |
    # blank-line | truncated | head-diverged | bad-head | bad-head-mac | wrong-key | empty-log-nonzero-head
    detail: str
    seq: int | None = None
    line: int | None = None

    def __str__(self) -> str:
        where = []
        if self.seq is not None:
            where.append(f"seq={self.seq}")
        if self.line is not None:
            where.append(f"line {self.line}")
        loc = f" at {', '.join(where)}" if where else ""
        return f"{self.kind.upper()}{loc}: {self.detail}"


@dataclasses.dataclass
class VerifyResult:
    ok: bool = True
    records: int = 0  # lines that parsed as records
    problems: list[Problem] = dataclasses.field(default_factory=list)
    warnings: list[str] = dataclasses.field(default_factory=list)
    last_seq: int = -1
    last_mac: str = GENESIS
    head: dict | None = None
    head_ok: bool | None = None  # None = no head file / not checked

    def as_dict(self) -> dict:
        d = dataclasses.asdict(self)
        d["problems"] = [dataclasses.asdict(p) | {"text": str(p)} for p in self.problems]
        return d


def read_head(head_path: Path, key: bytes) -> tuple[dict | None, Problem | None]:
    """Load and authenticate a head file. Returns (head, problem)."""
    try:
        raw = head_path.read_text()
        head = json.loads(raw)
        if not isinstance(head, dict) or not isinstance(head.get("count"), int) or not isinstance(head.get("mac"), str):
            raise TypeError("not a head object")
    except (OSError, ValueError, TypeError) as exc:
        return None, Problem("bad-head", f"head file {head_path} unreadable or malformed ({exc})")
    if not hmac.compare_digest(_head_mac(key, head), head["mac"]):
        if head.get("kid") not in (None, key_id(key)):
            return None, Problem("wrong-key", "head file was written with a different key than the one supplied")
        return None, Problem("bad-head-mac", "head file MAC invalid: head forged or altered (or wrong key)")
    if not isinstance(head.get("head_mac"), str) or head["count"] < 0:
        return None, Problem("bad-head", "head file has invalid fields")
    return head, None


def _parse_record(raw: bytes) -> tuple[dict | None, str | None]:
    try:
        rec = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return None, f"not valid JSON ({exc})"
    if not isinstance(rec, dict):
        return None, "line is not a JSON object"
    if (
        not isinstance(rec.get("seq"), int)
        or isinstance(rec.get("seq"), bool)
        or not isinstance(rec.get("prev"), str)
        or not isinstance(rec.get("mac"), str)
    ):
        return rec, "missing or invalid seq/prev/mac integrity fields"
    return rec, None


def verify_log(
    path: str | Path,
    key: bytes,
    head_path: str | Path | None = None,
    *,
    stop_at_first: bool = True,
    require_head: bool = False,
    expect_count: int | None = None,
    expect_head: str | None = None,
) -> VerifyResult:
    """Verify the chain and the head checkpoint. The first problem in ``result.problems`` is the first bad record."""
    path = Path(path)
    res = VerifyResult()
    data = path.read_bytes()
    parts = data.split(b"\n")
    ends_with_newline = parts[-1] == b""
    if ends_with_newline:
        parts.pop()

    head_path = Path(head_path) if head_path else default_head_path(path)
    head, hprob = (None, None)
    if head_path.exists():
        head, hprob = read_head(head_path, key)
        res.head = head
    elif require_head:
        hprob = Problem("bad-head", f"required head file {head_path} not found: truncation cannot be ruled out")
    else:
        res.warnings.append(f"no head file at {head_path}: truncation of the log tail cannot be detected")

    expected_seq, expected_prev = 0, GENESIS
    head_idx = head["count"] - 1 if head else -1
    head_mac_seen: str | None = None
    parsed: list[tuple[int, dict | None, str | None]] = []
    for i, raw in enumerate(parts):
        parsed.append((i, *_parse_record(raw)) if raw.strip() else (i, None, "blank"))

    def add(p: Problem) -> bool:
        res.problems.append(p)
        res.ok = False
        return stop_at_first

    for n, (i, rec, err) in enumerate(parsed):
        line = i + 1
        is_last_unterminated = i == len(parts) - 1 and not ends_with_newline
        if err == "blank":
            if add(Problem("blank-line", "unexpected empty line", expected_seq, line)):
                break
            continue
        if rec is None or err:
            kind = "torn-last-line" if is_last_unterminated else ("bad-json" if rec is None else "malformed")
            extra = (
                " (incomplete final line, no newline: crash during write or truncation mid-record)"
                if (is_last_unterminated)
                else ""
            )
            if add(Problem(kind, f"{err}{extra}", expected_seq, line)):
                break
            if rec is None:
                continue
        res.records += 1
        seq = rec.get("seq")
        mac_ok = _HEX64.match(str(rec.get("mac", ""))) is not None and hmac.compare_digest(
            compute_mac(key, rec), rec["mac"]
        )
        problem: Problem | None = None
        if seq != expected_seq:
            nxt = parsed[n + 1][1] if n + 1 < len(parsed) else None
            suffix = "" if mac_ok else "; record MAC is also invalid"
            if isinstance(seq, int) and seq > expected_seq:
                if nxt and nxt.get("seq") == expected_seq:
                    problem = Problem(
                        "reordered", f"seq {seq} appears before seq {expected_seq} (records swapped)", seq, line
                    )
                else:
                    gap = f"{expected_seq}" if seq == expected_seq + 1 else f"{expected_seq}..{seq - 1}"
                    problem = Problem(
                        "deleted",
                        f"gap: expected seq {expected_seq} but found {seq}; seq {gap} missing{suffix}",
                        seq,
                        line,
                    )
            else:
                problem = Problem(
                    "inserted",
                    f"seq {seq} out of place (expected {expected_seq}): duplicated, inserted or reordered record"
                    f"{suffix}",
                    seq if isinstance(seq, int) else None,
                    line,
                )
        elif not mac_ok:
            problem = Problem(
                "modified",
                "MAC mismatch: record content or MAC was altered, or forged without the key (or wrong key)",
                seq,
                line,
            )
        elif rec["prev"] != expected_prev:
            problem = Problem(
                "chain-broken", "prev does not equal the previous record's MAC: records removed or replaced", seq, line
            )
        if problem and add(problem):
            break
        # resync so --all can keep reporting later, independent problems
        if isinstance(seq, int):
            expected_seq = seq + 1
        else:
            expected_seq += 1
        expected_prev = rec["mac"] if isinstance(rec.get("mac"), str) else expected_prev
        res.last_seq, res.last_mac = expected_seq - 1, expected_prev
        if mac_ok and head and seq == head_idx:
            head_mac_seen = rec["mac"]

    # ---- head / truncation checks -------------------------------------------------------------------------
    count = res.last_seq + 1
    if hprob:
        res.head_ok = False
        add(hprob)
    elif head:
        res.head_ok = True
        hc = head["count"]
        if hc > count and not (res.problems and stop_at_first):
            if count == 0:
                add(Problem("empty-log-nonzero-head", f"log is empty but head attests {hc} records", 0))
            else:
                add(
                    Problem(
                        "truncated",
                        f"head attests {hc} records but the log has {count}: seq {count}..{hc - 1} removed from the end",
                        count,
                    )
                )
            res.head_ok = False
        elif hc <= count and hc > 0 and head_mac_seen is not None and head_mac_seen != head["head_mac"]:
            add(Problem("head-diverged", f"record seq {hc - 1} does not match the head's head_mac", hc - 1))
            res.head_ok = False
        elif hc == 0 and count > 0 and head["head_mac"] != GENESIS:
            add(Problem("head-diverged", "head claims 0 records but has a non-genesis head_mac", 0))
        elif hc < count:
            res.warnings.append(
                f"head lags the log by {count - hc} record(s) (crash before checkpoint, or appended elsewhere)"
            )
    if expect_count is not None and count != expect_count:
        add(
            Problem(
                "truncated" if count < expect_count else "head-diverged",
                f"externally anchored count is {expect_count} but log has {count}",
                count,
            )
        )
    if expect_head is not None and res.last_mac != expect_head:
        add(Problem("head-diverged", "externally anchored head MAC does not match the log's last record", count - 1))
    return res


# --------------------------------------------------------------------------------------------------------------
# writer
# --------------------------------------------------------------------------------------------------------------
class AuditLog:
    """Append-only, keyed-hash-chained audit log. Thread- and process-safe."""

    def __init__(
        self,
        path: str | Path,
        key: str | bytes | None = None,
        head_path: str | Path | None = None,
        *,
        key_path: str | Path | None = None,
        fsync: bool | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.key = resolve_key(self.path, key, Path(key_path) if key_path else None, create=True)
        self.head_path = Path(head_path) if head_path else default_head_path(self.path)
        self.fsync = (os.environ.get(ENV_FSYNC, "1") not in ("0", "false", "no")) if fsync is None else fsync
        self._lock = threading.RLock()
        self._fd: int | None = None
        self._ino = -1
        self._size = 0
        self._seq = -1
        self._mac = GENESIS
        self._secrets = self._collect_secrets()
        with self._lock:
            self._open_and_recover()

    @classmethod
    def from_env(cls) -> AuditLog:
        """Path from TAINTGATE_AUDIT_PATH (default ./audit/audit.jsonl); key from TAINTGATE_AUDIT_KEY."""
        return cls(os.environ.get(ENV_PATH) or DEFAULT_PATH)

    # ---- public API ------------------------------------------------------------------------------------
    def append(self, record: dict) -> dict:
        """Append one record: fills seq, prev, mac (and ts/run_id if absent). Returns the stored record."""
        with self._lock, self._file_lock():
            for event in self._sync_state():
                self._write_locked(event)
            return self._write_locked(record)

    def log_event(self, kind: str, **fields: Any) -> dict:
        """Non-tool-call event (policy_reload, startup, ...) under the same integrity scheme.

        ``sentinel audit test`` demands the tool-call fields on *every* record, so events carry them too:
        ``tool="taintgate:<kind>"``, ``agent="taintgate"``, ``decision="ALLOW"`` unless overridden.
        """
        rec = {
            "run_id": "",
            "agent": "taintgate",
            "tool": f"taintgate:{kind}",
            "decision": "ALLOW",
            "reason": f"{kind} event",
        }
        rec.update(fields)
        rec["event"] = kind
        return self.append(rec)

    def head(self) -> dict:
        return {"count": self._seq + 1, "head_mac": self._mac}

    def close(self) -> None:
        with self._lock:
            if self._fd is not None:
                os.close(self._fd)
                self._fd = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---- internals -------------------------------------------------------------------------------------
    @staticmethod
    def _collect_secrets() -> tuple[str, ...]:
        vals = {v for k, v in os.environ.items() if _SECRET_ENV_RE.search(k) and len(v) >= 8}
        return tuple(sorted(vals, key=len, reverse=True))

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
        self._ensure_fd()
        if fcntl is None:  # pragma: no cover
            yield
            return
        fcntl.flock(self._fd, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(self._fd, fcntl.LOCK_UN)

    def _ensure_fd(self) -> None:
        if self._fd is None:
            self._fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o640)
            self._ino = os.fstat(self._fd).st_ino

    def _open_and_recover(self) -> None:
        """Initial open: verify the existing log, then continue the chain from its last record."""
        events: list[dict] = []
        existed = self.path.exists() and self.path.stat().st_size > 0
        stale_head = False
        if existed:
            result = verify_log(self.path, self.key, self.head_path)
            torn = [p for p in result.problems if p.kind == "torn-last-line"]
            others = [p for p in result.problems if p.kind != "torn-last-line"]
            if others:
                stale_head = any(
                    p.kind
                    in ("truncated", "head-diverged", "empty-log-nonzero-head", "bad-head", "bad-head-mac", "wrong-key")
                    for p in others
                )
                events.append(self._alert(f"log failed verification on open: {others[0]}", others[0]))
                log.error("audit log failed verification on open: %s", others[0])
            elif torn:
                log.error("audit log has a torn last line: %s", torn[0])
        elif self.head_path.exists():
            head, prob = read_head(self.head_path, self.key)
            if head is None or head["count"] > 0:
                stale_head = True
                msg = "log is missing/empty but head file exists: log deleted or truncated to zero"
                events.append(self._alert(msg, prob))
        self._ensure_fd()
        torn_event = self._load_tail()
        if torn_event:
            events.insert(0, torn_event)
        if stale_head and self.head_path.exists():
            with contextlib.suppress(OSError):
                os.replace(self.head_path, self.head_path.with_name(self.head_path.name + f".stale-{_stamp()}"))
        if not self.head_path.exists() and self._seq >= 0:
            self._write_head()
        with self._file_lock():
            for ev in events:
                self._write_locked(ev)

    def _alert(self, message: str, problem: Problem | None) -> dict:
        return {
            "run_id": "",
            "agent": "taintgate",
            "tool": "taintgate:audit_integrity_alert",
            "decision": "MONITOR",
            "reason": f"audit integrity alert: {message}",
            "event": "audit_integrity_alert",
            "problem": dataclasses.asdict(problem) if problem else None,
        }

    def _sync_state(self) -> list[dict]:
        """Under the file lock: notice changes made by other processes or by tampering. Returns events to log."""
        self._ensure_fd()
        events: list[dict] = []
        try:
            st = os.stat(self.path)
            replaced = st.st_ino != self._ino
            size = st.st_size
        except FileNotFoundError:
            replaced, size = True, 0
        if not replaced and size == self._size:
            return events
        shrank = size < self._size
        if replaced:  # file deleted/replaced while we ran: follow the path again
            os.close(self._fd)
            self._fd = None
            self._ensure_fd()
            fcntl.flock(self._fd, fcntl.LOCK_EX) if fcntl else None
        old_size = self._size
        torn_event = self._load_tail()
        if torn_event:
            events.append(torn_event)
        if shrank or replaced:
            events.append(
                self._alert(
                    f"log file {'replaced/deleted' if replaced else 'shrank'} while the broker was running "
                    f"(size {old_size} -> {size})",
                    None,
                )
            )
        return events

    def _load_tail(self) -> dict | None:
        """Position (seq, mac) after the last complete record. Cuts and preserves a torn last line."""
        assert self._fd is not None
        size = os.fstat(self._fd).st_size
        torn_event = None
        if size == 0:
            self._seq, self._mac, self._size = -1, GENESIS, 0
            return None
        with open(self.path, "rb") as fh:
            tail = b""
            pos = size
            while pos > 0 and tail.count(b"\n") < 2:  # need the last complete line plus any fragment
                step = min(65536, pos)
                pos -= step
                fh.seek(pos)
                tail = fh.read(step) + tail
            cut = tail.rfind(b"\n")
            if cut != len(tail) - 1:  # fragment after the last newline
                fragment = tail[cut + 1 :]
                keep = size - len(fragment)
                dest = self.path.with_name(self.path.name + f".torn-{_stamp()}")
                dest.write_bytes(fragment)
                os.ftruncate(self._fd, keep)
                size = keep
                tail = tail[: cut + 1]
                torn_event = {
                    "run_id": "",
                    "agent": "taintgate",
                    "tool": "taintgate:audit_recovery",
                    "decision": "MONITOR",
                    "reason": f"audit recovery: dropped a torn {len(fragment)}-byte last line (crash during write); "
                    f"fragment saved to {dest.name}",
                    "event": "audit_recovery",
                    "torn_bytes": len(fragment),
                    "torn_sha256": hashlib.sha256(fragment).hexdigest(),
                }
            lines = tail.split(b"\n")[:-1]
            last = lines[-1] if lines else b""
        self._size = size
        if size == 0 or not lines:
            self._seq, self._mac = -1, GENESIS
            return torn_event
        rec, err = _parse_record(last)
        if rec is not None and not err:
            self._seq, self._mac = rec["seq"], rec["mac"]
        else:  # tampered/garbage tail: chain onto a digest of it so new records still link to something
            self._seq = self._count_lines() - 1
            self._mac = hashlib.sha256(last).hexdigest()
        return torn_event

    def _count_lines(self) -> int:
        with open(self.path, "rb") as fh:
            return sum(chunk.count(b"\n") for chunk in iter(lambda: fh.read(1 << 20), b""))

    def _write_locked(self, record: dict) -> dict:
        safe = _json_safe(record, redact=True, secrets_=self._secrets)
        if not isinstance(safe, dict):
            safe = {"value": safe}
        safe.setdefault("ts", _now())
        safe.setdefault("run_id", "")
        for k in ("seq", "prev", "mac"):
            safe.pop(k, None)
        seq = self._seq + 1
        ordered: dict[str, Any] = {"seq": seq}
        ordered.update({k: safe[k] for k in _LEAD_FIELDS if k in safe})
        ordered.update({k: v for k, v in safe.items() if k not in ordered})
        ordered["prev"] = self._mac
        ordered["mac"] = compute_mac(self.key, ordered)
        line = (json.dumps(ordered, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode()
        assert self._fd is not None
        written = 0
        while written < len(line):  # O_APPEND: always lands at the end
            written += os.write(self._fd, line[written:])
        if self.fsync:
            os.fsync(self._fd)
        self._seq, self._mac = seq, ordered["mac"]
        self._size += len(line)
        self._write_head()
        return ordered

    def _write_head(self) -> None:
        head = {"v": 1, "count": self._seq + 1, "head_mac": self._mac, "ts": _now(), "kid": key_id(self.key)}
        head["mac"] = _head_mac(self.key, head)
        tmp = self.head_path.with_name(f"{self.head_path.name}.tmp{os.getpid()}")
        with open(tmp, "w") as fh:
            fh.write(json.dumps(head, sort_keys=True) + "\n")
            fh.flush()
            if self.fsync:
                os.fsync(fh.fileno())
        os.replace(tmp, self.head_path)
