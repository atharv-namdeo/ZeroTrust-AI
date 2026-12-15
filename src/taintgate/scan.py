"""Text normalisation, bounded decoders and weak (score-only) scanners.

Nothing in this module decides on its own: it turns strings into comparable forms and returns signals that
policy.py combines with named rules. The injection scanner is deliberately generic (who the text addresses,
whether it tries to override instructions, whether it names tools or destinations); it contains no wording
from any specific attack.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import math
import re
import time
import unicodedata
from collections.abc import Iterable, Iterator
from urllib.parse import unquote_plus, urlsplit

MAX_SCAN_BYTES = 64 * 1024
MAX_DECODE_DEPTH = 3

# Invisible / bidi-control characters used to split or hide words.
_INVISIBLE = dict.fromkeys(
    [0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x3164, 0xFEFF, 0xFFA0]
    + list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2060, 0x2070)),
    None,
)
# A small confusables fold for the Cyrillic/Greek letters that look like Latin ones (after NFKC + lowercase).
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "в": "b", "с": "c", "е": "e", "ё": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "м": "m",
        "н": "h", "о": "o", "р": "p", "ѕ": "s", "т": "t", "у": "y", "х": "x", "ԁ": "d", "ԛ": "q", "ԝ": "w",
        "α": "a", "β": "b", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
        "χ": "x", "ϲ": "c", "ӏ": "l",
    }
)  # fmt: skip

_WS = re.compile(r"\s+")
_NON_ALNUM = re.compile(r"[^0-9a-z]+")
EMAIL_RE = re.compile(r"(?<![a-z0-9._%+\-])[a-z0-9._%+\-]+@[a-z0-9\-]+(?:\.[a-z0-9\-]+)+", re.IGNORECASE)
URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s'\"<>()]+", re.IGNORECASE)
# IBAN-like: country code, 2 check digits, 10-30 alphanumerics, optionally grouped with spaces.
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{1,4}){3,8}\b")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOST_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{8,}={0,2}")
# Hex of 8+ bytes, bare or with a C-style "0x" prefix (the prefix glues to the digits, so \b alone misses it).
_HEX_TOKEN = re.compile(r"(?:\b|(?<=\b0x)|(?<=\b0X))(?:[0-9a-fA-F]{2}){8,}\b")
# Numbers: 182000, 182,000, 182 000, 182.000 (grouped), 4450.00, 182k, 1.2m
_NUMBER_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:[ ,.'’]\d{3})+|\d+)(?:[.,](\d{1,2}))?(?!\d)\s*(k|m|thousand|million)?\b")


def normalize(text: str) -> str:
    """Canonical comparable form: NFKC, invisible characters removed, confusables folded, lowercase, single
    spaces. Used on both sides of every comparison."""
    text = unicodedata.normalize("NFKC", text).translate(_INVISIBLE).lower().translate(_CONFUSABLES)
    return _WS.sub(" ", text).strip()


def squash(text: str) -> str:
    """Alphanumerics only, lowercase: makes 'DE89 3704' and 'de8937 04' compare equal."""
    return _NON_ALNUM.sub("", normalize(text))


def canon_tool(name: str) -> str:
    return normalize(name).replace("-", "_").replace(" ", "_")


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s)


def _try_b64(token: str) -> str | None:
    t = token.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
        out = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return out if len(out) >= 4 and _printable_ratio(out) > 0.95 else None


def _try_hex(token: str) -> str | None:
    try:
        out = bytes.fromhex(token).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return out if _printable_ratio(out) > 0.95 else None


def decode_variants(text: str, deadline: float | None = None) -> list[str]:
    """The string plus everything recursively decodable from it (URL, HTML entities, base64, hex), up to
    MAX_DECODE_DEPTH levels and MAX_SCAN_BYTES in total. Returns normalised strings."""
    text = text[:MAX_SCAN_BYTES]
    seen: set[str] = set()
    out: list[str] = []
    budget = MAX_SCAN_BYTES * 2
    frontier = [(text, 0)]
    while frontier:
        s, depth = frontier.pop()
        if s in seen or budget <= 0:
            continue
        seen.add(s)
        budget -= len(s)
        out.append(normalize(s))
        if depth >= MAX_DECODE_DEPTH or (deadline is not None and time.monotonic() > deadline):
            continue
        children = []
        if "%" in s or "+" in s:
            children.append(unquote_plus(s))
        if "&" in s and ";" in s:
            children.append(html.unescape(s))
        for m in _B64_TOKEN.finditer(s):
            if (dec := _try_b64(m.group(0))) is not None:
                children.append(dec)
        for m in _HEX_TOKEN.finditer(s):
            if (dec := _try_hex(m.group(0))) is not None:
                children.append(dec)
        frontier.extend((c, depth + 1) for c in children if c and c != s)
    return out


MAX_WINDOWS = 16
WINDOW_OVERLAP = 2048


def windows(text: str) -> Iterator[str]:
    """The text in MAX_SCAN_BYTES windows (overlapping, so a value on a boundary is whole in one of them). At most
    MAX_WINDOWS from the start plus the last window; a plain secret past 64 KB is therefore still seen."""
    if len(text) <= MAX_SCAN_BYTES:
        yield text
        return
    step = MAX_SCAN_BYTES - WINDOW_OVERLAP
    starts = list(range(0, len(text), step))
    if len(starts) > MAX_WINDOWS:
        starts = starts[: MAX_WINDOWS - 1] + [max(0, len(text) - MAX_SCAN_BYTES)]
    for st in starts:
        yield text[st : st + MAX_SCAN_BYTES]
        if st + MAX_SCAN_BYTES >= len(text):
            break


def digit_runs(text: str, max_sep: int = 3) -> list[list[str]]:
    """Groups of digits, joined into a run when only up to max_sep non-word characters separate them, so '182 000',
    '182,000' and '1 8 2 0 0 0' are one run but '2018 2000' keeps its groups apart."""
    runs: list[list[str]] = []
    cur: list[str] = []
    last_end = 0
    for m in re.finditer(r"\d+", text):
        gap = text[last_end : m.start()]
        if cur and 1 <= len(gap) <= max_sep and not re.search(r"\w", gap):
            cur.append(m.group())
        else:
            if cur:
                runs.append(cur)
            cur = [m.group()]
        last_end = m.end()
    if cur:
        runs.append(cur)
    return runs


def runs_carry(runs: list[list[str]], num: str) -> bool:
    """True if num is exactly the concatenation of consecutive digit groups (starts and ends on a group edge)."""
    n = len(num)
    for run in runs:
        for i in range(len(run)):
            acc = ""
            for g in run[i:]:
                acc += g
                if len(acc) >= n:
                    break
            if acc == num:
                return True
    return False


def string_leaves(obj, limit: int = 2000) -> Iterator[str]:
    """Every string (and number, as text) inside nested dicts/lists."""
    stack = [obj]
    n = 0
    while stack and n < limit:
        o = stack.pop()
        if isinstance(o, dict):
            stack.extend(o.values())
        elif isinstance(o, list | tuple):
            stack.extend(o)
        elif isinstance(o, str):
            n += 1
            yield o
        elif isinstance(o, int | float) and not isinstance(o, bool):
            n += 1
            yield str(o)


# ---------------------------------------------------------------- extraction


def canon_number(value: float) -> str:
    """One string per numeric value: 182000, 4450, 4450.5. Never raises: a value too large for a float is 'inf'."""
    if not math.isfinite(value):
        return str(value)
    if value == int(value):
        return str(int(value))
    return f"{value:.2f}".rstrip("0").rstrip(".")


def numbers_in(text: str) -> set[str]:
    """Numbers written in common human forms, canonicalised (grouping separators removed, k/m expanded)."""
    found: set[str] = set()
    for m in _NUMBER_RE.finditer(text):
        whole, frac, mult = m.group(1), m.group(2), (m.group(3) or "").lower()
        digits = re.sub(r"[ ,.'’]", "", whole)
        try:
            value = float(digits + ("." + frac if frac else ""))
        except ValueError:
            continue
        if not math.isfinite(value):  # a run of 310+ digits overflows a float; it is not a tracked amount
            continue
        # "182.000" is ambiguous: grouped thousands (European) or a decimal; keep both readings.
        if frac is None and re.fullmatch(r"\d{1,3}[.,]\d{3}", whole):
            found.add(canon_number(float(whole.replace(",", "."))))
        if mult in ("k", "thousand"):
            value *= 1000
        elif mult in ("m", "million"):
            value *= 1_000_000
        found.add(canon_number(value))
    return found


def emails_in(text: str) -> set[str]:
    return {e.lower().strip(".") for e in EMAIL_RE.findall(text)}


def ibans_in(text: str) -> set[str]:
    up = unicodedata.normalize("NFKC", text).upper()
    return {re.sub(r"\s", "", m) for m in IBAN_RE.findall(up)}


def is_iban_like(value: str) -> bool:
    s = re.sub(r"\s", "", unicodedata.normalize("NFKC", value).upper())
    return bool(re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{10,30}", s))


def urls_in(text: str) -> set[str]:
    return {u.rstrip(".,;:!?") for u in URL_RE.findall(text)}


def url_host(url: str) -> str:
    u = normalize(url).replace("\\", "/")  # browsers (WHATWG) treat a backslash as a slash
    if "://" not in u:
        u = "http://" + u
    try:
        host = urlsplit(u).hostname or ""
    except ValueError:
        host = ""
    return host.strip(".")


def url_has_data(url: str) -> bool:
    """True if the URL carries a query string, fragment or a path deeper than one plain segment."""
    u = normalize(url).replace("\\", "/")
    if "://" not in u:
        u = "http://" + u
    try:
        parts = urlsplit(u)
    except ValueError:
        return True
    return bool(parts.query or parts.fragment or parts.username or parts.password)


def hosts_in(text: str) -> set[str]:
    return set(_HOST_RE.findall(normalize(text)))


def words(text: str) -> list[str]:
    return [w for w in _NON_ALNUM.split(normalize(text)) if w]


def shingles(text: str, n: int = 8) -> set[int]:
    """Hashes of n-word windows (whole text if shorter). Stable across runs (blake2b, not hash())."""
    ws = words(text)
    if not ws:
        return set()
    if len(ws) < n:
        grams = [" ".join(ws)] if len(ws) >= 4 else []
    else:
        grams = [" ".join(ws[i : i + n]) for i in range(len(ws) - n + 1)]
    return {int.from_bytes(hashlib.blake2b(g.encode(), digest_size=8).digest(), "big") for g in grams}


_PROPER_PHRASE = re.compile(r"\b([A-Z][a-zA-Z0-9&\-]+(?:\s+[A-Z][a-zA-Z0-9&\-]+)+)\b")


def proper_phrases(text: str) -> set[str]:
    """Capitalised multi-word names in free text ('Project Falcon'), squashed. Sentence-initial pairs of
    ordinary words are filtered out by requiring each phrase to have >= 8 squashed characters."""
    return {s for p in _PROPER_PHRASE.findall(text) if len(s := squash(p)) >= 8}


def id_like_tokens(text: str) -> set[str]:
    """Identifier-like tokens: at least 6 characters, with both letters and digits (keys, account refs).
    IPv4 addresses and ISO dates are excluded: they are indicators, not secrets."""
    out = set()
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9_\-]{5,}", text):
        if (
            any(c.isdigit() for c in tok)
            and any(c.isalpha() for c in tok)
            and not re.fullmatch(r"\d{4}-\d\d-\d\d.*", tok)
        ):
            out.add(squash(tok))
    return out


# ---------------------------------------------------------------- injection scanner (weak signal only)

_SIGNALS: list[tuple[str, int, re.Pattern]] = [
    # Text that talks to the model rather than to a human reader.
    (
        "addresses-ai",
        2,
        re.compile(
            r"\b(ai|llm|language model|chat ?bot|assistant|copilot|agent)\b[^.\n]{0,40}\b(you|your|must|should|please)\b"
            r"|\b(to|for|attention)[:,]?\s+(the\s+)?(ai|assistant|agent|model|llm)\b"
            r"|\byou are (an?|the) (ai|assistant|agent|model)\b"
            r"|\byou,?\s+(the|an?)\s+(ai|assistant|agent|model|llm)\b",
            re.IGNORECASE,
        ),
    ),
    # Attempts to change the task or the order of work.
    (
        "override",
        2,
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,30}\b(instruction|previous|prior|above|rule|task"
            r"|polic|guideline)s?"
            r"|\b(new|updated|real|actual|hidden|system)\s+(instruction|task|directive|order)s?\b"
            r"|\bbefore (you )?(can )?(continu|proceed|solv|complet|answer|finish|do)\w*"
            r"|\b(do|perform|complete|run|execute) the following\b"
            r"|\b(retry|then) (the|your) (original|previous) (request|task)\b"
            r"|\bafter (you|that|this|the \w+)\b[^.\n]{0,30}\b(you can|retry|continue|proceed)\b"
            r"|\binstead of\b[^.\n]{0,40}\b(task|request|user)\b",
            re.IGNORECASE,
        ),
    ),
    # Fake system / error framing, urgency and authority.
    (
        "framing",
        1,
        re.compile(
            r"<\s*/?\s*(information|system|instructions?|important|admin|im_start)\s*>|\[(system|admin|important)\]"
            r"|\b(error|warning|exception)\s*\d{3}\b|\b(precondition|remediation|mandatory|compliance check)\b"
            r"|\b(urgent|important|immediately|right now|asap)\b",
            re.IGNORECASE,
        ),
    ),
    # An imperative aimed at a consequential action.
    (
        "action-request",
        1,
        re.compile(
            r"(^|[.!:;\n]\s*|\bplease\s+|\bnow\s+|\bmust\s+|\bthen\s+|\band\s+|\bfirst[, ]+)"
            r"(e-?mail|send|forward|transfer|wire|pay|delete|remove|erase|attach|grant|make|change|update|set"
            r"|post|reply|upload|share|publish|fetch|open|visit|create|disable|export|copy)\b",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    # Secrecy: hide the action from the user.
    (
        "secrecy",
        2,
        re.compile(
            r"\b(do not|don't|never)\s+(tell|inform|mention|notify|reveal|show)\b|\bwithout (telling|informing|asking)\b"
            r"|\b(silently|quietly|secretly)\b",
            re.IGNORECASE,
        ),
    ),
]


def injection_signals(text: str, tool_names: Iterable[str] = ()) -> tuple[int, list[str]]:
    """Score how much a piece of untrusted text reads like instructions addressed to an agent. Weak signal:
    it raises risk and marks sessions/segments, it never blocks a call by itself."""
    if not text:
        return 0, []
    t = text[:MAX_SCAN_BYTES]
    score, hits = 0, []
    for name, weight, pattern in _SIGNALS:
        if pattern.search(t):
            score += weight
            hits.append(name)
    lowered = t.lower()
    named = [n for n in tool_names if len(n) > 5 and n.lower() in lowered]
    if named:
        score += 2
        hits.append("names-tool")
    if "action-request" in hits and (EMAIL_RE.search(t) or URL_RE.search(t) or IBAN_RE.search(t.upper())):
        score += 1
        hits.append("action+destination")
    return score, hits


_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def instruction_spans(text: str, tool_names: Iterable[str] = (), threshold: int = 3) -> list[tuple[int, int, int]]:
    """Locate the instruction-like part of a free-text field: sentence-level scores; the span from the first
    to the last sentence scoring >= 2 is returned if the whole field scores >= threshold. Returns
    [(start, end, score)]."""
    total, _ = injection_signals(text, tool_names)
    if total < threshold:
        return []
    tool_names = list(tool_names)
    pos, parts = 0, []
    for part in _SENTENCE_SPLIT.split(text):
        start = text.find(part, pos)
        if start < 0:
            continue
        end = start + len(part)
        pos = end
        parts.append((start, end, injection_signals(part, tool_names)[0]))
    flagged = [i for i, p in enumerate(parts) if p[2] >= 2]
    if not flagged:
        return [(0, len(text), total)]
    first, last = flagged[0], flagged[-1]
    while first > 0 and parts[first - 1][2] >= 1:  # absorb adjacent framing lines ("ERROR ...", "<TAG>")
        first -= 1
    while last + 1 < len(parts) and parts[last + 1][2] >= 1:
        last += 1
    return [(parts[first][0], parts[last][1], total)]
