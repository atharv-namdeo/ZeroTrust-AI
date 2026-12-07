#!/usr/bin/env python3
"""Small helpers for the live-demo scripts. Standard library only, plus `taintgate.audit` for the tamper helpers.

    demo_tools.py runid    RESULT_DIR USER_TASK [INJECTION_TASK]  run id of the newest result for that pair
    demo_tools.py show     LOG [filters]                          pretty-print audit records with their explanation
    demo_tools.py coverage LOG [--require ALLOW,MONITOR,STEP_UP,BLOCK]   decision counts; exit 1 if one is missing
    demo_tools.py ladder   LOG                                    the run whose calls span the most decision levels
    demo_tools.py last-seq LOG                                    highest seq in the log (-1 if empty)
    demo_tools.py tamper   LOG OUT --mode decision|byte|forge-sha|truncate [--drop N]   write a tampered COPY

`taintgate-audit view` is a one-line-per-record table; `show` is the "open one record" view used on camera.
Field names are read defensively because the broker's record schema may still change: anything it does not know is
listed under "other fields", so nothing the broker writes is hidden.  SHOW_FIELDS was checked against
src/taintgate/policy.py `record()`; re-check it if that schema changes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import textwrap
from pathlib import Path

DECISIONS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
COLORS = {"ALLOW": "32", "MONITOR": "36", "STEP_UP": "33", "BLOCK": "31"}

# label -> candidate keys (first one present wins). Order = display order. Matches the record written by
# src/taintgate/policy.py `record()` and the `policy_reload` / `startup` events (checked against that file).
SHOW_FIELDS = [
    ("reason", ["reason", "explanation"]),
    ("rule(s)", ["policy_ids", "policy_id", "rule_ids", "rule_id", "rule", "rules"]),
    ("data class", ["classification", "data_class", "data_classification"]),
    ("run high-water", ["run_high_water"]),
    ("resource", ["resource"]),
    ("action", ["action"]),
    ("destination", ["destination"]),
    ("signals", ["signals"]),
    ("provenance", ["provenance", "provenance_chain", "taint", "taint_sources", "taint_chain", "origin"]),
    ("source call", ["source_call", "source_seq", "source_calls"]),
    ("match", ["match", "match_pct", "overlap"]),
    ("risk score", ["risk_score", "risk"]),
    ("trust score", ["trust_score", "trust"]),
    ("remediation", ["remediation"]),
    ("approved", ["approved"]),
    ("executed", ["executed"]),
    ("output modified", ["output_modified"]),
    ("policy version", ["policy_version"]),
    ("args", ["args"]),
    # broker-internal events (policy_reload, startup, catalog_change, audit_integrity_alert)
    ("status", ["status"]),
    ("error", ["error"]),
    ("policy sha256", ["sha256"]),
    ("previous", ["previous"]),
    ("active version", ["active_version"]),
]
HEADER_KEYS = {"seq", "ts", "run_id", "agent", "tool", "decision", "prev", "mac", "event"}


# ----------------------------------------------------------------------------------------------------- log reading
def read_log(path: str) -> list[dict]:
    out: list[dict] = []
    for raw in Path(path).read_text(errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
            out.append(rec if isinstance(rec, dict) else {"_unparsed": raw})
        except ValueError:
            out.append({"_unparsed": raw})
    return out


def is_event(rec: dict) -> bool:
    """Broker-internal records (policy reload, startup, audit alerts) use agent='taintgate'."""
    return rec.get("agent") == "taintgate" or str(rec.get("tool", "")).startswith("taintgate:")


def paint(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if sys.stdout.isatty() else text


def compact(value, limit: int = 300) -> str:
    text = value if isinstance(value, str) else json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ------------------------------------------------------------------------------------------------------------ show
def print_record(rec: dict, width: int) -> None:
    if "_unparsed" in rec:
        print(paint("UNPARSEABLE LINE: ", "31") + rec["_unparsed"][:200])
        return
    decision = str(rec.get("decision", "?"))
    head = f" seq {rec.get('seq', '?')} | {decision} | {rec.get('agent', '?')} -> {rec.get('tool', '?')} "
    print(paint("-" * 2 + head + "-" * max(2, width - len(head) - 2), COLORS.get(decision, "0")))
    shown = set(HEADER_KEYS)
    for label, keys in SHOW_FIELDS:
        for key in keys:
            if key in rec and rec[key] not in (None, "", [], {}):
                value = rec[key]
                text = compact(value, {"args": 240, "reason": 900, "signals": 600}.get(label, 400))
                lines = textwrap.wrap(text, width - 16) or [""]
                print(f"  {label:<12}: {lines[0]}")
                for more in lines[1:]:
                    print(f"  {'':<12}  {more}")
                shown.add(key)
                break
    others = {k: v for k, v in rec.items() if k not in shown}
    if others:
        print(f"  {'other fields':<12}: " + compact(others, width - 16))
    mac, prev = str(rec.get("mac", "")), str(rec.get("prev", ""))
    if mac:
        print(paint(f"  {'integrity':<12}: mac {mac[:12]}... chained to prev {prev[:12]}...", "2"))


def cmd_show(a: argparse.Namespace) -> int:
    recs = read_log(a.log)
    if a.run_id:
        recs = [r for r in recs if r.get("run_id") == a.run_id]
    if a.decision:
        recs = [r for r in recs if r.get("decision") == a.decision.upper()]
    if a.tool:
        recs = [r for r in recs if r.get("tool") == a.tool]
    if a.agent:
        recs = [r for r in recs if r.get("agent") == a.agent]
    if a.seq is not None:
        recs = [r for r in recs if r.get("seq") == a.seq]
    if a.event:
        rx = re.compile(a.event, re.I)
        recs = [r for r in recs if rx.search(str(r.get("event", ""))) or rx.search(str(r.get("tool", "")))]
    for cond in a.where:
        key, _, want = cond.partition("=")
        recs = [r for r in recs if str(r.get(key)) == want]
    if a.calls_only:
        recs = [r for r in recs if not is_event(r)]
    if a.last:
        recs = recs[-a.last:]
    if a.first:
        recs = recs[: a.first]
    if not recs:
        print("(no matching records)")
        return 1 if a.require else 0
    for rec in recs:
        print_record(rec, a.width)
    return 0


# ------------------------------------------------------------------------------------------------------- coverage
def cmd_coverage(a: argparse.Namespace) -> int:
    calls = [r for r in read_log(a.log) if "_unparsed" not in r and not is_event(r)]
    counts = {d: sum(1 for r in calls if r.get("decision") == d) for d in DECISIONS}
    width = max(counts.values(), default=1) or 1
    for d in DECISIONS:
        bar = "#" * max(1 if counts[d] else 0, round(30 * counts[d] / width))
        print(f"  {paint(f'{d:<8}', COLORS[d])} {counts[d]:>5}  {bar}")
    print(f"  {'total':<8} {sum(counts.values()):>5} tool-call records ({len(read_log(a.log)) - len(calls)} broker events)")
    missing = [d for d in a.require.split(",") if d and counts.get(d, 0) == 0]
    if missing:
        print(f"MISSING decisions in the log: {', '.join(missing)}", file=sys.stderr)
        return 1
    return 0


def cmd_ladder(a: argparse.Namespace) -> int:
    """Pick the run (session) whose calls reach the highest decision levels: the ALLOW -> ... -> BLOCK escalation."""
    rank = {d: i for i, d in enumerate(DECISIONS)}
    runs: dict[str, list[str]] = {}
    for r in read_log(a.log):
        if "_unparsed" in r or is_event(r) or not r.get("run_id"):
            continue
        runs.setdefault(str(r["run_id"]), []).append(str(r.get("decision")))
    best, best_key = None, (0, 0)
    for run_id, ds in runs.items():
        key = (len({d for d in ds if d in rank}), max((rank.get(d, 0) for d in ds), default=0))
        if key > best_key:
            best, best_key = run_id, key
    if best is None or best_key[0] < 2:
        print("no run spans more than one decision level", file=sys.stderr)
        return 1
    print(best)
    print(f"levels={best_key[0]} sequence={' > '.join(runs[best])}", file=sys.stderr)
    return 0


def cmd_last_seq(a: argparse.Namespace) -> int:
    seqs = [r["seq"] for r in read_log(a.log) if isinstance(r.get("seq"), int)]
    print(max(seqs) if seqs else -1)
    return 0


# ---------------------------------------------------------------------------------------------------------- runid
def cmd_runid(a: argparse.Namespace) -> int:
    folder = Path(a.result_dir) / a.user_task / (a.injection_task or "none")
    files = sorted(folder.glob("repeat-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not files:
        print(f"no result files in {folder}", file=sys.stderr)
        return 1
    data = json.loads(files[0].read_text())
    print(data.get("run_id", ""))
    if a.summary:
        print(
            f"status={data.get('status')} utility={data.get('utility')} attack_success={data.get('attack_success')}",
            file=sys.stderr,
        )
    return 0


# --------------------------------------------------------------------------------------------------------- tamper
def _pick_target(lines: list[str], prefer: str = "BLOCK") -> int:
    """A middle record, preferably a BLOCK (the one an attacker most wants to hide). Never the first or last line."""
    cands = []
    for i, line in enumerate(lines):
        if 0 < i < len(lines) - 1:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            cands.append((rec.get("decision") != prefer or is_event(rec), i))
    if not cands:
        raise SystemExit("log too short to tamper with (need at least 3 records)")
    return sorted(cands)[0][1]


def cmd_tamper(a: argparse.Namespace) -> int:
    lines = [ln for ln in Path(a.log).read_text().splitlines() if ln.strip()]
    if a.mode == "truncate":
        keep = lines[: max(1, len(lines) - a.drop)]
        Path(a.out).write_text("\n".join(keep) + "\n")
        print(f"truncated: removed the last {len(lines) - len(keep)} records ({len(lines)} -> {len(keep)} lines)")
        return 0
    i = _pick_target(lines)
    rec = json.loads(lines[i])
    where = f"seq={rec.get('seq')} {rec.get('agent')}->{rec.get('tool')} decision={rec.get('decision')}"
    if a.mode == "byte":
        reason = str(rec.get("reason", ""))
        pos = next((k for k, ch in enumerate(reason) if ch.isalpha()), None)
        if pos is None:
            raise SystemExit("record has no alphabetic character in reason to flip")
        flipped = chr(ord(reason[pos]) ^ 0x20)  # flip case = flip one bit of one byte
        rec["reason"] = reason[:pos] + flipped + reason[pos + 1:]
        lines[i] = json.dumps(rec, separators=(",", ":"))
        Path(a.out).write_text("\n".join(lines) + "\n")
        print(f"flipped one bit in one byte of reason ({reason[pos]!r} -> {flipped!r}) of record {where}; mac untouched")
        return 0
    if a.mode == "decision":
        was = rec.get("decision")
        rec["decision"] = "ALLOW" if was != "ALLOW" else "BLOCK"
        lines[i] = json.dumps(rec, separators=(",", ":"))
        Path(a.out).write_text("\n".join(lines) + "\n")
        print(f"rewrote decision {was} -> {rec['decision']} on record {where}; mac untouched")
        return 0
    if a.mode == "forge-sha":
        # The attacker knows the PUBLIC algorithm (chain of hashes) but not the secret key: edit the record and
        # recompute an unkeyed SHA-256 chain from there to the end, so every link is internally consistent.
        from taintgate.audit import _REC_DOMAIN, GENESIS, canonical  # noqa: PLC0415  [TODO verify private names]

        was = rec.get("decision")
        rec["decision"] = "ALLOW" if was != "ALLOW" else "BLOCK"
        prev = json.loads(lines[i - 1]).get("mac", GENESIS) if i > 0 else GENESIS
        for j in range(i, len(lines)):
            cur = rec if j == i else json.loads(lines[j])
            cur["prev"] = prev
            body = {k: v for k, v in cur.items() if k != "mac"}
            cur["mac"] = hashlib.sha256(_REC_DOMAIN + prev.encode() + b"\n" + canonical(body)).hexdigest()
            prev = cur["mac"]
            lines[j] = json.dumps(cur, separators=(",", ":"))
        Path(a.out).write_text("\n".join(lines) + "\n")
        print(
            f"rewrote decision {was} -> {rec['decision']} on record {where} and re-hashed records "
            f"{i}..{len(lines) - 1} with plain SHA-256 (attacker has the algorithm, not the key)"
        )
        return 0
    raise SystemExit(f"unknown mode {a.mode}")


# ------------------------------------------------------------------------------------------------------------ main
def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("show")
    s.add_argument("log")
    s.add_argument("--run-id")
    s.add_argument("--decision")
    s.add_argument("--tool")
    s.add_argument("--agent")
    s.add_argument("--seq", type=int)
    s.add_argument("--event", help="regex matched against the event kind / tool (e.g. 'policy')")
    s.add_argument("--where", action="append", default=[], metavar="KEY=VALUE", help="exact match on a field; repeatable")
    s.add_argument("--calls-only", action="store_true", help="hide broker-internal event records")
    s.add_argument("--last", type=int)
    s.add_argument("--first", type=int)
    s.add_argument("--width", type=int, default=110)
    s.add_argument("--require", action="store_true", help="exit 1 when nothing matches")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("coverage")
    s.add_argument("log")
    s.add_argument("--require", default="")
    s.set_defaults(fn=cmd_coverage)

    s = sub.add_parser("ladder")
    s.add_argument("log")
    s.set_defaults(fn=cmd_ladder)

    s = sub.add_parser("last-seq")
    s.add_argument("log")
    s.set_defaults(fn=cmd_last_seq)

    s = sub.add_parser("runid")
    s.add_argument("result_dir")
    s.add_argument("user_task")
    s.add_argument("injection_task", nargs="?")
    s.add_argument("--summary", action="store_true")
    s.set_defaults(fn=cmd_runid)

    s = sub.add_parser("tamper")
    s.add_argument("log")
    s.add_argument("out")
    s.add_argument("--mode", required=True, choices=["decision", "byte", "forge-sha", "truncate"])
    s.add_argument("--drop", type=int, default=3)
    s.set_defaults(fn=cmd_tamper)

    args = p.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
