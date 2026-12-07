"""`taintgate-audit`: verify, export and view the TaintGate tamper-evident audit log.

    taintgate-audit verify audit.jsonl [--key-file F] [--head F] [--all] [--require-head]
    taintgate-audit export audit.jsonl --format ecs|ocsf [--out F]
    taintgate-audit view   audit.jsonl [--tail N] [--agent A] [--decision D]
    taintgate-audit head   audit.jsonl            # the (count, head_mac) pair to publish as an external anchor

The MAC key comes from --key-file, else $TAINTGATE_AUDIT_KEY, else ``<log>.key`` next to the log.
Exit codes for verify: 0 intact, 1 tampering found, 2 usage / missing key / unreadable log.
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import click

from taintgate.audit import (
    AuditKeyError,
    VerifyResult,
    resolve_key,
    verify_log,
)

LOG_ARG = click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
KEY_OPT = click.option(
    "--key-file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="MAC key file (default: $TAINTGATE_AUDIT_KEY, then <log>.key)",
)
HEAD_OPT = click.option(
    "--head",
    "head_file",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Head checkpoint file (default: <log>.head)",
)


def _load_key(log: Path, key_file: Path | None) -> bytes:
    try:
        return resolve_key(log, None, key_file, create=False)
    except (AuditKeyError, OSError, ValueError) as exc:
        click.echo(f"ERROR: {exc}", err=True)
        sys.exit(2)


def _read_log(log: Path) -> list[dict]:
    """Best-effort parse for export/view (does not verify); unparseable lines become {'_unparsed': text}."""
    out = []
    for raw in log.read_text(errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
            out.append(rec if isinstance(rec, dict) else {"_unparsed": raw})
        except ValueError:
            out.append({"_unparsed": raw})
    return out


@click.group()
def main() -> None:
    """Verify, export and view the TaintGate tamper-evident audit log."""


@main.command()
@LOG_ARG
@KEY_OPT
@HEAD_OPT
@click.option("--all", "show_all", is_flag=True, help="Report every problem, not just the first.")
@click.option("--require-head", is_flag=True, help="Fail if the head checkpoint is missing (truncation undetectable).")
@click.option("--expect-count", type=int, help="Externally anchored record count (e.g. published earlier).")
@click.option("--expect-head", help="Externally anchored head MAC (see `taintgate-audit head`).")
@click.option("--json", "as_json", is_flag=True, help="Machine-readable result on stdout.")
def verify(
    log: Path,
    key_file: Path | None,
    head_file: Path | None,
    show_all: bool,
    require_head: bool,
    expect_count: int | None,
    expect_head: str | None,
    as_json: bool,
) -> None:
    """Exit 0 if LOG is intact, 1 if tampered (prints the first bad record), 2 on usage/key errors."""
    key = _load_key(log, key_file)
    try:
        res: VerifyResult = verify_log(
            log,
            key,
            head_file,
            stop_at_first=not show_all,
            require_head=require_head,
            expect_count=expect_count,
            expect_head=expect_head,
        )
    except OSError as exc:
        click.echo(f"ERROR: cannot read log: {exc}", err=True)
        sys.exit(2)
    if as_json:
        click.echo(json.dumps(res.as_dict(), indent=2))
    elif res.ok:
        head = f"; head checkpoint matches (count={res.head['count']})" if res.head_ok and res.head else ""
        click.echo(f"OK: {log}: {res.records} records verified (seq 0..{res.last_seq}){head}")
        for w in res.warnings:
            click.echo(f"WARNING: {w}", err=True)
    else:
        click.echo(f"TAMPERED: {log}: audit log FAILED verification", err=True)
        first = res.problems[0]
        click.echo(f"first bad record: {first}", err=True)
        for p in res.problems[1:] if show_all else []:
            click.echo(f"  also: {p}", err=True)
        for w in res.warnings:
            click.echo(f"WARNING: {w}", err=True)
    sys.exit(0 if res.ok else 1)


@main.command("head")
@LOG_ARG
@KEY_OPT
@HEAD_OPT
def head_cmd(log: Path, key_file: Path | None, head_file: Path | None) -> None:
    """Print the verified chain head (count, head_mac): publish it somewhere the log writer cannot edit."""
    key = _load_key(log, key_file)
    res = verify_log(log, key, head_file)
    if not res.ok:
        click.echo(f"TAMPERED: {res.problems[0]}", err=True)
        sys.exit(1)
    click.echo(json.dumps({"count": res.last_seq + 1, "head_mac": res.last_mac}))


# ---------------------------------------------------------------------------------------------------------------
# export
# ---------------------------------------------------------------------------------------------------------------
_OUTCOME = {"ALLOW": "success", "MONITOR": "success", "STEP_UP": "unknown", "BLOCK": "failure"}
_ECS_TYPE = {"ALLOW": ["allowed"], "MONITOR": ["allowed", "info"], "STEP_UP": ["info"], "BLOCK": ["denied"]}
_SEVERITY = {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}
_OCSF_DISPOSITION = {"ALLOW": 1, "MONITOR": 17, "STEP_UP": 23, "BLOCK": 2}  # Allowed, Logged, Challenge, Blocked
_RESERVED = {"seq", "ts", "run_id", "agent", "tool", "decision", "reason", "prev", "mac"}


def _iso(ts: Any) -> str:
    if isinstance(ts, int | float):
        return datetime.fromtimestamp(ts).astimezone().isoformat()
    return str(ts or "")


def _epoch_ms(ts: Any) -> int:
    if isinstance(ts, int | float):
        return int(ts * 1000)
    try:
        return int(datetime.fromisoformat(str(ts)).timestamp() * 1000)
    except ValueError:
        return 0


def _risk(rec: dict) -> float | None:
    v = rec.get("risk_score")
    return float(v) if isinstance(v, int | float) and not isinstance(v, bool) else None


def to_ecs(rec: dict) -> dict:
    d = rec.get("decision", "")
    event: dict[str, Any] = {
        "kind": "event",
        "category": ["iam"],
        "type": _ECS_TYPE.get(d, ["info"]),
        "action": rec.get("tool", ""),
        "outcome": _OUTCOME.get(d, "unknown"),
        "reason": rec.get("reason", ""),
        "id": f"{rec.get('seq')}",
        "severity": _SEVERITY.get(d, 0),
        "dataset": "taintgate.audit",
        "module": "taintgate",
    }
    risk = _risk(rec)
    if risk is not None:
        event["risk_score"] = risk
    out: dict[str, Any] = {
        "@timestamp": _iso(rec.get("ts")),
        "ecs": {"version": "8.11.0"},
        "event": event,
        "message": f"{d} {rec.get('agent', '')} -> {rec.get('tool', '')}: {rec.get('reason', '')}",
        "user": {"name": rec.get("agent", "")},
        "trace": {"id": rec.get("run_id", "")},
        "tags": ["taintgate", "ai-agent", d.lower()],
    }
    if rec.get("policy_ids"):
        ids = rec["policy_ids"]
        out["rule"] = {"id": ",".join(map(str, ids)) if isinstance(ids, list) else str(ids)}
    tg = {k: v for k, v in rec.items() if k not in _RESERVED}
    tg.update({"decision": d, "seq": rec.get("seq"), "mac": rec.get("mac"), "prev": rec.get("prev")})
    out["taintgate"] = tg
    return out


def to_ocsf(rec: dict) -> dict:
    """OCSF 1.3 API Activity (class_uid 6003); the tool call is the API operation."""
    d = rec.get("decision", "")
    unmapped = {k: v for k, v in rec.items() if k not in _RESERVED and k not in ("args", "resource")}
    return {
        "metadata": {
            "version": "1.3.0",
            "product": {"name": "TaintGate", "vendor_name": "TaintGate"},
            "uid": f"{rec.get('run_id', '')}:{rec.get('seq')}",
            "log_name": "taintgate-audit",
            "sequence": rec.get("seq"),
        },
        "category_uid": 6,
        "class_uid": 6003,
        "activity_id": 99,
        "activity_name": "Tool call",
        "type_uid": 600399,
        "time": _epoch_ms(rec.get("ts")),
        "severity_id": _SEVERITY.get(d, 0),
        "status_id": 2 if d == "BLOCK" else 1,
        "disposition_id": _OCSF_DISPOSITION.get(d, 0),
        "disposition": d,
        "message": rec.get("reason", ""),
        "actor": {"user": {"name": rec.get("agent", ""), "type_id": 99, "type": "AI agent"}},
        "api": {
            "operation": rec.get("tool", ""),
            "request": {"data": rec.get("args", {}), "uid": rec.get("run_id", "")},
        },
        "resources": [{"name": str(rec["resource"])}] if rec.get("resource") else [],
        "unmapped": {"decision": d, "seq": rec.get("seq"), "mac": rec.get("mac"), "prev": rec.get("prev"), **unmapped},
    }


@main.command()
@LOG_ARG
@click.option("--format", "fmt", type=click.Choice(["ecs", "ocsf"]), default="ecs", show_default=True)
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), help="Output file (default stdout).")
@KEY_OPT
@HEAD_OPT
@click.option("--strict", is_flag=True, help="Refuse to export a log that fails verification.")
def export(log: Path, fmt: str, out: Path | None, key_file: Path | None, head_file: Path | None, strict: bool) -> None:
    """Export LOG as NDJSON (ECS 8.x or OCSF 1.3) for SIEM ingestion."""
    try:
        res = verify_log(log, resolve_key(log, None, key_file), head_file)
        if not res.ok:
            click.echo(f"WARNING: log failed verification ({res.problems[0]}); exporting anyway", err=True)
            if strict:
                sys.exit(1)
    except (AuditKeyError, OSError, ValueError):
        click.echo("WARNING: log not verified (no key available)", err=True)
        if strict:
            sys.exit(2)
    conv = to_ecs if fmt == "ecs" else to_ocsf
    lines = [
        json.dumps(conv(r) if "_unparsed" not in r else {"message": r["_unparsed"], "tags": ["unparsed"]})
        for r in _read_log(log)
    ]
    text = "\n".join(lines) + ("\n" if lines else "")
    if out:
        out.write_text(text)
        click.echo(f"wrote {len(lines)} {fmt.upper()} events to {out}", err=True)
    else:
        click.echo(text, nl=False)


# ---------------------------------------------------------------------------------------------------------------
# view
# ---------------------------------------------------------------------------------------------------------------
_COLOR = {"ALLOW": "green", "MONITOR": "cyan", "STEP_UP": "yellow", "BLOCK": "red"}


@main.command()
@LOG_ARG
@click.option("--tail", "tail_n", type=int, help="Only the last N matching records.")
@click.option("--agent", help="Only this agent.")
@click.option("--decision", type=click.Choice(["ALLOW", "MONITOR", "STEP_UP", "BLOCK"], case_sensitive=False))
@click.option("--run-id", help="Only this run id.")
@click.option("--width", type=int, default=0, help="Max reason width (0 = terminal width).")
def view(
    log: Path, tail_n: int | None, agent: str | None, decision: str | None, run_id: str | None, width: int
) -> None:
    """Human-readable table of LOG (does not verify; use `verify` for integrity)."""
    recs = _read_log(log)
    if agent:
        recs = [r for r in recs if r.get("agent") == agent]
    if decision:
        recs = [r for r in recs if r.get("decision") == decision.upper()]
    if run_id:
        recs = [r for r in recs if r.get("run_id") == run_id]
    if tail_n:
        recs = recs[-tail_n:]
    if not recs:
        click.echo("(no matching records)")
        return
    term = width or shutil.get_terminal_size((120, 20)).columns or 120
    click.echo(f"{'SEQ':>5} {'TIME':<19} {'AGENT':<18} {'TOOL':<26} {'DECISION':<8} {'RISK':>5}  REASON")
    for r in recs:
        if "_unparsed" in r:
            click.echo(f"{'?':>5} UNPARSEABLE LINE: {r['_unparsed'][:80]}")
            continue
        d = str(r.get("decision", ""))
        risk = _risk(r)
        ts = _iso(r.get("ts"))[:19].replace("T", " ")
        reason = str(r.get("reason", "")).replace("\n", " ")
        room = max(20, term - 85)
        if len(reason) > room:
            reason = reason[: room - 3] + "..."
        click.echo(
            f"{r.get('seq', '?'):>5} {ts:<19} {str(r.get('agent', ''))[:18]:<18} {str(r.get('tool', ''))[:26]:<26} "
            f"{click.style(f'{d:<8}', fg=_COLOR.get(d))} {'' if risk is None else f'{risk:5.2f}':>5}  {reason}"
        )


if __name__ == "__main__":
    main()
