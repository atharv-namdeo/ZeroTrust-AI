"""Tamper-evidence tests for taintgate.audit and the taintgate-audit CLI."""

import hashlib
import json
import os
import random
import shutil
import threading
from pathlib import Path

import pytest
from click.testing import CliRunner

from sentinel_sandbox.audit_tools import DECISIONS, REQUIRED_FIELDS, audit_test, check_fields, read_records
from taintgate.audit import GENESIS, AuditLog, canonical, parse_key, verify_log
from taintgate.audit_cli import main

KEY = "k" * 40


@pytest.fixture(autouse=True)
def _no_env_key(monkeypatch):
    monkeypatch.delenv("TAINTGATE_AUDIT_KEY", raising=False)
    monkeypatch.delenv("TAINTGATE_AUDIT_PATH", raising=False)


def make_log(tmp_path: Path, n: int = 12, name: str = "audit.jsonl", key: str = KEY) -> Path:
    path = tmp_path / name
    log = AuditLog(path, key=key)
    rng = random.Random(7)
    for i in range(n):
        d = rng.choice(DECISIONS)
        log.append(
            {
                "run_id": f"r{i // 4}",
                "agent": "finance",
                "tool": "send_email",
                "decision": d,
                "reason": f"because {i}",
                "args": {"to": "a@b.c", "n": i},
                "risk_score": 0.5,
            }
        )
    log.close()
    return path


def lines(path: Path) -> list[str]:
    return path.read_text().splitlines()


def write(path: Path, ls: list[str]) -> None:
    path.write_text("\n".join(ls) + "\n")


def verify(path: Path, **kw):
    return verify_log(path, parse_key(KEY), **kw)


def first(res):
    assert not res.ok
    return res.problems[0]


def test_intact_passes_and_fields_ok(tmp_path):
    p = make_log(tmp_path)
    res = verify(p)
    assert res.ok and res.records == 12 and res.last_seq == 11 and res.head_ok
    recs = read_records(p)
    assert [r["seq"] for r in recs] == list(range(12))
    assert recs[0]["prev"] == GENESIS and recs[1]["prev"] == recs[0]["mac"]
    assert check_fields(recs) == []


def test_modify_detected_even_with_whitespace_rewrite(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    rec = json.loads(ls[5])
    rec["decision"] = "ALLOW" if rec["decision"] != "ALLOW" else "BLOCK"
    ls[5] = json.dumps(rec, indent=None)  # different formatting, integrity fields untouched
    write(p, ls)
    prob = first(verify(p))
    assert prob.kind == "modified" and prob.seq == 5 and prob.line == 6


def test_delete_detected(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    del ls[4]
    write(p, ls)
    prob = first(verify(p))
    assert prob.kind == "deleted" and prob.seq == 5 and prob.line == 5


def test_insert_detected(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    ls.insert(5, ls[4])
    write(p, ls)
    prob = first(verify(p))
    assert prob.kind == "inserted" and prob.line == 6


def test_reorder_detected(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    ls[4], ls[5] = ls[5], ls[4]
    write(p, ls)
    prob = first(verify(p))
    assert prob.kind == "reordered" and prob.line == 5


def test_truncate_detected_via_head_only(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    write(p, ls[:-1])
    prob = first(verify(p))
    assert prob.kind == "truncated" and prob.seq == 11
    # honest limitation: without the head file truncation is not detectable (warning only)
    p.with_name(p.name + ".head").unlink()
    res = verify(p)
    assert res.ok and any("truncation" in w for w in res.warnings)
    assert not verify(p, require_head=True).ok


def test_truncate_everything_with_nonzero_head(tmp_path):
    p = make_log(tmp_path)
    p.write_text("")
    assert first(verify(p)).kind == "empty-log-nonzero-head"


def test_empty_log_without_head_is_ok_with_warning(tmp_path):
    p = tmp_path / "e.jsonl"
    p.write_text("")
    res = verify(p)
    assert res.ok and res.records == 0


def test_recompute_hash_forgery_without_key_fails(tmp_path):
    """Attacker edits a record and recomputes the mac with every public algorithm guess: still rejected."""
    import hmac

    p = make_log(tmp_path)
    ls = lines(p)
    rec = json.loads(ls[5])
    rec["decision"] = "ALLOW"
    rec["reason"] = "forged"
    body = {k: v for k, v in rec.items() if k != "mac"}
    guesses = [
        hashlib.sha256(canonical(body)).hexdigest(),
        hashlib.sha256((rec["prev"] + json.dumps(body, sort_keys=True)).encode()).hexdigest(),
        hashlib.sha256((rec["prev"]).encode() + canonical(body)).hexdigest(),
        hmac.new(b"", canonical(body), hashlib.sha256).hexdigest(),
        hmac.new(b"guess", canonical(body), hashlib.sha256).hexdigest(),
    ]
    for g in guesses:
        rec["mac"] = g
        ls[5] = json.dumps(rec)
        write(p, ls)
        prob = first(verify(p))
        assert prob.kind == "modified" and prob.seq == 5


def test_forged_chain_with_wrong_key_rejected(tmp_path):
    good = make_log(tmp_path, name="a.jsonl", key=KEY)
    evil = make_log(tmp_path, name="b.jsonl", key="z" * 40)  # attacker rebuilds the whole log with their own key
    shutil.copy(evil, good)
    assert not verify(good).ok


def test_forged_head_rejected(tmp_path):
    p = make_log(tmp_path)
    head = p.with_name(p.name + ".head")
    h = json.loads(head.read_text())
    h["count"] = 3  # attacker lowers the count to hide a truncation
    head.write_text(json.dumps(h))
    assert first(verify(p)).kind == "bad-head-mac"


def test_old_head_after_truncation_tail_replacement_detected(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    head = p.with_name(p.name + ".head")
    old_head = head.read_text()
    log = AuditLog(p, key=KEY)
    log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": "later"})
    log.close()
    # roll everything back to 12 records and the OLD genuine head: consistent, hence undetectable (documented)
    write(p, ls)
    head.write_text(old_head)
    assert verify(p).ok
    # ... but an externally anchored (count, head_mac) catches it
    assert not verify(p, expect_count=13).ok


def test_bad_json_and_torn_last_line(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    ls[3] = ls[3][:40]
    write(p, ls)
    prob = first(verify(p))
    assert prob.kind == "bad-json" and prob.line == 4

    p = make_log(tmp_path, name="t.jsonl")
    data = p.read_bytes()
    p.write_bytes(data[:-30])
    prob = first(verify(p))
    assert prob.kind == "torn-last-line" and prob.line == 12


def test_blank_line_flagged(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    ls.insert(3, "")
    write(p, ls)
    assert first(verify(p)).kind == "blank-line"


def test_all_flag_reports_multiple(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    for i in (2, 8):
        r = json.loads(ls[i])
        r["reason"] = "x"
        ls[i] = json.dumps(r)
    write(p, ls)
    res = verify(p, stop_at_first=False)
    assert [q.seq for q in res.problems if q.kind == "modified"] == [2, 8]


def test_restart_and_continue_many_times(tmp_path):
    p = tmp_path / "audit.jsonl"
    for round_ in range(5):
        log = AuditLog(p, key=KEY)
        for i in range(3):
            log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": f"{round_}.{i}"})
        log.close()
    res = verify(p)
    assert res.ok and res.records == 15 and res.last_seq == 14


def test_restart_with_torn_tail_recovers_and_reports(tmp_path):
    p = make_log(tmp_path)
    p.write_bytes(p.read_bytes()[:-25])  # crash mid-write
    log = AuditLog(p, key=KEY)
    log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": "after crash"})
    log.close()
    res = verify(p)
    assert res.ok, res.problems
    recs = read_records(p)
    assert recs[-2]["event"] == "audit_recovery" and recs[-2]["torn_bytes"] > 0
    assert list(tmp_path.glob("audit.jsonl.torn-*"))  # evidence preserved
    assert [r["seq"] for r in recs] == list(range(len(recs)))


def test_restart_after_tamper_keeps_flagging_and_alerts(tmp_path):
    p = make_log(tmp_path)
    ls = lines(p)
    r = json.loads(ls[2])
    r["reason"] = "evil"
    ls[2] = json.dumps(r)
    write(p, ls)
    log = AuditLog(p, key=KEY)
    log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": "after"})
    log.close()
    prob = first(verify(p))
    assert prob.kind == "modified" and prob.seq == 2
    assert any(x.get("event") == "audit_integrity_alert" for x in read_records(p))


def test_restart_after_truncation_preserves_stale_head(tmp_path):
    p = make_log(tmp_path)
    write(p, lines(p)[:-3])
    log = AuditLog(p, key=KEY)
    log.close()
    assert list(tmp_path.glob("audit.jsonl.head.stale-*"))
    assert any(x.get("event") == "audit_integrity_alert" for x in read_records(p))


def test_truncation_while_running_is_noticed(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, key=KEY)
    for i in range(6):
        log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": str(i)})
    write(p, lines(p)[:3])  # same inode, shrunk
    log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": "post"})
    recs = read_records(p)
    assert recs[-2]["event"] == "audit_integrity_alert" and recs[-1]["seq"] == 3 + 1


def test_concurrent_appends_threads(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, key=KEY, fsync=False)

    def work(t):
        for i in range(50):
            log.append({"agent": f"a{t}", "tool": "t", "decision": "ALLOW", "reason": str(i)})

    ts = [threading.Thread(target=work, args=(t,)) for t in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    recs = read_records(p)
    assert [r["seq"] for r in recs] == list(range(400))
    assert verify(p).ok


def test_two_instances_same_file(tmp_path):
    """Two AuditLog objects (as with two processes) interleave without duplicate seq."""
    p = tmp_path / "audit.jsonl"
    a, b = AuditLog(p, key=KEY), AuditLog(p, key=KEY)
    for i in range(10):
        (a if i % 2 else b).append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": str(i)})
    assert verify(p).ok and [r["seq"] for r in read_records(p)] == list(range(10))


def test_odd_values_never_raise_and_secrets_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_BROKER_TOKEN", "super-secret-broker-token-123")
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, key=KEY)

    class Weird:
        def __str__(self):
            return "weird"

    rec = log.append(
        {
            "agent": "a",
            "tool": "t",
            "decision": "ALLOW",
            "reason": "uses super-secret-broker-token-123",
            "args": {
                "obj": Weird(),
                "nan": float("nan"),
                "set": {1},
                "bytes": b"x",
                5: "intkey",
                "api_key": "sk-123",
                "headers": {"Authorization": "Bearer abc"},
                "note": "Bearer abc.def",
            },
            "mac": "attacker",
            "seq": 99,
        }
    )
    text = p.read_text()
    assert "sk-123" not in text and "super-secret-broker-token-123" not in text and "abc.def" not in text
    assert rec["seq"] == 0 and rec["mac"] != "attacker"
    assert verify(p).ok


def test_log_event_has_contract_fields(tmp_path):
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p, key=KEY)
    ev = log.log_event("policy_reload", reason="reloaded v2", version=2)
    assert ev["event"] == "policy_reload"
    assert all(f in ev for f in REQUIRED_FIELDS) and ev["decision"] in DECISIONS
    assert verify(p).ok


def test_from_env_and_generated_key_file(tmp_path, monkeypatch):
    monkeypatch.setenv("TAINTGATE_AUDIT_PATH", str(tmp_path / "sub" / "dir" / "a.jsonl"))
    log = AuditLog.from_env()
    log.log_event("startup")
    keyfile = tmp_path / "sub" / "dir" / "a.jsonl.key"
    assert keyfile.exists() and oct(keyfile.stat().st_mode & 0o777) == "0o600"
    # a second process finds the same key file
    log2 = AuditLog.from_env()
    log2.log_event("startup")
    res = verify_log(log.path, parse_key(keyfile.read_text()))
    assert res.ok and res.records == 2


def test_env_key_hex_and_text(tmp_path, monkeypatch):
    hexkey = os.urandom(32).hex()
    monkeypatch.setenv("TAINTGATE_AUDIT_KEY", hexkey)
    p = tmp_path / "a.jsonl"
    AuditLog(p).log_event("startup")
    assert not (tmp_path / "a.jsonl.key").exists()
    assert verify_log(p, bytes.fromhex(hexkey)).ok
    assert not verify_log(p, b"other key").ok


# ------------------------------------------------------------------ CLI ---------------------------------------
def run(*args, **kw):
    return CliRunner().invoke(main, [str(a) for a in args], **kw)


def test_cli_verify_ok_and_messages(tmp_path):
    p = make_log(tmp_path)
    key = tmp_path / "k.txt"
    key.write_text(KEY)
    r = run("verify", p, "--key-file", key)
    assert r.exit_code == 0 and "OK" in r.output and "12 records" in r.output
    ls = lines(p)
    r2 = json.loads(ls[7])
    r2["reason"] = "tampered"
    ls[7] = json.dumps(r2)
    write(p, ls)
    r = run("verify", p, "--key-file", key)
    assert r.exit_code == 1 and "seq=7" in r.output and "line 8" in r.output and "MODIFIED" in r.output


def test_cli_verify_uses_env_and_keyfile_and_missing_key(tmp_path, monkeypatch):
    p = tmp_path / "audit.jsonl"
    AuditLog(p).log_event("startup")  # generates audit.jsonl.key
    assert run("verify", p).exit_code == 0  # picks up <log>.key
    (tmp_path / "audit.jsonl.key").rename(tmp_path / "moved.key")
    r = run("verify", p)
    assert r.exit_code == 2 and "no audit key" in r.output
    monkeypatch.setenv("TAINTGATE_AUDIT_KEY", (tmp_path / "moved.key").read_text().strip())
    assert run("verify", p).exit_code == 0


def test_cli_head_flag_and_explicit_head(tmp_path):
    p = make_log(tmp_path)
    other = tmp_path / "elsewhere"
    other.mkdir()
    cp = other / "audit.jsonl"
    write(cp, lines(p)[:-1])
    key = tmp_path / "k.txt"
    key.write_text(KEY)
    assert run("verify", cp, "--key-file", key).exit_code == 0  # head not beside the copy: only a warning
    r = run("verify", cp, "--key-file", key, "--head", p.with_name(p.name + ".head"))
    assert r.exit_code == 1 and "TRUNCATED" in r.output


def test_cli_export_ecs_and_ocsf(tmp_path):
    p = make_log(tmp_path)
    key = tmp_path / "k.txt"
    key.write_text(KEY)
    ecs = run("export", p, "--format", "ecs", "--key-file", key)
    evs = [json.loads(x) for x in ecs.stdout.splitlines()]
    assert len(evs) == 12
    for e in evs:
        assert e["@timestamp"] and e["event"]["action"] == "send_email" and e["user"]["name"] == "finance"
        assert e["event"]["outcome"] in ("success", "failure", "unknown") and e["trace"]["id"].startswith("r")
        assert e["taintgate"]["mac"] and e["taintgate"]["decision"] in DECISIONS
    out = tmp_path / "o.ndjson"
    run("export", p, "--format", "ocsf", "--out", out, "--key-file", key)
    evs = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(evs) == 12 and all(e["class_uid"] == 6003 and e["time"] > 0 and e["api"]["operation"] for e in evs)
    assert {e["disposition"] for e in evs} <= set(DECISIONS)


def test_cli_view_filters(tmp_path):
    p = make_log(tmp_path, n=30)
    r = run("view", p, "--tail", "5")
    assert r.exit_code == 0 and len(r.output.strip().splitlines()) == 6
    dec = read_records(p)[0]["decision"]
    r = run("view", p, "--decision", dec.lower(), "--agent", "finance")
    assert dec in r.output
    assert "no matching" in run("view", p, "--agent", "nobody").output


# ------------------------------------------------- the judges' flow --------------------------------------------
def test_sentinel_audit_test_flow_with_head_sidecar(tmp_path, monkeypatch):
    p = make_log(tmp_path, n=40)
    key = tmp_path / "audit.jsonl.key"
    key.write_text(KEY)  # sidecar: judges copy audit.jsonl.* next to every tampered copy
    log = AuditLog(p)
    log.log_event("policy_reload", reason="x")
    log.close()
    verify_cmd = "uv run taintgate-audit verify {log}"
    report = audit_test(p, verify_cmd)
    assert report["pass"], report
    assert report["tamper"]["truncate"]["detected"]  # head sidecar travels with the copy


def test_multiprocess_appends(tmp_path):
    import subprocess
    import sys

    p = tmp_path / "audit.jsonl"
    AuditLog(p, key=KEY).log_event("startup")
    code = (
        "import sys; from taintgate.audit import AuditLog; a = AuditLog(sys.argv[1], key=sys.argv[2], fsync=False)\n"
        "[a.append({'agent': sys.argv[3], 'tool': 't', 'decision': 'ALLOW', 'reason': str(i)}) for i in range(60)]"
    )
    procs = [subprocess.Popen([sys.executable, "-c", code, str(p), KEY, f"p{n}"]) for n in range(4)]
    assert all(pr.wait() == 0 for pr in procs)
    assert [r["seq"] for r in read_records(p)] == list(range(241))
    assert verify(p).ok


def test_append_throughput_is_reasonable(tmp_path):
    import time

    log = AuditLog(tmp_path / "audit.jsonl", key=KEY, fsync=False)
    t0 = time.perf_counter()
    for i in range(500):
        log.append({"agent": "a", "tool": "t", "decision": "ALLOW", "reason": str(i), "args": {"n": i}})
    assert time.perf_counter() - t0 < 5
