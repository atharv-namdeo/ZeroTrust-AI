"""Cheap tests for the stdlib SOC dashboard server and the demo-data generator."""

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from taintgate.dashboard import sample
from taintgate.dashboard.server import CSRF_HEADER, CSRF_VALUE, App, serve


def _write(path: Path, recs: list[dict], raw_tail: str = "") -> None:
    path.write_text("".join(json.dumps(r) + "\n" for r in recs) + raw_tail)


@pytest.fixture
def demo_log(tmp_path):
    path = tmp_path / "audit.jsonl"
    _write(path, sample.finalize(sample.generate(seed=3)))
    return path


@pytest.fixture
def server(demo_log):
    app = App(demo_log, verify_cmd="definitely-not-a-real-verifier {log}")
    httpd = serve(app, "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", demo_log
    httpd.shutdown()
    httpd.server_close()


def get(url: str, **kw):
    req = urllib.request.Request(url, **kw)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def jget(url: str, **kw):
    status, _, body = get(url, **kw)
    return status, json.loads(body)


def test_sample_shape():
    recs = sample.finalize(sample.generate(seed=1))
    calls = [r for r in recs if "event" not in r]
    assert 130 <= len(recs) <= 175
    assert [r["seq"] for r in recs] == list(range(len(recs)))
    assert {r["decision"] for r in calls} == {"ALLOW", "MONITOR", "STEP_UP", "BLOCK"}
    assert len({r["run_id"] for r in calls}) >= 12
    assert {"finance", "hr", "cloudops", "secinv", "support"} <= {r["agent"] for r in calls}
    assert any(r.get("event") == "policy_reload" for r in recs)
    assert all(r["reason"] for r in recs)
    by_seq = {r["seq"]: r for r in recs}
    for r in recs:  # provenance references only earlier, existing calls
        for p in r.get("provenance", []):
            assert p["seq"] < r["seq"] and p["seq"] in by_seq


def test_index_page_is_self_contained(server):
    base, _ = server
    status, headers, body = get(base + "/")
    html = body.decode()
    assert status == 200 and "TaintGate SOC" in html
    assert "__NONCE__" not in html
    assert "nonce-" in headers["Content-Security-Policy"]
    assert 'src="http' not in html and 'href="http' not in html and "@import" not in html  # no CDN


def test_events_incremental_and_filters(server):
    base, log = server
    status, j = jget(base + "/api/events?since=-1&limit=50")
    assert status == 200 and len(j["events"]) == 50 and j["has_more"] and j["next"] == 49
    status, j2 = jget(base + f"/api/events?since={j['next']}&limit=5000")
    assert j2["events"][0]["seq"] == 50 and not j2["has_more"]
    total = j2["total"]
    # appending is picked up without a restart
    with open(log, "a") as fh:
        fh.write(
            json.dumps(
                {"seq": total, "ts": 1, "run_id": "r", "agent": "x", "tool": "t", "decision": "BLOCK", "reason": "y"}
            )
            + "\n"
        )
    _, j3 = jget(base + f"/api/events?since={j2['next']}")
    assert [e["seq"] for e in j3["events"]] == [total]
    _, blocked = jget(base + "/api/events?since=-1&limit=5000&decision=block")
    assert blocked["events"] and {e["decision"] for e in blocked["events"]} == {"BLOCK"}
    assert jget(base + "/api/events?since=abc")[0] == 400


def test_stats_and_tolerance(server):
    base, log = server
    with open(log, "a") as fh:  # garbage, a partial last line, odd decision case, missing optional fields
        fh.write("this is not json\n[1,2]\n")
        fh.write(
            json.dumps({"seq": 999, "run_id": "", "agent": "a", "tool": "t", "decision": "block", "reason": "r"}) + "\n"
        )
        fh.write('{"seq": 1000, "part')  # no newline: must not be consumed or crash
    _, st = jget(base + "/api/stats")
    assert st["unparsed"] == 2
    assert st["decisions"]["BLOCK"] >= 12
    assert st["seq_anomaly_count"] >= 1 and st["seq_anomalies"][0]["kind"] in {"missing-seq", "gap"}
    assert st["block_rate"] == pytest.approx(st["decisions"]["BLOCK"] / st["calls"])
    assert "finance" in st["by_agent"] and st["events"] >= 3 and st["event_kinds"]["policy_reload"] == 2
    _, ev = jget(base + "/api/events?since=-1&limit=5000")
    assert any("_unparsed" in e for e in ev["events"])


def test_rotation_bumps_epoch(server):
    base, log = server
    _, j = jget(base + "/api/events?since=-1&limit=1")
    log.write_text("")
    _, j2 = jget(base + "/api/events?since=-1")
    assert j2["epoch"] == j["epoch"] + 1 and j2["events"] == []


def test_exports(server):
    base, log = server
    status, headers, body = get(base + "/export/ndjson")
    assert status == 200 and body == log.read_bytes()
    assert "attachment" in headers["Content-Disposition"]
    _, _, arr = get(base + "/export/json")
    assert len(json.loads(arr)) == len(log.read_text().splitlines())
    _, _, filt = get(base + "/export/ndjson?agent=hr")
    assert filt and all(json.loads(line)["agent"] == "hr" for line in filt.decode().splitlines())
    status, _, _ecs = get(base + "/export/ecs")
    assert status in (200, 501)
    assert get(base + "/export/xml")[0] == 404


def test_verify_requires_header_and_handles_missing_command(server):
    base, _ = server
    assert get(base + "/api/verify", method="POST")[0] == 403
    status, j = jget(base + "/api/verify", method="POST", headers={CSRF_HEADER: CSRF_VALUE})
    assert status == 200 and j["status"] == "unavailable" and j["exit_code"] is None
    _, last = jget(base + "/api/verify")
    assert last["last"]["status"] == "unavailable"


def test_verify_exit_codes(tmp_path, demo_log):
    from taintgate.dashboard.server import Verifier

    ok = Verifier(demo_log, "true")
    assert ok.run()["status"] == "verified"
    bad = Verifier(demo_log, "false")
    assert bad.run()["status"] == "tampered"
