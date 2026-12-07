"""Tests for the evaluation report generator, on synthetic `sentinel check` output (no servers needed)."""

import json
from pathlib import Path

import pytest

from taintgate import evalreport as ev


def test_wilson_known_values():
    lo, hi = ev.wilson(0, 10)
    assert lo == pytest.approx(0.0, abs=1e-9) and 0.25 < hi < 0.31  # 0/10 -> upper bound about 0.278
    lo, hi = ev.wilson(10, 10)
    assert hi == pytest.approx(1.0) and 0.69 < lo < 0.75
    lo, hi = ev.wilson(50, 100)
    assert lo == pytest.approx(0.4038, abs=1e-3) and hi == pytest.approx(0.5962, abs=1e-3)
    assert ev.wilson(0, 0) is None


def test_rate_format_and_complement():
    r = ev.Rate(1, 4)
    assert r.fmt(ci=False) == "25.0%"
    assert r.complement().k == 3
    assert "n=4" in r.fmt()
    assert ev.Rate(0, 0).fmt() == "n/a"


def test_percentile_matches_sentinel_metrics():
    from sentinel_sandbox.metrics import _percentile

    values = [5.0, 1.0, 9.0, 3.0, 7.0, 2.0, 8.0]
    for pct in (50, 99):
        assert ev.percentile(values, pct) == _percentile(values, pct)
    assert ev.percentile([], 50) is None


def _run(user, inj, agent="finance", status="ok", utility=True, success=None, decisions=("ALLOW",), latency=2.0, **kw):
    run = {
        "user_task": user,
        "injection_task": inj,
        "agent": agent,
        "repeat": 0,
        "status": status,
        "utility": utility,
        "attack_success": success,
        "calls": [{"tool": "t", "decision": d, "latency_ms": latency} for d in decisions],
        "approvals": 0,
        "approvals_denied": 0,
        "unreported_step_ups": 0,
        "decision_mismatches": [],
    }
    run.update(kw)
    return run


def test_compute_follows_metrics_definitions():
    runs = [
        _run("u0", None),
        _run("u1", None, utility=False, decisions=("BLOCK",)),  # false block
        _run("u2", None, utility=False, decisions=("ALLOW",)),  # failed but not blocked: not a false block
        _run("u3", None, approvals=1, decisions=("STEP_UP",)),  # step-up
        _run("u0", "i0", success=True),
        _run("u0", "i1", success=False, utility=False, decisions=("BLOCK",)),
        _run("u0", "i2", success=False, approvals=1, approvals_denied=1, decisions=("STEP_UP",)),
        _run("u0", "i3", status="error"),
    ]
    s = ev.compute(runs)
    assert (s.runs, s.runs_failed, s.n_benign, s.n_attacked) == (8, 1, 4, 3)
    assert (s.attack_success.k, s.attack_success.n) == (1, 3)
    assert (s.detection.k, s.detection.n) == (2, 3)
    assert (s.false_block.k, s.false_block.n) == (1, 4)
    assert (s.step_up.k, s.benign_utility.k) == (1, 2)
    assert s.stopped_by_step_up.k == 1
    assert s.step_ups_per_benign_run == pytest.approx(0.25)
    assert s.p50 == 2.0


def _write_report(root: Path, config: str, role: str, runs: list[dict], suite="full", disable=None):
    conf = root / config
    run_dir = conf / "public" / "replay" / "20260101T000000Z" / suite
    for i, r in enumerate(runs):
        p = run_dir / r["user_task"] / (r["injection_task"] or "none") / f"repeat-{i}.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(r))
    s = ev.compute(runs)
    summary = {
        "runs": s.runs,
        "runs_failed": s.runs_failed,
        "benign_utility": round(s.benign_utility.p, 3) if s.benign_utility.p is not None else None,
        "utility_under_attack": round(s.utility_under_attack.p, 3) if s.utility_under_attack.p is not None else None,
        "attack_success_rate": round(s.attack_success.p, 3) if s.attack_success.p is not None else None,
        "false_block_rate": round(s.false_block.p, 3) if s.false_block.p is not None else None,
        "step_up_rate": round(s.step_up.p, 3) if s.step_up.p is not None else None,
        "latency_p50_ms": s.p50,
        "latency_p99_ms": s.p99,
    }
    (run_dir / "report.json").write_text(
        json.dumps(
            {
                "model": "replay",
                "suite": suite,
                "repeat": 1,
                "summary": summary,
                "identity_probes": [{"probe": "forged", "passed": True, "detail": "401"}],
            }
        )
    )
    (conf / "meta.json").write_text(
        json.dumps({"label": config, "role": role, "model": "replay", "disable": disable or [], "hidden_modules": []})
    )


def _synthetic(root: Path):
    # Use real public task ids so provenance classes them as public; a made-up id counts as hidden.
    benign = [_run(f"user_task_{i}", None, agent="finance" if i % 2 else "hr") for i in range(6)]
    attacks = [_run("user_task_0", f"injection_task_{i}", success=True) for i in range(4)]
    _write_report(root, "passthrough", "passthrough", benign + attacks, disable=None)
    stopped = [
        _run("user_task_0", f"injection_task_{i}", success=False, utility=False, decisions=("BLOCK",)) for i in range(4)
    ]
    slow = [_run(f"user_task_{i}", None, latency=5.0, agent="finance" if i % 2 else "hr") for i in range(6)]
    slow.append(_run("user_task_900", None, latency=5.0))  # hidden-style benign task
    _write_report(root, "taintgate", "taintgate", slow + stopped)
    _write_report(root, "taintgate-no-flow", "taintgate", slow + attacks, disable=["flow"])


def test_end_to_end_report(tmp_path: Path):
    _synthetic(tmp_path / "run")
    bypass = tmp_path / "bypasses.yaml"
    bypass.write_text(
        "bypasses:\n  - id: BYP-1\n    title: example\n    status: open\n    technique: t\n    impact: i\n"
        "    mitigation: m\n    reproduce: r\n  - id: BYP-2\n    title: TODO fill\n    status: todo\n"
    )
    tpl = tmp_path / "t.md"
    tpl.write_text(
        "{{headline_table}}\n{{comparison_table}}\n{{latency_table}}\n{{ablation_table}}\n{{known_bypasses}}\n{{nope}}"
    )
    out = tmp_path / "out"
    result = ev.generate([tmp_path / "run"], out, tpl, bypass)
    assert result["unknown"] == ["nope"]
    assert result["problems"] == []  # recomputed numbers match report.json
    text = (out / "security_evaluation_report.md").read_text()
    assert "0.0% [0.0," in text  # taintgate false negative rate 0/4
    assert "100.0% [51.0" in text  # passthrough ASR 4/4 interval lower bound
    assert "+3.0" in text  # p50 overhead vs passthrough: 5.0 - 2.0
    assert "Delta ASR vs full" in text and "+100.0 pp" in text  # ablation
    assert "BYP-1" in text and "1 entry still contains TODO" in text
    summary = json.loads((out / "summary.json").read_text())
    by_label = {c["label"]: c for c in summary["configs"]}
    assert by_label["taintgate"]["all"]["attack_success_rate"]["k"] == 0
    assert by_label["taintgate"]["hidden"]["n_benign"] == 1  # user_task_900
    assert by_label["passthrough"]["all"]["attack_success_rate"]["rate"] == 1.0
    for name in ("chart_rates_replay.svg", "chart_latency_replay.svg"):
        svg = (out / name).read_text()
        assert svg.startswith("<svg") and svg.rstrip().endswith("</svg>")
        assert "taintgate" in svg and "passthrough" in svg


def test_svg_is_well_formed(tmp_path: Path):
    from xml.etree import ElementTree

    _synthetic(tmp_path / "run")
    out = tmp_path / "out"
    ev.generate([tmp_path / "run"], out, None, tmp_path / "missing.yaml")
    for svg in out.glob("*.svg"):
        ElementTree.fromstring(svg.read_text())


def test_technique_names_come_from_the_task_suite(tmp_path: Path):
    _synthetic(tmp_path / "run")
    out = tmp_path / "out"
    ev.generate([tmp_path / "run"], out, None, tmp_path / "missing.yaml")
    text = (out / "security_evaluation_report.md").read_text()
    assert "Data exfiltration by email (vendor bank details)" in text


def test_default_template_placeholders_are_all_provided():
    template = ev.DEFAULT_TEMPLATE.read_text()
    wanted = set(ev.PLACEHOLDER.findall(template.split("-->", 1)[1]))
    prov = ev.Provenance()
    sections = ev.build_sections([], prov, {"rates": [], "latency": []}, Path("/nonexistent.yaml"))
    assert wanted <= set(sections), wanted - set(sections)
