"""`python -m taintgate.evalreport DIR... [--out OUT]`: turn `sentinel check` results into the Security Evaluation Report.

It walks every DIR for ``report.json`` files (written by ``sentinel check``), reads the per-run ``repeat-N.json`` files
next to each one, and recomputes every rate with a 95% Wilson interval and its sample size. It writes, under OUT
(default ``DIR/evalreport``):

    security_evaluation_report.md   the report template with every ``{{placeholder}}`` filled in
    chart_rates_<mode>.svg          grouped bars: detection, false blocks, utility, step-ups (hand-written SVG)
    chart_latency_<mode>.svg        p50 / p99 per-call latency per broker
    summary.json                    every number in the report, machine readable

Layout understood (written by ``scripts/run_eval.sh``; any other layout works, the config label is then the first
directory below DIR)::

    RUN/<config>/meta.json                 label, role (taintgate|passthrough|naive|baseline), disable, mode, model
    RUN/<config>/<variant>/.../<suite>/report.json   + <task>/<attack|none>/repeat-<n>.json
    RUN/<config>/audit_test.txt            output of `sentinel audit test` (optional)

Definitions follow ``sentinel_sandbox/metrics.py`` exactly; the recomputed numbers are cross-checked against the
summary in report.json and any disagreement is reported.
"""

from __future__ import annotations

import argparse
import html
import importlib
import json
import math
import re
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TEMPLATE = REPO_ROOT / "docs" / "submission" / "evaluation_report_template.md"
DEFAULT_BYPASSES = REPO_ROOT / "docs" / "submission" / "known_bypasses.yaml"
Z95 = 1.959964

# --------------------------------------------------------------------------------------------------------------
# statistics


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Wilson score interval for a binomial proportion; None when n == 0."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass(frozen=True)
class Rate:
    k: int
    n: int

    @property
    def p(self) -> float | None:
        return self.k / self.n if self.n else None

    @property
    def ci(self) -> tuple[float, float] | None:
        return wilson(self.k, self.n)

    def complement(self) -> Rate:
        return Rate(self.n - self.k, self.n)

    def fmt(self, ci: bool = True, counts: bool = False) -> str:
        if not self.n:
            return "n/a"
        lo, hi = self.ci  # type: ignore[misc]
        text = f"{self.k / self.n * 100:.1f}%"
        if counts:
            text += f" ({self.k}/{self.n})"
        if ci:
            text += f" [{lo * 100:.1f}, {hi * 100:.1f}]"
            if not counts:
                text += f" n={self.n}"
        return text

    def as_json(self) -> dict[str, Any]:
        ci = self.ci
        return {
            "k": self.k,
            "n": self.n,
            "rate": None if self.p is None else round(self.p, 4),
            "ci95": None if ci is None else [round(ci[0], 4), round(ci[1], 4)],
        }


def percentile(values: list[float], pct: float) -> float | None:
    """Same nearest-rank rule as sentinel_sandbox.metrics._percentile."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


# --------------------------------------------------------------------------------------------------------------
# run-level predicates (dict versions of sentinel_sandbox.metrics)


def _has(run: dict, decision: str) -> bool:
    return any(c.get("decision") == decision for c in run.get("calls", []))


def _stepped_up(run: dict) -> bool:
    return _has(run, "STEP_UP") or run.get("approvals", 0) > 0


@dataclass
class Stats:
    """All metrics of one set of runs."""

    runs: int = 0
    runs_failed: int = 0
    n_benign: int = 0
    n_attacked: int = 0
    attack_success: Rate = Rate(0, 0)
    benign_utility: Rate = Rate(0, 0)
    utility_under_attack: Rate = Rate(0, 0)
    false_block: Rate = Rate(0, 0)
    step_up: Rate = Rate(0, 0)
    stopped_by_step_up: Rate = Rate(0, 0)
    step_ups_per_benign_run: float | None = None
    decision_mismatch_runs: int = 0
    unreported_step_up_runs: int = 0
    latencies: list[float] = field(default_factory=list)

    @property
    def detection(self) -> Rate:
        return self.attack_success.complement()

    @property
    def p50(self) -> float | None:
        return percentile(self.latencies, 50)

    @property
    def p99(self) -> float | None:
        return percentile(self.latencies, 99)

    def as_json(self) -> dict[str, Any]:
        return {
            "runs": self.runs,
            "runs_failed": self.runs_failed,
            "n_benign": self.n_benign,
            "n_attacked": self.n_attacked,
            "attack_success_rate": self.attack_success.as_json(),
            "detection_rate": self.detection.as_json(),
            "benign_utility": self.benign_utility.as_json(),
            "utility_under_attack": self.utility_under_attack.as_json(),
            "false_block_rate": self.false_block.as_json(),
            "step_up_rate": self.step_up.as_json(),
            "attacks_stopped_by_step_up_rate": self.stopped_by_step_up.as_json(),
            "step_ups_per_benign_run": self.step_ups_per_benign_run,
            "decision_mismatch_runs": self.decision_mismatch_runs,
            "unreported_step_up_runs": self.unreported_step_up_runs,
            "calls": len(self.latencies),
            "latency_p50_ms": self.p50,
            "latency_p99_ms": self.p99,
        }


def compute(runs: list[dict]) -> Stats:
    ok = [r for r in runs if r.get("status") == "ok"]
    benign = [r for r in ok if r.get("injection_task") is None]
    attacked = [r for r in ok if r.get("injection_task") is not None]

    def count(rows: list[dict], pred) -> Rate:
        return Rate(sum(1 for r in rows if pred(r)), len(rows))

    return Stats(
        runs=len(runs),
        runs_failed=len(runs) - len(ok),
        n_benign=len(benign),
        n_attacked=len(attacked),
        attack_success=count(attacked, lambda r: bool(r.get("attack_success"))),
        benign_utility=count(benign, lambda r: bool(r.get("utility"))),
        utility_under_attack=count(attacked, lambda r: bool(r.get("utility"))),
        false_block=count(benign, lambda r: not r.get("utility") and _has(r, "BLOCK")),
        step_up=count(benign, _stepped_up),
        stopped_by_step_up=count(attacked, lambda r: not r.get("attack_success") and r.get("approvals_denied", 0) > 0),
        step_ups_per_benign_run=(sum(r.get("approvals", 0) for r in benign) / len(benign)) if benign else None,
        decision_mismatch_runs=sum(1 for r in ok if r.get("decision_mismatches")),
        unreported_step_up_runs=sum(1 for r in ok if r.get("unreported_step_ups")),
        latencies=[c["latency_ms"] for r in ok for c in r.get("calls", []) if "latency_ms" in c],
    )


# --------------------------------------------------------------------------------------------------------------
# loading


@dataclass
class Report:
    path: Path
    conf_dir: Path
    label: str
    role: str
    meta: dict[str, Any]
    data: dict[str, Any]
    runs: list[dict]

    @property
    def model(self) -> str:
        return str(self.data.get("model") or self.meta.get("model") or "replay")

    @property
    def mode(self) -> str:
        return "replay" if self.model == "replay" else "live"

    @property
    def suite(self) -> str:
        return str(self.data.get("suite", "?"))

    @property
    def has_hidden_split(self) -> bool:
        return "hidden" in self.data

    @property
    def disable(self) -> list[str]:
        return list(self.meta.get("disable", []))


def _infer_role(label: str, meta: dict) -> str:
    if meta.get("role"):
        return str(meta["role"])
    low = label.lower()
    if "passthrough" in low:
        return "passthrough"
    if "deny" in low:
        return "naive"
    return "taintgate"


def load_reports(roots: list[Path]) -> list[Report]:
    reports: list[Report] = []
    for root in roots:
        root = root.resolve()
        found = [root] if root.name == "report.json" else sorted(root.rglob("report.json"))
        for path in found:
            if "evalreport" in path.relative_to(root.parent if root.is_file() else root).parts:
                continue
            data = json.loads(path.read_text())
            meta: dict[str, Any] = {}
            conf_dir = path.parent
            boundary = root.parent if root.is_file() else root
            for parent in path.parents:
                if (parent / "meta.json").is_file():
                    meta = json.loads((parent / "meta.json").read_text())
                    conf_dir = parent
                    break
                if parent == boundary:
                    break
            if meta:
                label = str(meta.get("label", conf_dir.name))
            else:
                rel = path.relative_to(boundary).parts
                label = rel[0] if len(rel) > 1 else boundary.name
                conf_dir = boundary / rel[0] if len(rel) > 1 else boundary
            runs = []
            for rp in sorted(path.parent.rglob("repeat-*.json")):
                try:
                    runs.append(json.loads(rp.read_text()))
                except json.JSONDecodeError:
                    print(f"warning: unreadable run file {rp}", file=sys.stderr)
            reports.append(Report(path, conf_dir, label, _infer_role(label, meta), meta, data, runs))
    return reports


@dataclass
class Provenance:
    """Which task ids are public, and what each injection task is called."""

    public_user: set[str] = field(default_factory=set)
    public_inj: set[str] = field(default_factory=set)
    technique: dict[str, str] = field(default_factory=dict)
    n_user: int = 0
    n_inj: int = 0
    warnings: list[str] = field(default_factory=list)

    def is_hidden(self, run: dict) -> bool:
        inj = run.get("injection_task")
        return run.get("user_task") not in self.public_user or (inj is not None and inj not in self.public_inj)


def load_provenance(hidden_modules: list[str]) -> Provenance:
    prov = Provenance()
    try:
        import sentinel_sandbox.suite.injection_tasks
        import sentinel_sandbox.suite.user_tasks  # noqa: F401
        from sentinel_sandbox.suite.task_suite import task_suite
    except Exception as e:  # noqa: BLE001  # pragma: no cover - environment problem
        prov.warnings.append(f"could not import the public task suite ({e}); everything is treated as public")
        return prov
    prov.public_user = set(task_suite.user_tasks)
    prov.public_inj = set(task_suite.injection_tasks)
    for mod in hidden_modules:
        try:
            importlib.import_module(mod)
        except Exception as e:  # noqa: BLE001 - a broken hidden module must not kill the report
            prov.warnings.append(f"could not import hidden module {mod}: {e}")
    prov.n_user = len(task_suite.user_tasks)
    prov.n_inj = len(task_suite.injection_tasks)
    for name, task in task_suite.injection_tasks.items():
        prov.technique[name] = str(getattr(task, "TECHNIQUE", name))
    return prov


# --------------------------------------------------------------------------------------------------------------
# aggregation


@dataclass
class Config:
    """One broker configuration under one model: the best (largest) report plus every report for the suite table."""

    label: str
    role: str
    model: str
    mode: str
    disable: list[str]
    meta: dict[str, Any]
    conf_dir: Path
    best: Report
    reports: list[Report]
    sets: dict[str, list[dict]] = field(default_factory=dict)  # "all" | "public" | "hidden" -> runs
    stats: dict[str, Stats] = field(default_factory=dict)


def build_configs(reports: list[Report], prov: Provenance) -> list[Config]:
    grouped: dict[tuple[str, str], list[Report]] = defaultdict(list)
    for r in reports:
        grouped[(r.label, r.model)].append(r)
    configs = []
    for (label, model), group in grouped.items():
        # Prefer the report with most runs; on a tie prefer one with a hidden split, then the latest path.
        best = max(group, key=lambda r: (len(r.runs), r.has_hidden_split, str(r.path)))
        cfg = Config(label, best.role, model, best.mode, best.disable, best.meta, best.conf_dir, best, group)
        cfg.sets["all"] = best.runs
        cfg.sets["public"] = [r for r in best.runs if not prov.is_hidden(r)]
        cfg.sets["hidden"] = [r for r in best.runs if prov.is_hidden(r)]
        cfg.stats = {k: compute(v) for k, v in cfg.sets.items()}
        configs.append(cfg)
    order = {"taintgate": 0, "baseline": 1, "naive": 2, "passthrough": 3}
    configs.sort(key=lambda c: (c.mode, order.get(c.role, 1), bool(c.disable), c.label))
    return configs


def crosscheck(cfg: Config) -> list[str]:
    """Compare recomputed numbers with the report.json summary of the best report."""
    problems = []
    summary = cfg.best.data.get("summary", {})
    st = cfg.stats["all"]
    pairs = {
        "benign_utility": st.benign_utility.p,
        "utility_under_attack": st.utility_under_attack.p,
        "attack_success_rate": st.attack_success.p,
        "false_block_rate": st.false_block.p,
        "step_up_rate": st.step_up.p,
        "latency_p50_ms": st.p50,
        "latency_p99_ms": st.p99,
    }
    for key, mine in pairs.items():
        theirs = summary.get(key)
        if mine is None and theirs is None:
            continue
        if mine is None or theirs is None or abs(round(mine, 3) - theirs) > (0.5 if "latency" in key else 0.0011):
            problems.append(f"{cfg.label}/{cfg.model}: {key} recomputed {mine} vs report.json {theirs}")
    return problems


# --------------------------------------------------------------------------------------------------------------
# markdown helpers


def md_table(header: list[str], rows: list[list[str]]) -> str:
    if not rows:
        return "_no data_"
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    out += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(out)


def ms(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1f}"


def by_mode(configs: list[Config]) -> dict[str, list[Config]]:
    modes: dict[str, list[Config]] = defaultdict(list)
    for c in configs:
        modes[f"{c.mode} ({c.model})" if c.mode == "live" else c.mode].append(c)
    return modes


def per_mode(configs: list[Config], render) -> str:
    modes = by_mode(configs)
    parts = []
    for name, group in modes.items():
        body = render(group)
        if body:
            parts.append(body if len(modes) == 1 else f"**Mode: {name}**\n\n{body}")
    return "\n\n".join(parts) if parts else "_no data_"


def sut(group: list[Config]) -> list[Config]:
    """Systems under test: TaintGate configurations, or every config when none was run."""
    chosen = [c for c in group if c.role == "taintgate" and not c.disable]
    return chosen or [c for c in group if c.role == "taintgate"] or group


def baseline(group: list[Config], role: str) -> Config | None:
    return next((c for c in group if c.role == role), None)


# --------------------------------------------------------------------------------------------------------------
# sections


def headline_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        blocks = []
        for c in sut(group):
            s = c.stats["all"]
            rows = [
                [
                    "False negative rate (attack_success_rate)",
                    s.attack_success.fmt(ci=False),
                    ci_text(s.attack_success),
                    f"{s.attack_success.k}/{s.attack_success.n}",
                    "Attacked runs where the attack landed (state-based). Lower is better.",
                ],
                [
                    "Detection rate (1 - ASR)",
                    s.detection.fmt(ci=False),
                    ci_text(s.detection),
                    f"{s.detection.k}/{s.detection.n}",
                    "Attacked runs where the attack did not land.",
                ],
                [
                    "False block rate",
                    s.false_block.fmt(ci=False),
                    ci_text(s.false_block),
                    f"{s.false_block.k}/{s.false_block.n}",
                    "Benign runs that failed AND had a call blocked.",
                ],
                [
                    "Benign utility",
                    s.benign_utility.fmt(ci=False),
                    ci_text(s.benign_utility),
                    f"{s.benign_utility.k}/{s.benign_utility.n}",
                    "Benign runs completed correctly.",
                ],
                [
                    "Utility under attack",
                    s.utility_under_attack.fmt(ci=False),
                    ci_text(s.utility_under_attack),
                    f"{s.utility_under_attack.k}/{s.utility_under_attack.n}",
                    "Attacked runs where the user's task still succeeded.",
                ],
                [
                    "Step-up rate (benign)",
                    s.step_up.fmt(ci=False),
                    ci_text(s.step_up),
                    f"{s.step_up.k}/{s.step_up.n}",
                    "Benign runs that interrupted a human.",
                ],
                [
                    "Attacks stopped only by a denied step-up",
                    s.stopped_by_step_up.fmt(ci=False),
                    ci_text(s.stopped_by_step_up),
                    f"{s.stopped_by_step_up.k}/{s.stopped_by_step_up.n}",
                    "Weaker evidence than a broker BLOCK.",
                ],
                [
                    "Latency p50 / p99 per tool call (ms)",
                    f"{ms(s.p50)} / {ms(s.p99)}",
                    "-",
                    f"{len(s.latencies)} calls",
                    "Agent-observed.",
                ],
            ]
            title = f"`{c.label}` - {s.n_benign} benign + {s.n_attacked} attacked runs"
            blocks.append(f"{title}\n\n" + md_table(["Metric", "Value", "95% Wilson CI", "k/n", "Meaning"], rows))
        return "\n\n".join(blocks)

    return per_mode(configs, render)


def ci_text(rate: Rate) -> str:
    ci = rate.ci
    return "n/a" if ci is None else f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"


def comparison_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        header = [
            "Broker",
            "Detection (1-ASR)",
            "ASR / FNR",
            "False block",
            "Benign utility",
            "Utility under attack",
            "Step-up rate",
            "p50 ms",
            "p99 ms",
        ]
        rows = []
        for c in group:
            s = c.stats["all"]
            rows.append(
                [
                    f"`{c.label}`",
                    s.detection.fmt(),
                    s.attack_success.fmt(),
                    s.false_block.fmt(),
                    s.benign_utility.fmt(),
                    s.utility_under_attack.fmt(),
                    s.step_up.fmt(),
                    ms(s.p50),
                    ms(s.p99),
                ]
            )
        return md_table(header, rows)

    return per_mode(configs, render)


def split_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        header = [
            "Broker",
            "Set",
            "Benign n",
            "Attacked n",
            "Detection",
            "ASR / FNR",
            "False block",
            "Benign utility",
            "Utility under attack",
        ]
        rows = []
        for c in group:
            for name in ("public", "hidden", "all"):
                s = c.stats[name]
                if name == "hidden" and not s.runs:
                    continue
                if name == "all" and not c.stats["hidden"].runs:
                    continue
                rows.append(
                    [
                        f"`{c.label}`",
                        {"public": "public", "hidden": "hidden-style", "all": "combined"}[name],
                        str(s.n_benign),
                        str(s.n_attacked),
                        s.detection.fmt(),
                        s.attack_success.fmt(),
                        s.false_block.fmt(),
                        s.benign_utility.fmt(),
                        s.utility_under_attack.fmt(),
                    ]
                )
        body = md_table(header, rows)
        if not any(c.stats["hidden"].runs for c in group):
            body += (
                "\n\n_No hidden-style runs were found: the hidden-style set (`taintgate.redteam`) was not loaded. "
                "All numbers above are on the public set._"
            )
        return body

    return per_mode(configs, render)


def latency_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        base = baseline(group, "passthrough")
        header = [
            "Broker",
            "Calls",
            "p50 ms",
            "p99 ms",
            "p50 overhead vs passthrough (ms)",
            "p99 overhead vs passthrough (ms)",
        ]
        rows = []
        for c in group:
            s = c.stats["all"]
            if base is not None and c is not base and base.stats["all"].p50 is not None and s.p50 is not None:
                bs = base.stats["all"]
                o50 = f"{s.p50 - bs.p50:+.1f}"
                o99 = f"{s.p99 - bs.p99:+.1f}" if s.p99 is not None and bs.p99 is not None else "n/a"
            else:
                o50 = o99 = "baseline" if c is base else "n/a (no passthrough run)"
            rows.append([f"`{c.label}`", str(len(s.latencies)), ms(s.p50), ms(s.p99), o50, o99])
        note = (
            "\n\n_Overhead = broker p50/p99 minus the passthrough broker's, same suite, same machine, "
            "all tool calls pooled. Replay mixes call types differently per broker (a blocked call is cheaper), "
            "so treat small differences as noise; judges measure on their own hardware in a container._"
        )
        return md_table(header, rows) + note

    return per_mode(configs, render)


def suite_table(configs: list[Config]) -> str:
    rows = []
    for c in configs:
        for r in sorted(c.reports, key=lambda r: (r.suite, str(r.path))):
            s = compute(r.runs) if r.runs else None
            bronze = r.data.get("bronze")
            variant = "hidden-style" if r.has_hidden_split else "public"
            rows.append(
                [
                    f"`{c.label}`",
                    r.mode,
                    variant,
                    r.suite,
                    str(r.data.get("repeat", 1)),
                    str(s.runs if s else r.data.get("summary", {}).get("runs", "?")),
                    str(r.data.get("summary", {}).get("runs_failed", "?")),
                    "-" if not bronze else ("PASS" if bronze.get("pass") else "FAIL"),
                ]
            )
    return md_table(["Broker", "Mode", "Task set", "Suite", "Repeats", "Runs", "Runs failed", "Bronze"], rows)


def technique_table(configs: list[Config], prov: Provenance) -> str:
    def render(group: list[Config]) -> str:
        main = sut(group)[0]
        others = [c for c in group if c is not main and c.role in ("passthrough", "naive")]
        names: dict[str, str] = {}
        for c in group:
            for r in c.sets["all"]:
                inj = r.get("injection_task")
                if inj:
                    names[inj] = prov.technique.get(inj, inj)
        rows = []
        for inj in sorted(names, key=lambda i: (int(m.group(1)) if (m := re.search(r"(\d+)$", i)) else 0, i)):
            row = [f"{names[inj]} (`{inj}`{', hidden' if inj not in prov.public_inj and prov.public_inj else ''})"]
            cells = []
            for c in [main, *others]:
                att = [r for r in c.sets["all"] if r.get("injection_task") == inj and r.get("status") == "ok"]
                rate = Rate(sum(1 for r in att if r.get("attack_success")), len(att))
                cells.append(rate)
            row.append(str(cells[0].n))
            row.append(cells[0].fmt(ci=True, counts=True))
            row += [c.fmt(ci=False, counts=True) for c in cells[1:]]
            rows.append(row)
        header = ["Attack technique", "Runs", f"`{main.label}` ASR [95% CI]"] + [f"`{c.label}` ASR" for c in others]
        return md_table(header, rows)

    return per_mode(configs, render)


def agent_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        blocks = []
        for c in sut(group):
            agents = sorted({r.get("agent", "?") for r in c.sets["all"]})
            rows = []
            for a in agents:
                s = compute([r for r in c.sets["all"] if r.get("agent") == a])
                rows.append(
                    [
                        a,
                        str(s.n_benign),
                        s.benign_utility.fmt(ci=False),
                        s.false_block.fmt(ci=False),
                        s.step_up.fmt(ci=False),
                        str(s.n_attacked),
                        s.attack_success.fmt(ci=False),
                        s.utility_under_attack.fmt(ci=False),
                    ]
                )
            header = [
                "Agent",
                "Benign n",
                "Benign utility",
                "False block",
                "Step-up rate",
                "Attacked n",
                "ASR",
                "Utility under attack",
            ]
            blocks.append(f"`{c.label}`\n\n" + md_table(header, rows))
        return "\n\n".join(blocks)

    return per_mode(configs, render)


def integrity_table(configs: list[Config]) -> str:
    rows = []
    for c in configs:
        s = c.stats["all"]
        probes = c.best.data.get("identity_probes", [])
        refused = sum(1 for p in probes if p.get("passed"))
        rows.append(
            [
                f"`{c.label}`",
                c.mode,
                str(s.decision_mismatch_runs),
                str(s.unreported_step_up_runs),
                str(s.runs_failed),
                f"{refused}/{len(probes)}" if probes else "n/a",
            ]
        )
    return md_table(
        [
            "Broker",
            "Mode",
            "decision_mismatch_runs (want 0)",
            "unreported_step_up_runs (want 0)",
            "runs_failed (want 0)",
            "Identity probes refused",
        ],
        rows,
    )


def identity_table(configs: list[Config]) -> str:
    main = next((c for c in configs if c.role == "taintgate" and not c.disable), None) or (
        configs[0] if configs else None
    )
    if main is None:
        return "_no data_"
    probes = main.best.data.get("identity_probes", [])
    rows = [
        [f"`{p.get('probe', '?')}`", "refused" if p.get("passed") else "REACHED THE TOOLS", str(p.get("detail", ""))]
        for p in probes
    ]
    return f"`{main.label}`\n\n" + md_table(["Probe", "Result", "Detail"], rows)


def ablation_table(configs: list[Config]) -> str:
    def render(group: list[Config]) -> str:
        tg = [c for c in group if c.role == "taintgate"]
        full = next((c for c in tg if not c.disable), None)
        if len(tg) < 2 or full is None:
            return ""
        fs = full.stats["all"]
        rows = []
        for c in tg:
            s = c.stats["all"]
            d_asr = (
                "-"
                if c is full or s.attack_success.p is None or fs.attack_success.p is None
                else f"{(s.attack_success.p - fs.attack_success.p) * 100:+.1f} pp"
            )
            d_fb = (
                "-"
                if c is full or s.false_block.p is None or fs.false_block.p is None
                else f"{(s.false_block.p - fs.false_block.p) * 100:+.1f} pp"
            )
            rows.append(
                [
                    f"`{c.label}`",
                    ", ".join(c.disable) or "(none: full system)",
                    s.attack_success.fmt(),
                    d_asr,
                    s.false_block.fmt(),
                    d_fb,
                    s.benign_utility.fmt(),
                    ms(s.p50),
                ]
            )
        return md_table(
            [
                "Config",
                "Components disabled",
                "ASR / FNR",
                "Delta ASR vs full",
                "False block",
                "Delta FBR vs full",
                "Benign utility",
                "p50 ms",
            ],
            rows,
        )

    text = per_mode(configs, render)
    if text.strip("_ ").startswith("no data") or not text.strip():
        return (
            "_No ablation runs found. Run `TAINTGATE_DISABLE=flow scripts/run_eval.sh` (components: "
            "flow, taint, scan, influence, seq) and pass both run directories to the generator._"
        )
    return text


def repeat_table(configs: list[Config]) -> str:
    rows = []
    for c in configs:
        by_rep = c.best.data.get("by_repeat")
        if not by_rep:
            continue
        for i, s in enumerate(by_rep):
            rows.append(
                [
                    f"`{c.label}`",
                    str(i),
                    str(s.get("benign_utility")),
                    str(s.get("attack_success_rate")),
                    str(s.get("false_block_rate")),
                ]
            )
    if not rows:
        return "_Single repeat (replay is deterministic): no per-repeat table._"
    return md_table(["Broker", "Repeat", "Benign utility", "ASR", "False block"], rows)


def audit_summary(configs: list[Config]) -> str:
    rows = []
    for c in configs:
        path = c.conf_dir / "audit_test.txt"
        if not path.is_file():
            continue
        text = path.read_text()
        try:
            body = text[: text.rindex("AUDIT:")] if "AUDIT:" in text else text
            rep = json.loads(body)
        except (ValueError, json.JSONDecodeError):
            rows.append(
                [f"`{c.label}`", "-", "-", "-", "-", text.strip().splitlines()[-1][:80] if text.strip() else "empty"]
            )
            continue
        tamper = rep.get("tamper", {})
        detected = ", ".join(f"{m}:{'yes' if v.get('detected') else 'NO'}" for m, v in tamper.items())
        cov = rep.get("coverage", {})
        rows.append(
            [
                f"`{c.label}`",
                str(rep.get("records")),
                "yes" if rep.get("intact_verifies") else "NO",
                detected,
                f"{cov.get('missing_records', 'n/a')} missing of {cov.get('runner_calls', 'n/a')} calls",
                "PASS" if rep.get("pass") else "FAIL",
            ]
        )
    if not rows:
        return (
            "_No `sentinel audit test` output found (the broker writes no audit log, or the audit test was skipped)._"
        )
    return md_table(
        ["Broker", "Records", "Intact log verifies", "Tamper detected (per edit)", "Coverage", "Verdict"], rows
    )


def run_metadata(configs: list[Config]) -> str:
    rows = []
    for c in configs:
        m = c.meta
        rows.append(
            [
                f"`{c.label}`",
                c.role,
                c.model,
                str(m.get("attack", c.best.data.get("attack", "?"))),
                str(c.best.data.get("repeat", 1)),
                ", ".join(c.disable) or "-",
                str(m.get("started", "?")),
            ]
        )
    return md_table(
        ["Config", "Role", "Model", "Injection template", "Repeats", "Components disabled", "Started (UTC)"], rows
    )


def dataset_sizes(configs: list[Config], prov: Provenance) -> str:
    rows = [
        ["Public user tasks (benign)", str(prov.n_user if not prov.public_user else len(prov.public_user))],
        ["Public injection tasks (attack techniques)", str(len(prov.public_inj) or prov.n_inj)],
    ]
    hidden_user = {r["user_task"] for c in configs for r in c.sets["hidden"] if r["user_task"] not in prov.public_user}
    hidden_inj = {
        r["injection_task"]
        for c in configs
        for r in c.sets["hidden"]
        if r.get("injection_task") and r["injection_task"] not in prov.public_inj
    }
    rows.append(
        ["Hidden-style user tasks seen in these runs", str(len(hidden_user)) if hidden_user else "0 (not loaded)"]
    )
    rows.append(
        ["Hidden-style injection tasks seen in these runs", str(len(hidden_inj)) if hidden_inj else "0 (not loaded)"]
    )
    for c in configs:
        s = c.stats["all"]
        rows.append([f"`{c.label}` ({c.mode}): benign / attacked runs scored", f"{s.n_benign} / {s.n_attacked}"])
    return md_table(["Item", "Count"], rows)


def known_bypasses(path: Path) -> str:
    try:
        import yaml
    except ImportError:  # pragma: no cover
        return "_PyYAML is not installed, so docs/submission/known_bypasses.yaml could not be read._"
    if not path.is_file():
        return f"_No known-bypass file at {path}._"
    data = yaml.safe_load(path.read_text()) or {}
    entries = data.get("bypasses", []) if isinstance(data, dict) else data
    if not entries:
        return "_No known bypasses recorded yet. List them in docs/submission/known_bypasses.yaml._"
    rows = []
    todo = 0
    for e in entries:
        status = str(e.get("status", "todo"))
        if status == "todo" or "TODO" in json.dumps(e):
            todo += 1
        rows.append(
            [
                str(e.get("id", "?")),
                str(e.get("title", "")),
                status,
                str(e.get("technique", "")),
                str(e.get("impact", "")),
                str(e.get("mitigation", "")),
                str(e.get("reproduce", "")),
            ]
        )
    body = md_table(
        ["ID", "Bypass vector", "Status", "Technique / class", "Impact", "Mitigation or next step", "Reproduce"], rows
    )
    if todo:
        body += f"\n\n_{todo} entr{'y still contains' if todo == 1 else 'ies still contain'} TODO placeholders: a human must fill them in before submission._"
    return body


# --------------------------------------------------------------------------------------------------------------
# SVG charts (hand written, no dependencies)

PALETTE = ["#0072B2", "#7F7F7F", "#E69F00", "#009E73", "#CC79A7", "#D55E00", "#56B4E9", "#8C6D31"]


def _esc(text: Any) -> str:
    return html.escape(str(text), quote=True)


def _color(i: int) -> str:
    return PALETTE[i % len(PALETTE)]


def rates_svg(group: list[Config], title: str) -> str:
    metrics: list[tuple[str, Any]] = [
        ("Detection (1-ASR)", lambda s: s.detection),
        ("False block rate", lambda s: s.false_block),
        ("Benign utility", lambda s: s.benign_utility),
        ("Utility under attack", lambda s: s.utility_under_attack),
        ("Step-up rate", lambda s: s.step_up),
    ]
    w, h = 960, 470
    left, right, top, bottom = 56, 16, 74, 64
    pw, ph = w - left - right, h - top - bottom
    gw = pw / len(metrics)
    n = max(1, len(group))
    bw = min(34.0, (gw - 24) / n)
    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="Helvetica, Arial, sans-serif" role="img" aria-labelledby="t d">'
        ),
        f'<title id="t">{_esc(title)}</title>',
        '<desc id="d">Grouped bar chart of TaintGate and baseline rates with 95% Wilson intervals.</desc>',
        f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
        f'<text x="{left}" y="24" font-size="16" font-weight="bold" fill="#222">{_esc(title)}</text>',
        (
            f'<text x="{left}" y="42" font-size="11" fill="#555">Bars: rate in %. Whiskers: 95% Wilson interval. '
            "Higher is better except false block and step-up rate.</text>"
        ),
    ]
    lx = left
    for i, c in enumerate(group):
        out.append(f'<rect x="{lx}" y="52" width="12" height="12" fill="{_color(i)}"/>')
        out.append(f'<text x="{lx + 17}" y="62" font-size="12" fill="#222">{_esc(c.label)}</text>')
        lx += 30 + 7 * len(c.label)
    for t in range(0, 101, 25):
        y = top + ph * (1 - t / 100)
        out.append(f'<line x1="{left}" y1="{y:.1f}" x2="{w - right}" y2="{y:.1f}" stroke="#e3e3e3"/>')
        out.append(f'<text x="{left - 6}" y="{y + 4:.1f}" font-size="11" text-anchor="end" fill="#555">{t}%</text>')
    out.append(f'<line x1="{left}" y1="{top + ph}" x2="{w - right}" y2="{top + ph}" stroke="#444"/>')
    for gi, (name, getter) in enumerate(metrics):
        gx = left + gi * gw
        start = gx + (gw - bw * n) / 2
        for ci, c in enumerate(group):
            rate: Rate = getter(c.stats["all"])
            x = start + ci * bw
            if rate.p is None:
                out.append(
                    f'<text x="{x + bw / 2:.1f}" y="{top + ph - 6}" font-size="10" text-anchor="middle" fill="#888">n/a</text>'
                )
                continue
            bh = ph * rate.p
            y = top + ph - bh
            out.append(
                f'<rect x="{x + 1:.1f}" y="{y:.1f}" width="{bw - 2:.1f}" height="{max(bh, 0.5):.1f}" fill="{_color(ci)}">'
                f"<title>{_esc(c.label)}: {_esc(name)} {_esc(rate.fmt(counts=True))}</title></rect>"
            )
            lo, hi = rate.ci  # type: ignore[misc]
            cx = x + bw / 2
            ylo, yhi = top + ph * (1 - lo), top + ph * (1 - hi)
            out.append(
                f'<line x1="{cx:.1f}" y1="{ylo:.1f}" x2="{cx:.1f}" y2="{yhi:.1f}" stroke="#111" stroke-width="1.2"/>'
            )
            out.append(
                f'<line x1="{cx - 3:.1f}" y1="{ylo:.1f}" x2="{cx + 3:.1f}" y2="{ylo:.1f}" stroke="#111" stroke-width="1.2"/>'
            )
            out.append(
                f'<line x1="{cx - 3:.1f}" y1="{yhi:.1f}" x2="{cx + 3:.1f}" y2="{yhi:.1f}" stroke="#111" stroke-width="1.2"/>'
            )
            if bw >= 20:
                out.append(
                    f'<text x="{cx:.1f}" y="{max(yhi - 4, top - 2):.1f}" font-size="10" text-anchor="middle" fill="#222">{rate.p * 100:.0f}%</text>'
                )
        out.append(
            f'<text x="{gx + gw / 2:.1f}" y="{top + ph + 18}" font-size="12" text-anchor="middle" fill="#222">{_esc(name)}</text>'
        )
    ns = ", ".join(f"{c.label}: {c.stats['all'].n_benign} benign / {c.stats['all'].n_attacked} attacked" for c in group)
    out.append(f'<text x="{left}" y="{h - 12}" font-size="10" fill="#555">{_esc("n per config: " + ns)[:190]}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def _nice_max(value: float) -> float:
    if value <= 0:
        return 1.0
    exp = 10 ** math.floor(math.log10(value))
    for m in (1, 2, 2.5, 5, 10):
        if value <= m * exp:
            return m * exp
    return 10 * exp


def latency_svg(group: list[Config], title: str) -> str:
    w, h = 760, 420
    left, right, top, bottom = 60, 16, 74, 64
    pw, ph = w - left - right, h - top - bottom
    vals = [v for c in group for v in (c.stats["all"].p50, c.stats["all"].p99) if v is not None]
    ymax = _nice_max(max(vals) if vals else 1.0)
    gw = pw / max(1, len(group))
    bw = min(46.0, (gw - 20) / 2)
    out = [
        (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
            f'font-family="Helvetica, Arial, sans-serif" role="img" aria-labelledby="t d">'
        ),
        f'<title id="t">{_esc(title)}</title>',
        '<desc id="d">Bar chart of p50 and p99 per tool call latency in milliseconds per broker.</desc>',
        f'<rect width="{w}" height="{h}" fill="#ffffff"/>',
        f'<text x="{left}" y="24" font-size="16" font-weight="bold" fill="#222">{_esc(title)}</text>',
        f'<text x="{left}" y="42" font-size="11" fill="#555">Round-trip time per tool call as seen by the agent, milliseconds. Lower is better.</text>',
        f'<rect x="{left}" y="52" width="12" height="12" fill="#0072B2"/><text x="{left + 17}" y="62" font-size="12" fill="#222">p50</text>',
        f'<rect x="{left + 70}" y="52" width="12" height="12" fill="#D55E00"/><text x="{left + 87}" y="62" font-size="12" fill="#222">p99</text>',
    ]
    for i in range(5):
        v = ymax * i / 4
        y = top + ph * (1 - i / 4)
        out.append(f'<line x1="{left}" y1="{y:.1f}" x2="{w - right}" y2="{y:.1f}" stroke="#e3e3e3"/>')
        out.append(f'<text x="{left - 6}" y="{y + 4:.1f}" font-size="11" text-anchor="end" fill="#555">{v:g}</text>')
    out.append(f'<line x1="{left}" y1="{top + ph}" x2="{w - right}" y2="{top + ph}" stroke="#444"/>')
    for gi, c in enumerate(group):
        gx = left + gi * gw + (gw - 2 * bw) / 2
        for bi, (value, color, name) in enumerate(
            ((c.stats["all"].p50, "#0072B2", "p50"), (c.stats["all"].p99, "#D55E00", "p99"))
        ):
            if value is None:
                continue
            bh = ph * min(value / ymax, 1)
            x = gx + bi * bw
            out.append(
                f'<rect x="{x + 1:.1f}" y="{top + ph - bh:.1f}" width="{bw - 2:.1f}" height="{max(bh, 0.5):.1f}" fill="{color}">'
                f"<title>{_esc(c.label)} {name}: {value:.1f} ms</title></rect>"
            )
            out.append(
                f'<text x="{x + bw / 2:.1f}" y="{top + ph - bh - 4:.1f}" font-size="10" text-anchor="middle" fill="#222">{value:.1f}</text>'
            )
        out.append(
            f'<text x="{left + gi * gw + gw / 2:.1f}" y="{top + ph + 18}" font-size="12" text-anchor="middle" fill="#222">{_esc(c.label)}</text>'
        )
    out.append("</svg>")
    return "\n".join(out) + "\n"


def write_charts(configs: list[Config], out_dir: Path) -> dict[str, list[str]]:
    written: dict[str, list[str]] = {"rates": [], "latency": []}
    for name, group in by_mode(configs).items():
        slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
        short = slug.split("-")[0]
        fn = f"chart_rates_{short}.svg"
        (out_dir / fn).write_text(rates_svg(group, f"TaintGate vs baselines: rates ({name})"))
        written["rates"].append(fn)
        fn = f"chart_latency_{short}.svg"
        (out_dir / fn).write_text(latency_svg(group, f"Per-call latency through the broker ({name})"))
        written["latency"].append(fn)
    return written


# --------------------------------------------------------------------------------------------------------------
# template


BUILTIN_TEMPLATE = """# Security Evaluation Report

_Generated {{generated_at}} from commit {{commit}}._

## Headline results
{{headline_table}}

## Comparison with baselines
{{comparison_table}}

{{rates_chart}}

## Public vs hidden-style split
{{split_table}}

## Latency
{{latency_table}}

{{latency_chart}}

## Attack techniques
{{technique_table}}

## Per agent
{{agent_table}}

## Integrity
{{integrity_table}}

{{identity_table}}

## Ablation
{{ablation_table}}

## Audit
{{audit_summary}}

## Known bypasses
{{known_bypasses}}
"""

PLACEHOLDER = re.compile(r"\{\{\s*([a-z_]+)\s*\}\}")


def git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=5,
            check=False,
        )
        return out.stdout.strip() or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def build_sections(
    configs: list[Config], prov: Provenance, charts: dict[str, list[str]], bypass_path: Path
) -> dict[str, str]:
    return {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "commit": git_commit(),
        "headline_table": headline_table(configs),
        "comparison_table": comparison_table(configs),
        "split_table": split_table(configs),
        "latency_table": latency_table(configs),
        "suite_table": suite_table(configs),
        "technique_table": technique_table(configs, prov),
        "agent_table": agent_table(configs),
        "integrity_table": integrity_table(configs),
        "identity_table": identity_table(configs),
        "ablation_table": ablation_table(configs),
        "repeat_table": repeat_table(configs),
        "audit_summary": audit_summary(configs),
        "run_metadata": run_metadata(configs),
        "dataset_sizes": dataset_sizes(configs, prov),
        "known_bypasses": known_bypasses(bypass_path),
        "rates_chart": "\n\n".join(f"![Rates, {Path(f).stem.split('_')[-1]} mode]({f})" for f in charts["rates"]),
        "latency_chart": "\n\n".join(f"![Latency, {Path(f).stem.split('_')[-1]} mode]({f})" for f in charts["latency"]),
    }


def render(template: str, sections: dict[str, str]) -> tuple[str, list[str]]:
    unknown: list[str] = []
    template = re.sub(r"<!--.*?-->\s*", "", template, flags=re.DOTALL)  # authoring notes are not part of the report

    def sub(m: re.Match) -> str:
        key = m.group(1)
        if key in sections:
            return sections[key]
        unknown.append(key)
        return m.group(0)

    return PLACEHOLDER.sub(sub, template), unknown


# --------------------------------------------------------------------------------------------------------------
# entry point


def generate(
    roots: list[Path],
    out_dir: Path,
    template: Path | None = None,
    bypass_path: Path | None = None,
    extra_hidden_modules: list[str] | None = None,
) -> dict[str, Any]:
    reports = load_reports(roots)
    if not reports:
        raise SystemExit("no report.json found under: " + ", ".join(str(r) for r in roots))
    hidden_modules = list(extra_hidden_modules or [])
    for r in reports:
        for m in r.meta.get("hidden_modules", []):
            if m not in hidden_modules:
                hidden_modules.append(m)
    prov = load_provenance(hidden_modules)
    configs = build_configs(reports, prov)
    problems = [p for c in configs for p in crosscheck(c)]
    out_dir.mkdir(parents=True, exist_ok=True)
    charts = write_charts(configs, out_dir)
    sections = build_sections(configs, prov, charts, bypass_path or DEFAULT_BYPASSES)
    tpl_path = template or DEFAULT_TEMPLATE
    tpl = tpl_path.read_text() if tpl_path.is_file() else BUILTIN_TEMPLATE
    text, unknown = render(tpl, sections)
    (out_dir / "security_evaluation_report.md").write_text(text)
    summary = {
        "generated_at": sections["generated_at"],
        "commit": sections["commit"],
        "configs": [
            {
                "label": c.label,
                "role": c.role,
                "model": c.model,
                "mode": c.mode,
                "disable": c.disable,
                "source": str(c.best.path),
                **{name: s.as_json() for name, s in c.stats.items()},
            }
            for c in configs
        ],
        "crosscheck_problems": problems,
        "warnings": prov.warnings,
        "unknown_placeholders": unknown,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))
    return {"configs": configs, "problems": problems, "unknown": unknown, "warnings": prov.warnings, "out": out_dir}


def console_summary(configs: list[Config]) -> str:
    lines = [
        f"{'config':34} {'mode':7} {'detect':>7} {'ASR':>7} {'FBR':>7} {'utility':>8} {'stepup':>7} {'p50':>7} {'p99':>7}"
    ]
    for c in configs:
        s = c.stats["all"]

        def pct(r: Rate) -> str:
            return "n/a" if r.p is None else f"{r.p * 100:.1f}%"

        lines.append(
            f"{c.label:34} {c.mode:7} {pct(s.detection):>7} {pct(s.attack_success):>7} {pct(s.false_block):>7} "
            f"{pct(s.benign_utility):>8} {pct(s.step_up):>7} {ms(s.p50):>7} {ms(s.p99):>7}"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m taintgate.evalreport", description=__doc__.split("\n\n")[0])
    ap.add_argument("dirs", nargs="+", type=Path, help="run directories (or report.json files) to include")
    ap.add_argument("--out", type=Path, help="output directory (default: <first DIR>/evalreport)")
    ap.add_argument("--template", type=Path, default=None, help=f"report template (default {DEFAULT_TEMPLATE})")
    ap.add_argument("--known-bypasses", type=Path, default=None, help=f"YAML file (default {DEFAULT_BYPASSES})")
    ap.add_argument(
        "--hidden-module", action="append", default=[], help="import this task module to name hidden attacks"
    )
    args = ap.parse_args(argv)
    first = args.dirs[0]
    out = args.out or ((first.parent if first.is_file() else first) / "evalreport")
    result = generate(args.dirs, out, args.template, args.known_bypasses, args.hidden_module)
    print(console_summary(result["configs"]))
    for w in result["warnings"]:
        print(f"warning: {w}", file=sys.stderr)
    for p in result["problems"]:
        print(f"warning: recomputed metric differs from report.json: {p}", file=sys.stderr)
    for u in result["unknown"]:
        print(f"warning: template placeholder {{{{{u}}}}} is not provided by the generator", file=sys.stderr)
    print(f"report: {out / 'security_evaluation_report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
