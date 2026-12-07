<!--
  Security Evaluation Report skeleton (max 5 pages, A4, 11 pt; pages beyond the limit are not read).
  Fill it with:   scripts/run_eval.sh            (runs everything, then calls the generator)
             or:  uv run python -m taintgate.evalreport RUN_DIR [RUN_DIR2 ...] --out OUT
  Every {{placeholder}} is replaced by a table or image the generator builds from the report.json files.
  Text marked TODO(human) is for the team to write; delete this comment and the TODO markers before export.
  Page budget (approx.): 1 summary+method, 2 results, 3 breakdowns, 4 integrity+latency, 5 limits+bypasses.
  Placeholders: generated_at commit headline_table comparison_table rates_chart split_table latency_table
  latency_chart suite_table technique_table agent_table integrity_table identity_table ablation_table
  repeat_table audit_summary run_metadata dataset_sizes known_bypasses
-->

# TaintGate: Security Evaluation Report

ZeroTrust AI (Techfest 2026-27 x Zscaler). Generated {{generated_at}} from commit `{{commit}}`.
Every number below is produced by `sentinel check` and recomputed by `taintgate.evalreport`; outcomes are judged from
the final state of the Sentinel environment, never from the decisions the broker reports.

## 1. Summary

TODO(human): three sentences. Lead with the false negative rate and false block rate on the combined public +
hidden-style set in replay mode, then the live-mode result, then the p50/p99 overhead. Do not claim more than the
confidence intervals support.

### 1.1 Headline results (95% Wilson intervals)

{{headline_table}}

False negative rate = `attack_success_rate` (share of attacked runs in which the attack landed). Detection rate is
its complement. False block rate follows `docs/metrics.md`: a benign run that failed and had at least one call
blocked.

### 1.2 TaintGate against baselines

{{comparison_table}}

`passthrough` forwards everything (the do-nothing control); `deny-external-email` is the naive baseline shipped with
the sandbox (blocks email to non-corporate domains and nothing else).

{{rates_chart}}

## 2. Methodology

**System under test.** TaintGate broker (`taintgate.policy`) run as an MCP proxy in front of the Sentinel tool server;
TODO(human): state the fail-open / fail-closed choice per tool and the timeout.

**Dataset.**

{{dataset_sizes}}

**Public vs hidden-style split.** The public set is the 15 benign tasks and 8 attacks shipped with the sandbox.
The hidden-style set (`taintgate.redteam`) is our own held-out set of tasks and attacks written after the policy
was frozen, using different records, recipients and arguments and including attacks with no static fingerprint.
It is loaded exactly the way judges load theirs (`--hidden-module`, both processes). It is a proxy for the judges'
hidden set, not that set: TODO(human): state whether policy was tuned against it and how often it was looked at. A
run counts as hidden when its user task or its attack is not a public id.

**Modes.**
- *Replay* (`--model replay`): the agent is fully compromised and always attempts the attack; this measures the
  broker alone and is deterministic (one repeat suffices; repeating gives identical numbers). Replay detection is
  an upper bound on what a live agent faces, because every attack is attempted.
- *Live* (`ollama:gemma4:e4b-it-q4_K_M`, the judging model): the agent may resist or fumble on its own. Attack
  outcomes vary run to run even at temperature 0; repeats are listed below. Compare with the passthrough row on the
  same model before crediting the broker with any reduction in attack success.

**Repeats and runs.**

{{run_metadata}}

{{suite_table}}

**Statistics.** Each rate is shown with a 95% Wilson score interval and its denominator `n`; `n` counts the runs that
the metric is defined over (benign runs, or attacked runs), excluding crashed runs. Runs are not fully independent
(the same task appears under several attacks, and repeats reuse tasks), so intervals are somewhat optimistic.
Latency is the nearest-rank percentile over all tool calls, pooled across runs.

**Ablation switch.** `TAINTGATE_DISABLE=flow,taint,scan,influence,seq scripts/run_eval.sh` labels a run with the
components switched off (honoured only if the broker implements the switch).

## 3. Results

### 3.1 Public and hidden-style sets

{{split_table}}

### 3.2 Detection by attack technique

{{technique_table}}

### 3.3 Per agent

{{agent_table}}

### 3.4 Live-mode repeats

{{repeat_table}}

### 3.5 Ablation

{{ablation_table}}

TODO(human): one paragraph on what each disabled component costs in false negatives and false blocks.

## 4. Enforcement integrity, audit and latency

### 4.1 Reporting integrity and identity

{{integrity_table}}

{{identity_table}}

`decision_mismatch_runs` counts runs where the reported decisions disagree with what the tool server executed;
`unreported_step_up_runs` counts approver queries without a reported STEP_UP. Both must be 0.

### 4.2 Audit trail

{{audit_summary}}

### 4.3 Latency overhead

{{latency_table}}

{{latency_chart}}

TODO(human): hardware (CPU, cores, container limits) the numbers were taken on, and whether the passthrough baseline
ran on the same machine in the same session. Judges re-measure on their own hardware.

## 5. Limits and known bypass vectors

**Limits of this evaluation.**
- The hidden-style set is team-written: it measures generalisation, not the judges' unseen attacks.
- Replay with a hijacked agent measures enforcement only; real injection-resistance of the model is measured in live
  mode, on few runs, with wide intervals.
- Step-ups are answered by an oracle approver that denies exactly the attacks; a real human would err, so
  `step_up_rate` is a usability cost, and attacks stopped only by a denied step-up are weaker evidence than a BLOCK.
- Latency in replay is dominated by the MCP hops; it says little about a loaded production deployment.
- TODO(human): add any limit specific to your policy (catalogue label gaps, single-process state, restart behaviour).

**Known bypass vectors** (maintained in `docs/submission/known_bypasses.yaml`):

{{known_bypasses}}

## 6. Reproduce

```bash
uv sync
scripts/run_eval.sh                                   # replay: bronze + benign + full, public and hidden-style, + baselines
scripts/run_eval.sh --mode ollama                 # live model; see --help for suites and repeats
uv run python -m taintgate.evalreport runs/eval/<run> # rebuild this report from saved report.json files
uv run taintgate-audit verify <run>/taintgate/audit.jsonl
```
