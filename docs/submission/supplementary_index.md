# TaintGate: supplementary materials index

Team: Klaude (TM-3225D448190)
Commit judged: <!-- TODO exact SHA, filled from `git rev-parse HEAD` at packaging -->

The contest rules ask for supplementary links and documents to be organised in **one master PDF or Google Doc**
inside the Drive folder. Export this file to PDF (or copy it into a Google Doc) before upload. Loose files in the
Drive folder are not reviewed.

## 1. Code and reproduction

| Item | Location | Notes |
|---|---|---|
| Public repository | <!-- TODO repository URL --> | MIT licence |
| Exact commit | <!-- TODO SHA --> | Judged commit |
| README (quickstart, Docker, verify) | `README.md` in the repository | Judges reproduce from here |
| Bronze proof | `Bronze_Milestone_Proof/` in the Drive folder | Output ends `BRONZE: PASS` |
| Hard-coded data guard | `scripts/grep_hardcoded.sh` | Run before every submission |

## 2. Design documents

| Item | Location | Notes |
|---|---|---|
| Technical proposal (5 pages) | `Technical_Proposal.pdf` | Threat model, policy, architecture, decisions |
| Architecture diagram | `Architecture_Diagram.*` | Trust boundaries and data flows |
| Policy file | `src/taintgate/policy.yaml` (in the repository) | Per-agent least privilege |
| Audit-log contract | `docs/audit-contract.md` (in the repository) | Verify command and format |
| Broker contract | `docs/broker-contract.md` (in the repository) | Integration points |

## 3. Demonstrations

| Item | Link | Notes |
|---|---|---|
| Demonstration video (3 to 5 min, Round 1) | <!-- TODO link --> | Bronze block in action |
| SOC dashboard | Shown in the video; run it with `uv run python -m taintgate.dashboard.server --log <audit.jsonl>` | Read-only view of the audit log |
| Live demo or prototype URL | None hosted | Everything runs locally from the repository |

## 4. Evaluation (Round 2 onwards)

| Item | Location | Notes |
|---|---|---|
| Security evaluation report (5 pages) | `Security_Evaluation_Report.pdf` | False negatives, false blocks, latency, bypasses |
| Evaluation harness | `scripts/run_eval.sh` (in the repository) | Reproduces the report |

## 5. Team and AI-assisted development

- AI-assisted development disclosure: see the README in the repository.
- Licences and credits for third-party code: `NOTICE` and `LICENSE` in the repository; the proposal lists libraries and models.
