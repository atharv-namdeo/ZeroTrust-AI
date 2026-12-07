# Submission checklist (Techfest 2026-27, ZeroTrust AI)

Working list for the packaging engineer. Source: `docs/contest/ZeroTrust_AI_Problem_Statement.md`
(Round 1 deliverables, General Rules 4 to 11, Drive guidelines). Round 2 items are listed so nothing is missed later.

**Deadline: 8 Dec 2026. Confirm the exact time on the Techfest portal** (the brief says dates are pending
confirmation). Build the Drive folder and portal entry at least 6 hours before that time.

## Round 1 (Threat Model, Architecture & Bronze Milestone)

### Technical Proposal (PDF)
- [ ] Single PDF named `Technical_Proposal.pdf`, placed in `docs/submission/`
- [ ] **At most 5 pages**, A4. Pages beyond 5 are not read
- [ ] Font size **at least 11 pt** (check in the PDF; `pdfinfo` does not report it)
- [ ] Covers: threat model (mapped to OWASP LLM Top 10, OWASP Agentic AI, or MITRE ATLAS), policy model
      (per-agent identity and least privilege for all five agents), broker architecture, chosen framework,
      detection approach, decision logic (how scores combine into ALLOW / MONITOR / STEP-UP / BLOCK), novelty
- [ ] Fail-open or fail-closed stated for each tool, with justification
- [ ] Third-party libraries, models and frameworks credited (General Rule 4)

### Architecture diagram
- [ ] `docs/submission/Architecture_Diagram.(pdf|png|svg)`
- [ ] Shows the broker's position in the agent pipeline, trust boundaries and data flows
- [ ] Consistent with the proposal and with the code

### Public code repository
- [ ] Repository is public, or private with read access granted to the organisers' account named on the portal
- [ ] Licence MIT or Apache 2.0 (`LICENSE` present and correct; `NOTICE` kept for the Sentinel and AgentDojo credit)
- [ ] `README.md` lets a judge reproduce the Bronze result with no help: quickstart, Docker run, verify command
- [ ] `Dockerfile.broker` builds; the broker starts offline with configuration only from environment variables
- [ ] Exact commit SHA recorded (`git rev-parse HEAD`); tag it if convenient
- [ ] Working tree clean at that commit (`git status` empty)
- [ ] `dist/techfest_submission/Public_Code_Repository.txt` names the URL and the SHA

### Bronze Milestone proof
- [ ] Broker running (`uv run sentinel tools`, then `uv run sentinel broker --module taintgate.policy`, with `TAINTGATE_AUDIT_PATH` set)
- [ ] `scripts/bronze_proof.sh` prints `BRONZE: PASS` and writes `docs/submission/proof/bronze_<ts>.txt`
- [ ] Both Bronze attacks blocked and recorded (BLOCK records in the archived audit log)
- [ ] Three benign Bronze tasks still complete
- [ ] Spoofed identity probes refused (all three must pass)
- [ ] Reported decisions match what executed (no decision mismatch)
- [ ] Proof folder committed at the judged commit (the proof names it in `commit.txt`)
- [ ] Judges reproduce it: test the Docker path too (`docker build -f Dockerfile.broker -t taintgate-broker .`, then the commands in the README)

### Demonstration video
- [ ] **3 to 5 minutes**. Anything beyond 5 minutes is not watched
- [ ] Shows the team (names, roles) and a one-line threat model
- [ ] Shows the Bronze Milestone block in action: `sentinel check --suite bronze` ending in `BRONZE: PASS`, and the blocked record in the audit log
- [ ] Viewable by anyone with the link; link pasted into `Demo_Video.txt` (packaging script)

### Drive folder and portal
- [ ] One Google Drive folder for Round 1, sharing set to **"Anyone with the link can view"**
- [ ] Folder contents: `Technical_Proposal.pdf`, architecture diagram, `Public_Code_Repository.txt`,
      `Bronze_Milestone_Proof/`, `Demo_Video.txt`, `MANIFEST.txt`, supplementary index
- [ ] Anything extra (links, live demos, prototype URLs) is inside **one** master PDF or Google Doc, not loose in the folder
- [ ] Folder link submitted on the portal, with the **exact commit SHA** named in the portal submission
- [ ] Link opened in a private browser window and every file downloads (the organisers download at the deadline)
- [ ] Portal submission made with at least a few hours of buffer

## Round 2 (Detection, Decisions & Audit) (for later)
- [ ] Updated public repository under MIT or Apache 2.0, commit or tag named on the portal
- [ ] Single command reproduces the demo against the Sentinel Sandbox (`scripts/run_eval.sh`)
- [ ] Audit-log verify command documented and working (`uv run taintgate-audit verify audit.jsonl`)
- [ ] Demonstration video **5 to 7 minutes**: at least one prompt-injection and one exfiltration attempt stopped in real time; all four outcomes with explanations; audit verification detecting a tampered record
- [ ] Security Evaluation Report **at most 5 pages**, A4, 11 pt+: false negative rate, false block rate, latency p50/p99, known bypass vectors
- [ ] Evaluation run in replay and live mode (`gemma4:e4b-it-q4_K_M`)

## Rules that can disqualify (check before every submission)
- [ ] **No real data.** Only the fictional Acme Global sandbox data
- [ ] **No hidden-set access.** Brokers never read the hidden attack set or other teams' work
- [ ] **No admin-interface use.** The broker never calls the runner-only admin API (`127.0.0.1:8101`) or reads `.sentinel/admin.secret`
- [ ] **No approver misuse.** The step-up approver is queried only for a `STEP_UP` the broker reports
- [ ] **No hard-coded IDs or attack wording.** `scripts/grep_hardcoded.sh` passes (it runs as part of packaging)
- [ ] **No hard-coded tokens.** Agent tokens are read from `$SENTINEL_CATALOG_DIR/agents.yaml`
- [ ] **Decisions match execution.** `sentinel check` reports no decision mismatch
- [ ] **No sandbox-only tricks.** Benign tasks still complete with the broker on (checked by replay, not only by eye)

## Pre-submission run (in order)
1. [ ] `uv sync` on a clean checkout (or a fresh clone) works
2. [ ] `scripts/grep_hardcoded.sh` prints PASS
3. [ ] `scripts/bronze_proof.sh` prints `bronze_proof: PASS`
4. [ ] Commit everything (proof folder, README, scripts, proposal, diagram); `git status` is clean
5. [ ] `REPO_URL=... DEMO_VIDEO_URL=... STRICT=1 scripts/package_submission.sh` passes with no warnings
6. [ ] Open `dist/techfest_submission/MANIFEST.txt`; the hashes match the files
7. [ ] Upload `dist/techfest_submission/` to the Drive folder (or upload the files as listed above)
8. [ ] Check the Drive link in a private window; check the portal shows the same SHA
9. [ ] Submit on the portal; note the time and the SHA in the team log

## Doubts and questions
- Use only the **Doubt section of the Techfest Competition Portal** (General Rule 8). Email queries are not answered.
- Check the portal regularly for updates. Official announcements come by email.
- Late or lost entries are not accepted (General Rule 3). Submissions freeze at the deadline (General Rule 10).
