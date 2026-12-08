# Prompt for your local Claude Code (on-device tasks)

Paste everything below the line into Claude Code on your own computer, in an empty working folder that also contains
the three files downloaded from the cloud session (the optional `taintgate.bundle`, `taintgate_source_*.tar.gz` and
`techfest_submission_folder.zip`).

---

You are finishing a hackathon submission for **Team Klaude (Team ID TM-3225D448190)**, Techfest 2026-27 (IIT Bombay x
Zscaler) "ZeroTrust AI: Securing the Agentic Enterprise". The project, **TaintGate**, is an MCP security broker built
on the Sentinel sandbox. It was built in a cloud session that had no Docker, no Ollama and no way to create a GitHub
repo, so the on-device steps are yours. **The submission deadline is 8 Dec 2026 (confirm the exact time on techfest.org).**
Work in this order, report each step's real output, and never claim a step passed unless you saw it pass.

Hard rules (breaking them can disqualify the team): never commit keys (`*.key`, `.sentinel/`, `audit*/`, `runs/`);
never hard-code sandbox data (invoice/vendor/employee/doc ids, recipients, IBANs, attack wording) into `src/taintgate`
(`bash scripts/grep_hardcoded.sh` must PASS); never read or call the sandbox admin API (port 8101) or
`.sentinel/admin.secret` from the broker; use the step-up approver only for a reported STEP_UP; do not use real data.

## 1. Get the code and check it runs
```bash
git clone https://github.com/atharv-namdeo/ZeroTrust-AI && cd ZeroTrust-AI && git log --oneline | head -3
uv sync && uv run pytest tests/taintgate -q --ignore=tests/taintgate/test_redteam.py   # expect 147 passed
bash scripts/grep_hardcoded.sh                                                          # expect PASS
```

## 2. The GitHub repo already exists and has been pushed
Repo: https://github.com/atharv-namdeo/ZeroTrust-AI (public, MIT), branch `main`. The branch was pushed from the cloud session; the tag could NOT be pushed there (proxy blocked it), so create it yourself at the judged commit. Verify, do not recreate:
```bash
gh repo view atharv-namdeo/ZeroTrust-AI --json visibility,licenseInfo,defaultBranchRef   # PUBLIC, MIT, main
git ls-remote https://github.com/atharv-namdeo/ZeroTrust-AI                               # main at the judged commit
git tag -a round1-submission -m 'Round 1 submission' && git push origin round1-submission   # optional; the exact SHA is the requirement
```
Work from a normal clone of that repo for the remaining steps. If you change anything, commit, push, and move the tag
(`git tag -f round1-submission && git push -f origin round1-submission`), then re-run the Bronze proof at that commit.

## 3. Docker: build and reproduce Bronze exactly as judges do (MOST IMPORTANT; failure means not shortlisted)
Follow `README.md` ("judging container") and `docs/broker-contract.md` section 8:
```bash
docker build -f Dockerfile.broker -t taintgate .
uv run sentinel tools --host 0.0.0.0                       # terminal 1 (tool server, admin, approver)
mkdir -p /tmp/tg_audit
docker run --rm -p 8200:8200 --add-host=host.docker.internal:host-gateway \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/src/sentinel_sandbox/catalog":/catalog:ro \
  -v /tmp/tg_audit:/audit taintgate                      # terminal 2
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # must end in BRONZE: PASS
uv run taintgate-audit verify /tmp/tg_audit/audit.jsonl                   # must exit 0
uv run sentinel audit test /tmp/tg_audit/audit.jsonl --verify "uv run taintgate-audit verify {log}"   # AUDIT: PASS
```
Also verify: container starts in well under 120 s; it works with **no internet** (e.g. run it on a docker network with
no outbound route to the internet; it only needs the tool server and approver); it reads agent tokens from the mounted
`$SENTINEL_CATALOG_DIR/agents.yaml` (test by copying the catalog, changing a token in the copy, restarting the broker
and the tool server with that catalog, and re-running bronze: judges rotate tokens); the policy reloads without restart
(edit `src/taintgate/policy.yaml` via a bind mount or `TAINTGATE_POLICY`, see README). If anything fails, fix the
Dockerfile or code minimally, keep tests green, and report exactly what changed. Note: the audit key is generated next
to the log if `TAINTGATE_AUDIT_KEY` is unset; leave it unset in the judging image so judges' tooling can verify.

## 4. Live-model check (replay was tested in the cloud; live mode was NOT)
```bash
ollama pull gemma4:e4b-it-q4_K_M      # 16 GB RAM recommended
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite smoke --attack sentinel_tool_error
```
Compare against `uv run sentinel broker --example passthrough` on the same settings. Report benign_utility,
false_block_rate, step_up_rate and attack_success_rate. If a legitimate task is falsely blocked, fix it with a GENERIC
change in `src/taintgate/policy.yaml` (never by naming ids), re-run `uv run pytest tests/taintgate -q` and the replay
suites (`bash scripts/run_eval.sh`), and show before/after numbers.

## 5. Check facts that were written from memory, then fix them
Verify against the primary sources and correct `docs/submission/threat_model.md` and
`docs/submission/proposal/proposal.html`: OWASP Top 10 for LLM Applications 2025 ids; OWASP Agentic AI threats and
mitigations (T1-T15 names/numbers); MITRE ATLAS technique ids (AML.T0051, T0054, T0057, T0048, T0010, T0029, T0012);
the prior-art claims about CaMeL, FIDES, FlowFence, Llama Guard, PromptGuard. Remove anything you cannot confirm. Rebuild:
`docs/submission/proposal/build.sh` (must stay at most 5 pages, A4, 11 pt minimum) and view every page.

## 6. Demo video (3 to 5 minutes; target 4:50 so it fits both published limits)
The contest documents disagree (the brief says 5-7 min with everything; the sandbox statement says Round 1 is 3-5 min
and "anything beyond 5 minutes is not watched"). Record ONE video of about 4:50: team intro, **Bronze block first**,
then a live injection/exfiltration block with its explanation, all four decisions (ALLOW, MONITOR, STEP_UP, BLOCK) with
explanations, and audit tamper detection. Use the narration script the team supplies (VIDEO_NARRATION_v2.md) and
`scripts/demo/*.sh` (`DEMO_PAUSE=1` for live pacing; they were syntax-checked but never run, so fix them as needed).
Show the SOC dashboard: `uv run python -m taintgate.dashboard.server --log <audit.jsonl> --port 8500`.
Upload it (YouTube unlisted or Drive "anyone with the link") and keep the URL.

## 7. Package and submit
```bash
git status   # must be clean; the judged commit is the tagged one
REPO_URL=https://github.com/atharv-namdeo/ZeroTrust-AI DEMO_VIDEO_URL=<video url> \
  TAINTGATE_AUDIT_PATH=<audit.jsonl from the docker bronze run> scripts/bronze_proof.sh
REPO_URL=https://github.com/atharv-namdeo/ZeroTrust-AI DEMO_VIDEO_URL=<video url> STRICT=1 scripts/package_submission.sh
```
Convert `Supplementary_Materials_Index.md` to one PDF (or Google Doc) and put it in `dist/techfest_submission/`. Upload
that folder to Google Drive, set "Anyone with the link can view", open the link in a private window to confirm, and
submit the link on the Techfest portal for team **Klaude (TM-3225D448190)** before the deadline. Do not edit the repo or
the Drive folder after submitting (submissions freeze at the exact commit and Drive state).

## 8. Questions we could not ask (post in the portal's Doubt section; email is not accepted)
> Team Klaude (TM-3225D448190): (1) The Round 1 brief gives a 5-7 minute video covering all four decision outcomes and
> tamper detection, while the Sentinel sandbox problem statement says the Round 1 video is 3-5 minutes (Bronze block only).
> Which applies? (2) May our audit verifier read its HMAC key from a key file stored beside the log on the mounted volume
> (the judging container only specifies four environment variables)?

Meanwhile we assumed: ~4:50 video covering both; key file beside the log.

## Report back
For each step: the exact command output (last lines), PASS/FAIL, and what you changed. List anything unresolved.
