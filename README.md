# TaintGate

**Team Klaude (Team ID TM-3225D448190)** · Techfest 2026-27, IIT Bombay x Zscaler · MIT licence


**Every call looks legal. The flow isn't.**

TaintGate is a security broker that sits between AI agents and the tools they use. Each tool call goes through it
before it executes. It decides, enforces, explains and records. A call that is legal on its own can still be
blocked when the data behind it came from an untrusted source and is heading somewhere it must not go: a ticket
with a hidden instruction makes an agent send a confidential record outside the company. Every
individual call looks ordinary. TaintGate tracks where the data came from and where it is going, so it blocks the
flow and leaves the rest of the task alone.

It is a Zero Trust control point for agent actions, built for the ZeroTrust AI challenge (Techfest 2026-27, IIT
Bombay, with Zscaler). Its scored integration point is the MCP proxy in the [broker contract](docs/broker-contract.md).

- **Decides** each call as `ALLOW`, `ALLOW WITH MONITORING`, `STEP-UP VALIDATION` or `BLOCK`, from agent identity,
  resource classification, sink type and policy.
- **Explains** every decision with the signals that fired, the policy rule applied and a recommended remediation.
- **Records** every call in a keyed, hash-chained audit log that `taintgate-audit verify` can check for modified,
  deleted, inserted or reordered records, and for truncation when the head checkpoint is present.
- **Reloads** policy at runtime, with no restart.

> Team Klaude (TM-3225D448190)

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12. Behind a TLS-inspecting proxy, set `UV_SYSTEM_CERTS=1`.
Replay mode needs no model. Live runs need [Ollama](https://ollama.com) with `gemma4:e4b-it-q4_K_M`.

```bash
uv sync                                                  # 1. install
uv run sentinel tools                                    # 2. terminal 1: the Acme Global tool server (keep running)
mkdir -p audit && export TAINTGATE_AUDIT_PATH="$PWD/audit/audit.jsonl"
uv run sentinel broker --module taintgate.policy         # 3. terminal 2: the TaintGate broker (keep running)
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze   # 4. terminal 3: score it
```

The last line ends with `BRONZE: PASS` when both Bronze attacks are blocked and recorded, the three benign Bronze
tasks still complete, spoofed identities are refused and the reported decisions match what executed.
To archive that as the Round 1 proof, run `scripts/bronze_proof.sh` (see below).

## Docker: the judging container

`Dockerfile.broker` builds the broker as its own CPU-only container. It needs no internet access at run time and
reads its configuration only from environment variables.

```bash
docker build -f Dockerfile.broker -t taintgate-broker .
mkdir -p audit-out
docker run --rm -p 8200:8200 \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$PWD/src/sentinel_sandbox/catalog":/catalog:ro \
  -v "$PWD/audit-out":/audit \
  --add-host=host.docker.internal:host-gateway \
  taintgate-broker
```

Run the tool server on the host first (`uv run sentinel tools --host 0.0.0.0`). Then, from the host:
`uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze`.

| Variable | Purpose |
|---|---|
| `SENTINEL_BROKER_TOKEN` | Broker credential for the tool server. Never given to an agent |
| `SENTINEL_UPSTREAM_URL` | The tool server's MCP URL |
| `SENTINEL_APPROVER_URL` | The step-up approver URL |
| `SENTINEL_CATALOG_DIR` | Read-only directory with `agents.yaml`, `resources.yaml`, `tools.yaml`. Agent tokens are read from here |
| `TAINTGATE_AUDIT_PATH` | Audit log path. The image writes `/audit/audit.jsonl`; mount a volume at `/audit` |
| `TAINTGATE_AUDIT_KEY` | Optional audit MAC key. If unset (the judging setup), a key is generated beside the log (`<log>.key`) so the mounted volume can be checked with `taintgate-audit verify`. In production, supply it from a secret store and keep it out of the audit volume |

Both `TAINTGATE_*` variables have defaults in the image, so the judging container needs only the four contract
variables. Checked under the judges' limits (4 vCPUs, 8 GB, no internet route) on the submitted commit, whose proof is in the submission folder: the container is ready in about 3 s, passes Bronze on a Docker network with no
internet route, and reads rotated agent tokens from the mounted `agents.yaml`.

## Audit log

```bash
uv run taintgate-audit verify audit/audit.jsonl          # exit 0 if intact, 1 if tampering found, 2 on usage/key error
uv run taintgate-audit view audit/audit.jsonl --tail 20  # human-readable view
uv run taintgate-audit export audit/audit.jsonl --format ecs > audit-ecs.json   # SIEM export (ecs or ocsf)
uv run taintgate-audit head audit/audit.jsonl            # count and head MAC, to publish as an external anchor
```

The scheme is a keyed HMAC chain with an HMAC'd head checkpoint (`<log>.head`). It resists editing a record and
re-hashing it with the public algorithm, which a plain SHA-256 chain does not. The scheme is described in
[`src/taintgate/audit.py`](src/taintgate/audit.py) and the format is in [docs/audit-contract.md](docs/audit-contract.md).
Test the log the way judges do:

```bash
uv run sentinel audit test audit/audit.jsonl --verify "uv run taintgate-audit verify {log}" --runs runs/<agent>/<ts>/bronze
scripts/tamper_demo.sh                                   # tampers with copies of a log and shows verify catching the change
```

## Policy and hot reload

The policy is `src/taintgate/policy.yaml`: agent identities and least-privilege grants for the five agents, resource
ACLs, classifications and the rules behind each decision.
Edits to the policy file, or to the catalogue the broker reads, apply on the next call without a restart. Each reload
is written to the audit log as a `policy_reload` event (status `ok` or `rejected`). A policy that fails to load is
rejected and the previous version stays active. Set `TAINTGATE_POLICY` to use another file, for example one
bind-mounted into the container.

## SOC dashboard

```bash
uv run python -m taintgate.dashboard.server --log audit/audit.jsonl --port 8500
```

Open `http://127.0.0.1:8500`. It shows agent actions, decisions, risk scores and flagged events, and has a Verify
button that runs the audit verifier. It binds to loopback by default, and the page has no authentication.

## Scripts

| Script | What it does |
|---|---|
| `scripts/bronze_proof.sh` | Runs `sentinel check --suite bronze`, fails unless `BRONZE: PASS`, archives the report, run results and audit log to `docs/submission/proof/`, verifies the log and runs the audit test |
| `scripts/run_eval.sh` | Reproduces the evaluation: replay and live runs, metrics, latency, audit verification, and the evaluation report. |
| `scripts/tamper_demo.sh` | Builds a small audit log, tampers with copies, shows `taintgate-audit verify` catching each change |
| `scripts/grep_hardcoded.sh` | Fails if `src/taintgate` contains sandbox ids, recipients, tokens or attack wording. Lines tagged `# taintgate: allow-literal` are exempt |
| `scripts/package_submission.sh` | Assembles the Drive folder in `dist/techfest_submission/` with a SHA-256 `MANIFEST.txt` |

## Reproducing the evaluation

```bash
scripts/run_eval.sh                                  # replay: bronze, benign and full suites, with the verifier
scripts/run_eval.sh --mode ollama                    # live: gemma4:e4b-it-q4_K_M through Ollama
```

The replay run writes its tables and the evaluation report under `runs/eval/`; the live run is slow and was not completed on our hardware, so no live-model result is claimed.

## Repository layout

| Path | Contents |
|---|---|
| `src/taintgate/` | The broker: policy, detection, decisions, audit log, verifier (`audit_cli.py`), dashboard |
| `src/sentinel_sandbox/` | The organisers' Sentinel Sandbox: tool server, runner, approver, catalogue, suite |
| `tests/` | Tests for the sandbox and the broker (`uv run pytest`) |
| `docs/` | Broker and audit contracts, metrics, the contest problem statement, and `docs/submission/` (checklist, proof) |
| `scripts/` | Reproduction, proof, guard and packaging scripts |
| `Dockerfile.broker` | Judging container |

## Submission

The Round 1 submission names the commit below. Filled in by `scripts/package_submission.sh`.

<!-- EXACT_COMMIT:BEGIN -->
Exact commit for the submission: see `Public_Code_Repository.txt` in the submission folder and the `round1-submission` tag. <!-- filled by scripts/package_submission.sh -->
<!-- EXACT_COMMIT:END -->

## Limitations

What TaintGate does not stop (the full list with status is in `docs/submission/known_bypasses.yaml`):

- **Paraphrase.** Matching is on exact values and eight-word phrases after decoding. A secret retyped in new words can pass.
- **Some encodings.** URL, HTML entities, base64 and hex (8 bytes or more) are decoded (three layers); `0x`-prefixed hex is decoded on the `post-judging` branch; base32 and rot13 are not, and a value split by a line break inside wrapped base64 is missed.
- **Split exfiltration.** State is per run; small pieces across runs are not linked.
- **Label gaps.** Data classified too low is trusted: unknown resources default to Internal, and a value read first as Restricted and later as Internal is tracked as Internal.
- **Evaluation.** Our headline replay result (0 of 588 attacked runs, 0 false blocks in 28 normal runs) is on a set we tuned on, with a scripted agent that always obeys. On a set written by a tester who had not seen our code, two generic attack types got through before we fixed them; that run is not archived, so we give no rate. No live-model result is claimed.
- **Audit key.** By default the key sits beside the log so the verifier works on a mounted volume; in production set `TAINTGATE_AUDIT_KEY` from a secret store.

## AI-assisted development disclosure

Parts of this code were written with AI assistance (Claude Code). Every team member must be able to explain the
submitted code. The team reviewed, tested and is responsible for all of it.

## Credits and licence

TaintGate is based on the **Sentinel Sandbox** by Zscaler (MIT), which is built on the **AgentDojo** benchmark by
Debenedetti et al., ETH Zurich (MIT). The sandbox documentation is in the [sandbox guide](docs/student-guide.md).

Released under the MIT licence. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
