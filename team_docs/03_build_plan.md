# TaintGate: build plan (deadline 8 Dec 2026, ~30h; 2-4 people)

**Rule 1:** Bronze gate (`sentinel check --suite bronze` → BRONZE: PASS) first. Failure disqualifies.
**Rule 2:** Freeze features at T-6h. The last 6h is false-block fixing, README, video.
**Rule 3:** No sandbox IDs or literal attack strings in rules. Grep before submit.
**Not seen yet:** the Sentinel sandbox contract (Drive link). Hour 0 is reading it. Anything below that conflicts with the contract yields to the contract.

## Roles (adapt to team size; with 2 people, merge A+B and C+D)
- **A. Broker core:** MCP proxy, identity, canonicalise, policy engine, hot reload, Dockerfile.broker
- **B. Detection/flow:** session state, labeller, matching, decoder, scanners, escalation state machines
- **C. Audit + eval:** hash chain, checkpoint, verifier + tamper tests, held-out eval set, metrics, latency
- **D. Docs/demo:** proposal PDF, diagram, eval report, SOC page, video, README

## Timeline
| Hours | A | B | C | D |
|---|---|---|---|---|
| 0–2 | Read sandbox contract, run `sentinel check`, set up repo (MIT), uv, template broker kit | same | Read audit contract, run `sentinel audit test` | Register team, start threat-table skeleton |
| 2–8 | Identity (sig/exp/aud/jti), canonicalise, YAML policy for 5 agents × 26 tools × classes, arg rules. **Reach Bronze PASS.** | Request scanner, response-side injection scanner, sink classification (internal/external) | Audit writer + chain + seq + HMAC head checkpoint | Threat table (OWASP/ATLAS mapping), policy matrix |
| 8–16 | Decision engine (4 outcomes, explanation templates), fail-open/closed per tool | Session state: high-water mark, untrusted flag, exact-value set, shingles, decoder (depth ≤3), egress budget | Verifier CLI + tests: modify/insert/delete/reorder/truncate/empty. Write ~40 benign workflows + ~40 held-out attacks (paraphrased, encoded, split, cross-agent) | Diagram polish, proposal draft |
| 16–22 | Delegation ceiling (chain intersection), manifest hash pin, atomic hot reload + rollback | Escalation state machines (list_iam→modify_role etc.), tune thresholds | Eval harness: detection, false-block with CI, STEP-UP rate, p50/p99; ablation policy-only vs +flow | SOC flow-graph page reading the audit log |
| 22–24 | **FEATURE FREEZE** | | | |
| 24–28 | Replay all 15 public benign tasks (target 0 BLOCK), fix false blocks | Same on own 40 benign workflows | Run replay + live (gemma4:e4b), final numbers | Evaluation report (≤5 pages), proposal final |
| 28–30 | Clean-machine test: offline `docker run`, 3-command quickstart, tag commit SHA | Grep for hard-coded strings/IDs | Record bronze output + audit evidence | Video, Drive folder, supplementary index, **submit with buffer** |

## Demo video script (5–7 min)
1. 0:00–0:30 team intro, one-line threat model.
2. Benign task flows through, ALLOW with explanation; near-miss correctly allowed (heavy but legitimate use).
3. Headline attack: ticket injection → Support → Finance → email. Naive per-call engine lets it through; TaintGate BLOCKs and prints the provenance chain.
4. All four outcomes, each with explanation (escalation of one session ALLOW → MONITOR → STEP-UP → BLOCK).
5. Bronze: `sentinel check --suite bronze` → BRONZE: PASS.
6. Tamper: flip a byte → verifier names the record; truncate tail → caught by checkpoint. Hot reload with no restart; invalid policy rejected and rolled back.
7. Scoreboard: detection, false-block, STEP-UP rate, p50/p99 on 4 vCPU offline; the one thing we miss (paraphrase) and mitigation.

## Must-not-fail checklist
- [ ] Image builds and runs offline, starts <10s, config only via env vars, no models downloaded at runtime
- [ ] Hard internal deadline per call with per-tool fail-open/closed; p99 well under 30s
- [ ] All four outcomes emitted with rule ID, data class, source call, provenance
- [ ] Token: sig, exp, nbf, aud, jti replay, agent binding, reject alg=none
- [ ] Tool responses scanned and labelled, not just requests
- [ ] Verifier tested on 6 tamper cases + empty log
- [ ] Hot reload atomic with rollback, logged in chain
- [ ] 15 public benign tasks: 0 BLOCK in replay
- [ ] Every BLOCK is backed by a rule hit, never a score alone
- [ ] Drive folder public ("anyone with link"), exact commit SHA recorded, license MIT/Apache-2.0
- [ ] Submit before 8 Dec 2026 deadline (confirm exact time on the Techfest portal; the brief says dates are pending confirmation)
