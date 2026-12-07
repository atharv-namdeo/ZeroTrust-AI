# TaintGate: Technical Proposal Outline (max 5 pages, A4, 11pt+)

Tagline: **Every call looks legal. The flow isn't.**
Novelty claim: an MCP broker that enforces information flow across calls and agents, blocking exfiltration that every individual tool call, and any per-call text detector, would allow.

## Page 1. Problem, threat model
- Challenge question restated: can this agent do this action on this resource right now, and can we enforce, explain and prove it?
- Key insight: attacks can be paraphrased or encoded, but they must (a) move classified data to an untrusted sink or (b) take a privileged action triggered by untrusted input. Flow invariants are phrasing-independent.
- **Threat table** (columns: threat | attack path | control | residual risk | test ID). Map to OWASP LLM Top 10 (LLM01 prompt injection, LLM02 sensitive info disclosure, LLM06 excessive agency, LLM07 system prompt/tool leakage) and OWASP Agentic AI threats (tool misuse, privilege compromise, confused deputy, memory/context poisoning).
  Rows to include: direct injection, indirect injection via tool output, tool-description poisoning/rug-pull, confused deputy via delegation, privilege escalation sequence, argument smuggling/path traversal, encoded exfil, split/low-and-slow exfil, forged/replayed/expired token, audit tampering (modify/insert/delete/reorder/truncate), policy hot-reload abuse.
- **Trust boundaries:** agent ↔ broker ↔ tools; broker state not reachable from agent.

## Page 2. Policy model
- Matrix: 5 agents (Finance, HR, Cloud Ops, Security Investigator, Customer Support) × 26 tool classes × 4 data classes (Public/Internal/Confidential/Restricted).
- YAML schema: allowed tools, max data class, argument constraints (amount caps, recipient allowlist, no wildcards, no `../`, resource ownership), egress destinations, per-tool fail-open/fail-closed with justification (e.g. read-only lookups fail-open+monitor; egress/write/IAM fail-closed).
- Deny by default; canonicalise tool names and resource paths before evaluation.
- Delegation: effective ceiling = intersection of scopes along `delegation_chain`.

## Page 3. Broker architecture and detection
- Containerised MCP proxy, CPU-only, no network, env-var config, hard internal deadline well under 30s.
- Pipeline per call: identity (sig, exp, nbf, aud, jti replay, agent binding) → canonicalise → policy + argument rules → session state → detectors → decision → audit → forward → label response.
- **Session state:** high-water classification; untrusted-origin flag; exact sensitive-value set (≥6 chars, from sensitive-tagged fields, minus tokens seen in Public data or the request); 8-word shingle hashes of classified responses; cumulative egress budget by class.
- **Detectors (all weak signals feeding a score except hard rules):** request argument scanner, response-side injection scanner (flags session, never blocks a read), decoder (base64/hex/URL, depth ≤3, ≤64KB), escalation state machines (list_iam→modify_role etc.), tool-manifest hash pin.

## Page 4. Decision engine and explainability
- Inputs: identity, session trust score, intent/risk, resource sensitivity, policy, sink class.
- Matrix: internal+Confidential → ALLOW WITH MONITORING; external+Confidential → STEP-UP; external+Restricted or matched secret → BLOCK; untrusted-origin argument to high-risk sink → STEP-UP; clean → ALLOW. **Every BLOCK is backed by a rule hit, never a score alone.**
- Explanation template: decision, rule ID, data class, source call ID, provenance chain, match %, remediation. Example: "BLOCK: 87% of get_payroll (Restricted, call #4) found base64-encoded in send_email.body to external domain. Chain: ticket → Support → Finance → send_email. Remediation: use the approved reporting tool."
- STEP-UP is rate-limited and batched to avoid approval fatigue; report STEP-UP per 100 benign requests.

## Page 5. Audit, runtime policy, novelty, limits
- Audit: JSONL, hash chain + sequence numbers, HMAC'd head checkpoint in separate file (catches tail truncation), verifier CLI with exit codes naming the broken record; tests for modify/insert/delete/reorder/truncate/empty.
- Hot reload: validate → atomic swap → rollback on error, reload logged into the chain.
- Novelty: black-box information-flow control at the MCP layer + delegation ceiling; contrast with CaMeL/FlowFence (require agent changes).
- **What we do NOT catch** (honest limits): semantic paraphrase/summarisation (mitigated by high-water mark, budget, STEP-UP), custom ciphers, stego, agent-internal reasoning channels, wrong labels from the catalogue.
- Scale: stateless broker + external session store; audit chain sharded per session or per replica with periodic anchoring.

## Separate artifacts
- Architecture diagram: see 02_architecture.svg
- Security Evaluation Report (≤5 pages): dataset sizes and split, held-out paraphrased/multi-step attack set, FNR, false-block rate with confidence interval, STEP-UP rate, p50/p99 on 4 vCPU, ablation (policy-only vs +flow), known bypasses.
- Repo: MIT/Apache-2.0, 3-command quickstart, Dockerfile.broker, CI tests, audit verify command, exact commit SHA, no hard-coded sandbox IDs or attack strings (grep before submit).
- Video (5–7 min): see build plan.
