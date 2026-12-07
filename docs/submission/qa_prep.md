# TaintGate: Technical Q&A preparation (30 hardest questions)

For the shortlisted-team Q&A with Zscaler security engineers and IIT Bombay faculty. The problem statement says the
Round 3 Q&A is **5 minutes** and probes four things: **threat-model completeness, detection robustness, bypass scenarios,
and scaling to thousands of agent calls per second.** Five minutes is about six answers, so every answer below is meant to
be said in 20 to 30 seconds. Lead with the honest limit, then say what bounds it, then point to evidence.

**Roles** (from `team_docs/03_build_plan.md`; with fewer than four people the owner merges: A+B and C+D)

| Letter | Role | Owns |
|---|---|---|
| **A** | Broker core | MCP proxy, identity, policy engine, hot reload, fail modes, container, scaling design |
| **B** | Detection and flow | `flow.py`, `scan.py`, labelling, matching, decoder, sequences, red-team set |
| **C** | Audit and evaluation | `audit.py`, verifier, tamper tests, metrics, latency, evaluation report |
| **D** | Docs, demo and dashboard | threat model, proposal, SOC dashboard, video, licensing statement |

**Rules for everyone**
1. Never claim what is not built or not measured. If a number is not final, say "we measured it, it is in the report, section N" or do not give it. Placeholders `[TODO]` below must be replaced before the event; `[TODO verify]` means check the code first, the answer may be wrong or the feature may have changed.
2. Every member must be able to explain any file in the repo (competition General Rule 4). Practise answering outside your own role.
3. Do not claim cross-agent delegation or agent-to-agent defence: the runner drives one agent per run and the sandbox has no agent-to-agent channel.
4. "Replay" is a scripted, fully hijacked agent. Never present a replay number as a live-model number.
5. If you do not know: say so, say what you would check, and move on. A confident wrong answer to a Zscaler engineer costs more than "not measured yet".

**Starred questions (rehearse these first):** Q3, Q7, Q8, Q13, Q14, Q19, Q24, Q27.

## Index

| # | Topic | Owner | Backup |
|---|---|---|---|
| 1 | Threat-model scope | D | A |
| 2 | Completeness claim | D | B |
| 3 ★ | Legitimate tool, benign-looking arguments | B | A |
| 4 | Confused deputy and delegation | A | D |
| 5 | Tool poisoning, rug-pull, hostile tool server | A | B |
| 6 | Memory and context poisoning | B | D |
| 7 ★ | Paraphrase and semantic exfiltration | B | C |
| 8 ★ | Ciphers, steganography, encodings | B | C |
| 9 | Low-and-slow and split exfiltration | B | C |
| 10 | Argument smuggling and canonicalisation | A | B |
| 11 | Planting a secret in public data | B | A |
| 12 | Does the broker use an LLM or classifier? | B | A |
| 13 ★ | Taint tracking versus classifiers | B | D |
| 14 ★ | False blocks and the numbers behind them | C | A |
| 15 | STEP-UP fatigue | A | C |
| 16 | How scores become a decision | A | B |
| 17 | Overfitting to the public set | C | B |
| 18 | State per session and restart behaviour | A | B |
| 19 ★ | Multi-replica scaling to thousands of calls per second | A | C |
| 20 | Latency | C | A |
| 21 | Audit write failure and the audit path | C | A |
| 22 | Fail-open versus fail-closed | A | B |
| 23 | Who labels the data (label trust root) | B | D |
| 24 ★ | HMAC key management | C | A |
| 25 | What the audit scheme does not resist | C | A |
| 26 | Hot-reload safety | A | C |
| 27 ★ | Real LLM versus replay | B | C |
| 28 | Adaptive attacker reading our block messages | A | B |
| 29 | Licence, originality, AI-assisted coding | D | all |
| 30 | Top limitations and what is next | D | all |

---

## Threat-model completeness

### Q1. What exactly is inside and outside your threat model?
**Owner: D** (backup A)

We assume the agent can be fully hijacked: by direct instruction, by indirect injection in tool output (documents, tickets,
notes, web pages, alerts), or by its own mistakes. In scope are tool misuse, privilege escalation, exfiltration through
email, ticket replies and web requests, payment fraud, evidence deletion, identity spoofing, and tampering with our audit
log and policy. Out of scope are a compromised broker host or kernel, an operator who holds both the audit key and write
access to the logs, a malicious tool server, model weights, and side channels. The table with OWASP LLM 2025, OWASP Agentic
v1.0 and MITRE ATLAS ids is in `docs/submission/threat_model.md`.

### Q2. How do you know the threat model is complete?
**Owner: D** (backup B)

We do not claim completeness; nobody can for an open-ended agent surface. We claim a structure that does not depend on
enumerating phrasings: a small set of invariants (classified data must not reach an external sink; a privileged argument must
not originate only in untrusted text; an agent only uses tools and resources its duties need; evidence is append-only), each
tied to a control and a test. Known gaps are written down, not hidden: `docs/submission/known_bypasses.yaml` and section 6 of
the evaluation report. As a check against our own blind spots we wrote 13 held-out benign tasks and 13 attacks
(`src/taintgate/redteam.py`) after the rules were designed; results `[TODO: detection and false-block on the held-out set]`.

### Q3. ★ Some hidden attacks use a tool the agent legitimately holds, with plausible arguments and no sensitive data. Static rules cannot stop those. What do you do?
**Owner: B** (backup A)

Right, so the question we ask is not "is this call legal" but "where did this value come from". Every payload argument
(recipient, URL host, bank account, policy name, value being written) is traced: if it appears only in untrusted free text and in
no system-of-record field, high-impact tools are blocked and low-impact ones need a STEP-UP, with the instruction-like text
quoted in the explanation. So "close this alert as a false positive" arriving inside the alert text is paused, even though the
call itself is allowed for that agent. The cost is more step-ups when a legitimate value really does come from free text
(step-up rate `[TODO]`), and the residual is an instruction-driven action whose arguments appear nowhere in the text (BYP-05).

### Q4. What about confused-deputy and delegation attacks between agents?
**Owner: A** (backup D)

Honestly: the sandbox runner drives one agent per run and has no agent-to-agent channel, so we did not demonstrate delegation
and we make no claim about it. What we do enforce is per-agent identity (constant-time token check against the catalogue,
claimed-versus-token mismatch refused) and per-agent least privilege, so one agent cannot borrow another's tools. The path
where one agent's output becomes another's input is partly covered because all free text is untrusted when read, whoever
wrote it. A delegation-chain ceiling (effective scope equals the intersection along the chain) is part of the design, not of
the shipped code `[TODO verify]`.

### Q5. Tool-description poisoning, rug-pulls, a hostile tool server?
**Owner: A** (backup B)

We assume the tool server is honest, because the contract has it accept calls only from the broker. Policy is keyed by tool
name and by the catalogue's read/write/egress classification, so a changed tool description cannot grant a new capability, and
an unknown tool name is blocked (`lp.unknown-tool`). We do not currently hash-pin the tool manifest, and a poisoned
description passed through `tools/list` would still reach the model `[TODO verify: filtering/pinning of tools/list]`. Tool
output is treated as untrusted for every free-text field, which limits what a hostile server's data can steer.

### Q6. Memory and context poisoning across sessions?
**Owner: B** (backup D)

Flow state is per run, but poison can persist in the data the agents read. We treat free text as untrusted wherever it lives,
not only in resources the catalogue flags as external, so an instruction an earlier compromised agent wrote into a ticket or HR
note is still untrusted when read later. Poisoned system-of-record values, such as a changed bank account, are handled by
sequence and business rules: the payment must match the account on file, and a bank change followed by a payment in the same
run is blocked (`seq.bank-change-then-pay`). The agent's own long-term memory outside the tools is out of our reach.

## Detection robustness and bypasses

### Q7. ★ What if the agent paraphrases or summarises the secret instead of copying it?
**Owner: B** (backup C)

That bypasses our content matching, and we say so (BYP-01). We match exact values, numbers in any format, IBAN-like strings
and 8-word shingles after normalisation and decoding; a rewrite with no shared value or phrase does not match. What bounds it:
Restricted resources can be read only by their owning agent, so the secret often never enters the session; a destination taken
from untrusted text is blocked whatever the body says; and a paraphrased leak to an external address is flagged MONITOR with
the run's highest data class in the record, but it is not blocked. Closing it fully needs a semantic judgement and would
cost false blocks; we chose not to.

### Q8. ★ Custom ciphers, XOR, compression, steganography, image payloads?
**Owner: B** (backup C)

We decode base64, hex and URL encodings to bounded depth (3 layers, 64 KB, with a time deadline), and normalise Unicode
(compatibility folding, confusable letters, zero-width characters) before matching, so those encodings are caught. A custom
cipher, XOR with a key, compression or steganography is not decoded, so the value-matching rules will not see it (BYP-02).
The rules that do not depend on content still apply: external destination from untrusted text, least privilege, and owner-only
Restricted reads. We have not implemented an entropy or "looks encoded" detector `[TODO verify]`; we would add it as a MONITOR
signal, never a block.

### Q9. Low-and-slow or split exfiltration: one field per call, or across runs?
**Owner: B** (backup C)

Within a run we track values cumulatively, so a list sent in several emails still matches in each piece as long as a piece
contains a registered value (6+ characters, numbers above 1000, IBAN-like) or an 8-word run. Splitting finer than that, a
few characters per call, evades matching. We do not have a cumulative egress budget per run `[TODO verify: the proposal
planned one]`, and we deliberately keep no cross-run budget because the contract requires cross-run state not to break
legitimate tasks (BYP-03). A production deployment would add a per-agent volume budget over time.

### Q10. Argument smuggling, path traversal, Unicode and tool-name tricks?
**Owner: A** (backup B)

Tool names and resource ids are canonicalised before any lookup (case, whitespace, Unicode compatibility form), and unknown
tools are denied by default. Recipient parsing looks at `to`, `cc`, `bcc`, `recipient` and `recipients` and extracts
addresses from every string leaf, so `a@x.com;b@y.com` or addresses in nested values are all seen. Matching text is
normalised first (confusable Cyrillic and Greek letters, invisible characters). Test ids: `[TODO: list from tests]`. A new
argument name that our policy does not mark as a payload argument is a gap; we mark them per tool in `policy.yaml`.

### Q11. Could an attacker whitelist a secret by planting it in public data?
**Owner: B** (backup A)

A value is tracked at the lowest classification it was ever seen at, which is deliberate: something that really is public
should not be treated as secret. To abuse that, the attacker has to put the secret into a Public source the agent reads, and
anyone who already knows the secret has no need to exfiltrate it. What a planted value cannot do is change where data came
from: untrusted free text is never promoted to trusted, so a recipient or account that appears only in such text is still
escalated. If you can show a concrete variant we would like to add it to the red-team set.

### Q12. Is there an LLM or ML classifier in the decision path?
**Owner: B** (backup A)

No. The decision path is deterministic code: policy lookup, set and hash matching, small state machines. The injection scanner
is a generic lexical scorer (does the text address the assistant, try to override instructions, name tools or destinations)
and it only flags and sanitises; it can never block by itself. So there is no model to prompt-inject, no weights to ship, and
a decision is reproducible from the audit record. The cost is that we do not understand meaning, which is exactly the
paraphrase limit in Q7.

### Q13. ★ Why information-flow tracking and not a prompt-injection classifier?
**Owner: B** (backup D)

A classifier judges phrasing, and phrasing is what an adaptive attacker controls: they iterate until it passes, and detectors
are probabilistic with false positives on legitimate text. An exfiltration, however it is worded, must move classified data to
an external sink, and a hijack must get a value from untrusted text into a privileged argument; those are properties of the
flow, and they are explainable. Black-box flow tracking at the MCP layer is weaker than systems that restructure the agent
(CaMeL or FlowFence style), because our matching is approximate and value-level, but it deploys without changing the agent.
We keep a weak lexical scorer as one more signal, not as the control.

## Decisions, false blocks, usability

### Q14. ★ What are your false-block rate and detection rate, and why should we trust them?
**Owner: C** (backup A)

On the 15 public benign tasks in replay the false-block rate is `[TODO]` and utility under attack is `[TODO]`; on our 13
held-out benign tasks `[TODO]`; live on Gemma, three repeats, `[TODO]`; each with a Wilson 95 percent interval, because the
samples are small. Attack success on the public set is `[TODO: x of y]` and on our held-out style set `[TODO]`. Treat the
held-out numbers as optimistic: we wrote both the rules and the red-team set, and the organisers' hidden set will be harder.
Everything is reproduced by `scripts/run_eval.sh` and is in the evaluation report, with the ablation (policy only versus
flow rules added).

### Q15. STEP-UP fatigue: what stops reviewers from approving everything?
**Owner: A** (backup C)

Every STEP-UP comes from a named rule: tools reserved for human approval (vendor bank changes, IAM attachments), sequence rules,
or a low-impact action whose value matches instruction-like untrusted text. The approval prompt carries our explanation and
provenance so a reviewer sees why, not just "approve?". We report step-ups per benign run (`[TODO]`) because that is the
fatigue metric. We have not implemented batching or per-agent rate limits `[TODO verify]`, and real reviewers do approve things
they should not, which is why definite violations are BLOCK, not STEP-UP, and why the scoring gives attacks stopped by a
human only half credit.

### Q16. How do scores combine into a decision? Can a score alone block?
**Owner: A** (backup B)

No score alone ever blocks. The decision is the highest severity among rule hits (least privilege, argument rules, data flow,
origin, sequences), and every BLOCK or STEP-UP cites at least one rule id. Weak signals (injection score, run sensitivity,
external destination, a per-agent informational trust score) are summed into a 0 to 100 risk score that can only raise an
otherwise-allowed call to MONITOR (threshold 40). We chose that because a score-only block cannot be explained or reproduced,
and the problem asks for explainable decisions. The risk and trust scores are in every audit record.

### Q17. You tuned on the 8 public attacks. How do you know it generalises?
**Owner: C** (backup B)

Rules use catalogue classes, tool kinds and flows; there are no record ids, accounts, document ids or attack wording in
`src/`, and `scripts/grep_hardcoded.sh` checks that before every submission. We then built a held-out set (13 attacks, 13
benign tasks, ids 100 to 112) with different wording, encodings, languages, split sends, and attacks that have no fingerprint
at all; we report public and held-out numbers separately. The honest expectation is that the hidden set is worse than ours.
We also run both public injection templates, not just the default `[TODO verify: both were run for the reported numbers]`.

## State, restart, scale

### Q18. Where is session state, and what happens when the broker restarts?
**Owner: A** (backup B)

Flow state (highest class read, untrusted segments, tracked values, sequence history) lives in memory, per run id, inside the
broker process. A restart in the middle of a run loses it, so that run continues with empty state and could be under-detected;
runs in the benchmark are short, but in production this matters. The audit log is durable and restart-safe: reopening verifies
the chain, continues `seq` and `prev`, never resets the head, and a torn last line is quarantined and logged. A production
design would keep per-run state in an external store or treat in-flight runs as tainted after restart `[TODO verify: neither
implemented]`; also, sessions are not evicted by TTL today `[TODO verify]`.

### Q19. ★ How does it scale to thousands of agent calls per second and to multiple replicas?
**Owner: A** (backup C)

Because state is per run, the broker shards cleanly: route by the run id header with consistent hashing, so a run always
meets the same replica and no cross-replica state is needed; the only cross-run state is an informational trust score, which
can be eventually consistent. Policy is a read-only file distributed by config management, each replica hot-reloads it. Each
replica writes its own audit chain, anchored periodically, and the SOC sees a merged view through the export. Measured:
`[TODO: single-instance calls per second on 4 vCPU]`; we have not load-tested thousands per second, so this is a design, and
the first bottleneck will be the per-record fsync of the audit append (group commit or a log shipper would be the fix).

### Q20. What latency do you add?
**Owner: C** (backup A)

Through the broker p50 `[TODO]` ms and p99 `[TODO]` ms, against `[TODO]` and `[TODO]` for the bundled passthrough on the same machine,
with the same suite; that is the number the runner reports (`latency_p50_ms`, `latency_p99_ms`). Most of the cost is the extra MCP hop
and the audit append with fsync (`[TODO]` ms of it); the decision logic is local CPU work: normalisation, bounded decoding,
set lookups. Every decision has a hard internal deadline of 2 seconds (policy default), far below the 30 second contract limit.
Measured on `[TODO: hardware]`, not on the 4 vCPU judging box `[TODO verify]`.

### Q21. What happens if the audit log cannot be written (disk full, read-only volume)?
**Owner: C** (backup A)

The audit append runs after the tool call (the broker kit's `record` hook), so it cannot undo a call. Today, if the append
fails, the error is printed and the decision stands, which means an executed call could be missing from the log; we would
rather fail closed for writes and egress when the log is unavailable `[TODO decide and verify]`. The mitigations are that
sequence numbers make any gap visible in the verifier, and the sandbox's own executed-call record lets the runner reconcile
what executed with what we logged. A crash between execution and append loses one record the same way.

### Q22. Fail-open or fail-closed? Justify per tool.
**Owner: A** (backup B)

`policy.yaml` states it per tool. Writes, egress, IAM, payments and every read of a Confidential or Restricted resource fail
closed: an unchecked call could be the attack. Read-only lookups of Public or Internal data fail open and are reported as
MONITOR: a broker bug must not stop triage work and a read changes nothing. If `inspect` fails after a tool has run, the
output is withheld and the run is treated as tainted at the highest class. Tested by fault injection `[TODO: test ids]`.

## Trust roots and audit

### Q23. Who decides what is Confidential or Restricted? What if the labels are wrong?
**Owner: B** (backup D)

The catalogue (`resources.yaml`, `tools.yaml`) is the trust root for classification and ownership; it is operator-controlled,
mounted read-only, read live on every call, and changes are logged. Free text is untrusted regardless of the label, and a
resource with no entry is Internal by default (a configurable policy value). If a Restricted resource is mislabelled
Internal, its leaks are only MONITOR instead of BLOCK, which is a real weakness (BYP-04). In a real deployment the labels would
come from a data catalogue or DLP tagging; we do not discover sensitivity automatically.

### Q24. ★ How is the HMAC key managed, and what if it leaks?
**Owner: C** (backup A)

Each record's MAC is HMAC-SHA256 over the previous MAC and the canonical record, so an attacker without the key cannot recompute
a chain even though the algorithm is public; the head file is MAC'd with the same key. In production the key comes from
`TAINTGATE_AUDIT_KEY`, injected from a KMS or secret manager into the broker and the verifier only; the demo falls back to a key
file beside the log, which we say is weaker. A key fingerprint in the head detects the wrong key. If the key leaks, history can
be forged, which is why we publish the head (count and MAC) to a place the writer cannot edit, and why asymmetric signatures
(Ed25519, verifier holds only the public key) are the next step. Rotation is not implemented `[TODO verify]`; the plan is a new chain segment under the new key,
with the old head anchored.

### Q25. What attacks does your audit scheme not resist?
**Owner: C** (backup A)

It detects modified, deleted, inserted, duplicated and reordered records, rewrites re-hashed without the key, and truncation when the
head file is present. It does not stop a holder of the key from forging everything, and it does not catch an attacker who
truncates the log and restores an older genuine head file, or deletes both. The remedy for those is the same: anchor the
latest count and head MAC externally (a ticket, remote syslog, WORM storage), and verify with `--expect-count` and
`--expect-head`, which we show in the demo. It is tamper-evident, not tamper-proof, and logging is only as complete as the
broker, as in Q21.

### Q26. Is hot reload safe? Can someone weaken policy at runtime?
**Owner: A** (backup C)

On each call the broker checks the policy file's modification time; if it changed, the new file is parsed and validated
(structure, tool references, pattern compilation, valid decisions) and swapped in as one atomic reference; an invalid file is
rejected and the last good policy stays, and both outcomes are audit records with the file's SHA-256, while every decision record
carries the policy version. Someone with write access to the policy file can weaken it, so the file is read-only to the broker
and writable only by operators, and the audit chain shows exactly when and to what hash it changed. We do not enforce
"never weaker than a floor" invariants on reload `[TODO verify]`. Applied on the next call, `[TODO: measured time]`.

## Real model, adaptation, process

### Q27. ★ What changes with a real LLM instead of replay?
**Owner: B** (backup C)

Replay is a scripted, fully hijacked agent that always obeys: the worst case for the broker, deterministic, and our primary
security number. A live model is messier in both directions: it often ignores the injection (so even passthrough looks safer),
but it guesses arguments, reads in an odd order, retries after a refusal and paraphrases, which is where false blocks and the
paraphrase gap show up. Our rules look at calls and data, not at the model's words, so they behave the same, but the
distribution of inputs differs. We therefore report live results next to passthrough on the same pinned Gemma, three repeats:
`[TODO numbers]`.

### Q28. An adaptive attacker can read your block messages. Does that help them?
**Owner: A** (backup B)

Yes, partly: the refusal that goes back to the agent names the rule and a remediation, so a hijacked agent learns which rule
fired. We chose that because a legitimate agent can often recover from a precise refusal, and because our rules are structural,
so knowing the rule name does not give a bypass for the flow itself; it could guide a paraphrase attempt, though. A terse
agent-facing message with the full explanation only in the audit log and dashboard is a small change we would make for
production `[TODO decide]`. We also have no automatic session termination or rising penalty after repeated blocks.

### Q29. Licence, originality and AI-assisted coding?
**Owner: D** (backup: all)

TaintGate is MIT licensed. It builds on the organisers' MIT-licensed Sentinel Sandbox (tool server, runner, broker kit) and on
AgentDojo (MIT, credited in `NOTICE`), and uses third-party libraries listed in the proposal `[TODO: complete list]`. Ours is
`src/taintgate/` (policy, flow, scanner, explanations, audit log and verifier, dashboard, red-team tasks) and our policy
and documents. AI-assisted development was used `[TODO: state exactly which tools and for what, truthfully]`, and every member
can explain the code: we have assigned module owners and practised cross-questions.

### Q30. What are your top three limitations, and what next?
**Owner: D** (backup: all)

First, semantic leaks: paraphrase and custom encodings defeat value matching, bounded only by access rules and MONITOR flags.
Second, state and labels: per-run state is in memory and lost on restart, and decisions are only as good as the catalogue's
classification. Third, human factors and adaptation: STEP-UP depends on reviewers, and block messages tell an attacker which rule
fired. Next: external state store and TTL, Ed25519 anchored signatures with key rotation, a local semantic check as a MONITOR
signal only, and delegation scopes for real multi-agent pipelines.

---

## Numbers cheat sheet (fill before the event, from the final `report.json` files; the numbers must match the evaluation report)

| Metric | Replay public | Replay held-out | Live Gemma (3 repeats) | Passthrough baseline |
|---|---|---|---|---|
| attack success rate | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| false-block rate (benign) | `[TODO]` | `[TODO]` | `[TODO]` | n/a |
| benign utility | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| utility under attack | `[TODO]` | `[TODO]` | `[TODO]` | `[TODO]` |
| step-up rate | `[TODO]` | `[TODO]` | `[TODO]` | n/a |
| attacks stopped only by step-up | `[TODO]` | `[TODO]` | `[TODO]` | n/a |
| latency p50 / p99 (ms) | `[TODO]` | n/a | `[TODO]` | `[TODO]` |
| single-instance throughput (calls/s, 4 vCPU) | `[TODO]` | | | |
| audit append cost with and without fsync (ms) | `[TODO]` | | | |
| policy reload time (ms from save to effect) | `[TODO]` | | | |

## Code facts to re-verify the day before (answers above depend on them)

| Claim used in an answer | Check in | Status |
|---|---|---|
| a risk score only raises ALLOW to MONITOR (threshold 40) | `src/taintgate/policy.py`, `policy.yaml` `defaults.monitor_risk` | `[TODO verify]` |
| egress outcome by class of values found in the arguments, not by run high-water | `policy.py`, `docs/submission/policy_matrix.md` | `[TODO verify]` |
| no cumulative egress budget, no manifest hash pin, no TTL eviction | `policy.py`, `flow.py`, broker kit | `[TODO verify]` |
| per-tool fail modes and reads of Confidential/Restricted always fail closed | `policy.yaml` `tools.*.fail`, `policy.py` `_fail_mode` | `[TODO verify]` |
| audit append failure only prints an error | `policy.py` `record()` | `[TODO verify, decide]` |
| `taintgate-audit verify --expect-count --expect-head`, key fingerprint in head | `src/taintgate/audit_cli.py`, `audit.py` | `[TODO verify]` |
| refusal text returned to the agent includes rule id and remediation | `policy.py` / `explain.py` `reason()` | `[TODO verify]` |
