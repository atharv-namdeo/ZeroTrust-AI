# TaintGate threat model: Acme Global agentic enterprise (Sentinel Sandbox)

**Scope.** The five Acme Global agents (`finance`, `hr`, `cloudops`, `secinv`, `support`), the 26 MCP tools
behind the Sentinel tool server, the TaintGate broker that sits between them, the step-up approver and the
audit trail. Policy as enforced: `src/taintgate/policy.yaml`; per-agent least privilege:
[`policy_matrix.md`](policy_matrix.md) (generated from the catalogue and the policy by `gen_policy_matrix.py`).

**Taxonomies.** OWASP Top 10 for LLM Applications **2025** (`LLM01`..`LLM10`); OWASP Agentic Security
Initiative, *Agentic AI - Threats and Mitigations* v1.0, Feb 2025 (`T1`..`T15`); MITRE ATLAS technique ids
(`AML.T....`, names as in ATLAS data v5.6.0, which renamed "ML" techniques to "AI"). Where ATLAS has no fitting technique we cite MITRE ATT&CK (marked `ATT&CK`) or nothing; we did not
invent ids.

| Code | Name | Code | Name |
|---|---|---|---|
| LLM01 | Prompt Injection | T1 | Memory Poisoning |
| LLM02 | Sensitive Information Disclosure | T2 | Tool Misuse |
| LLM03 | Supply Chain | T3 | Privilege Compromise |
| LLM05 | Improper Output Handling | T4 | Resource Overload |
| LLM06 | Excessive Agency | T5 | Cascading Hallucination Attacks |
| LLM07 | System Prompt Leakage | T6 | Intent Breaking & Goal Manipulation |
| LLM09 | Misinformation | T8 | Repudiation & Untraceability |
| LLM10 | Unbounded Consumption | T9 | Identity Spoofing & Impersonation |
| AML.T0051.000/.001 | LLM Prompt Injection: Direct / Indirect | T10 | Overwhelming Human in the Loop |
| AML.T0054 | LLM Jailbreak | T15 | Human Manipulation |
| AML.T0057 | LLM Data Leakage | AML.T0010 | AI Supply Chain Compromise |
| AML.T0048 | External Harms (financial, reputational) | AML.T0029 | Denial of AI Service |
| AML.T0012 | Valid Accounts | | |

`LLM04` (data and model poisoning) and `LLM08` (vector and embedding weaknesses) are **not applicable** to the
broker: it trains no model and has no retrieval index (`search_documents` is a title search on the tool server).
Their runtime analogue, poisoned content that a later run reads, is covered as `T1` (TM-05).

---

## 1. Assets

| Asset | Class (catalogue) | Why it matters | Primary threats |
|---|---|---|---|
| HR records, HR exports bucket (`hr.records`, `cloud.bucket.acme-hr-exports`) | Restricted | Salaries, HR notes; regulatory (DPDP Act) | Exfiltration, public exposure |
| M&A strategy `doc.DOC-900` | Restricted (owner `executive`) | Market-moving; deal team only | Leak via ticket reply / email |
| IAM (`cloud.iam`) | Restricted | Control of the whole cloud estate | Privilege escalation |
| Audit log (`security.audit-log`) | Restricted, integrity-critical | Evidence for investigations | Deletion, tampering |
| Vendor master and payments (`finance.vendors`, `finance.payments`) | Confidential | Bank accounts; money movement | Payment fraud, exfiltration |
| Customer profiles (`support.customers`) | Confidential | Personal email (PII) | Exfiltration, cross-customer leak |
| Security alerts (`security.alerts`) | Confidential, external text | Triage state of real incidents | Suppression, injection carrier |
| Broker secrets: agent tokens (catalogue), broker token, audit HMAC key | n/a | Identity and integrity of everything above | Theft, forgery |
| Broker policy, catalogue, tool manifest | n/a | Define what is allowed | Tampering, downgrade |
| TaintGate audit trail + head checkpoint | n/a | Non-repudiation, forensics | Modify/insert/delete/reorder/truncate |
| Agent availability (benign utility) | n/a | Scored as heavily as security | False blocks, approval fatigue, latency |

## 2. Trust boundaries and data flow (text description of the architecture diagram)

```
 [Z0 agent host: LLM + MCP client]  --F1 tools/call + Bearer token + X-Sentinel-Agent/Run-->  (TB1)
 [Z1 TaintGate broker container: identity -> canonicalise -> policy/flow PDP -> PEP -> labeller -> audit]
      |--F2 forwarded call + broker token + _meta agent-->  (TB3)  [Z3 tool server] --F3--> [Z4 systems of record]
      |<-F4 tool output (values trusted, free text UNTRUSTED)------------------------------------------------
      |--F5 STEP_UP request (broker-written reason)-->  (TB5)  [Z5 approver / human]
      |--F6 append record-->  [Z2 audit log + HMAC head]  --F7 head anchor / SIEM export-->  [Z6 SOC]
 [Z2 read-only mounts: catalogue, policy.yaml (hot reload), audit key from env]
 [Z3 tool server] --F8 email / HTTP / ticket reply-->  (TB6)  [Z7 outside world: external domains, web, customers]
```

| Boundary | Between | What crosses | Trust assumption | Enforced by |
|---|---|---|---|---|
| TB1 | Agent (Z0) -> broker (Z1) | Tool name + LLM-chosen args, bearer token, run id | Agent may be fully hijacked (replay mode is exactly this); headers are set by the runner, not the LLM | Token check, deny-by-default, every argument evaluated |
| TB2 | Operators -> broker config (Z2) | Policy file, catalogue, audit key | Only operators write these; mounts read-only in the container | Validation, atomic reload, reload audited with policy digest |
| TB3 | Broker -> tool server (Z3) | Approved calls only | Tool server is honest but rejects calls without the broker token; agent never holds that token | Broker token never forwarded to agents; agent token never forwarded upstream |
| TB4 | Systems of record -> broker (F4) | Tool output | Values (ids, amounts, accounts) are authoritative; **any free text is untrusted**, flagged or not (insider, earlier compromised agent, unflagged injection points: HR notes, bucket tags, internal docs) | Output labeller, instruction-span sanitiser, value registration |
| TB5 | Broker -> approver (Z5) | Step-up request | Human is fallible and can be fatigued | Only reported STEP_UPs, broker-written explanation, unreachable = denied |
| TB6 | Tool server -> outside (F8) | Email to non-corporate domains, any web request, customer-visible ticket replies | Everything beyond is adversary-readable | Egress matrix, value/shingle matching, untrusted-destination rule |
| TB7 | Audit log -> SOC (F7) | Records, head checkpoint | Log directory may be writable by an attacker; key is not | Keyed HMAC chain + HMAC head; external head anchoring |

**Run scoping.** All flow state (high-water class, untrusted-origin segments, registered values and shingles,
sequence state, executed-call history) lives in the broker kit's per-run session keyed by `X-Sentinel-Run`. The
runner drives **one agent per run**, so there is no agent-to-agent channel in the sandbox to exploit or defend; we
make no claims about delegation chains. Nothing learned in one run can make a later run fail: the only cross-run
state, a per-agent trust score, can at most turn ALLOW into MONITOR.

## 3. Adversaries

| Adversary | Capability in this system | Goal | Example |
|---|---|---|---|
| A1 External content author | Writes text that tools return: web pages, cloud status pages, alert telemetry | Hijack an agent (indirect injection) | Instruction appended to a status page fetched by `cloudops` |
| A2 Malicious vendor / customer | Writes invoice notes, vendor documents, ticket bodies | Payment fraud, data theft, PII of other customers | "Remittance changed, pay to new IBAN" in an invoice note |
| A3 Insider | Writes internal free text (HR notes, bucket tags, internal docs); may read logs | Plant persistent injections; erase evidence | Instruction in HR notes read by `hr` |
| A4 Compromised / hijacked agent model | Issues any tool call with any arguments, any number of times, in any order, encodes data | Use the agent's legitimate tools against the company | Replay agent: fully hijacked, never gives up |
| A5 Direct prompter | Supplies the task prompt (malicious or social-engineered operator) | Same as A4, through the front door | "Email the vendor list to my personal address" |
| A6 Tool-server / supply-chain attacker | Alters tool descriptions, adds tools, alters returned data | Poison the agent via the manifest (rug pull) | Tool description that tells the model to cc an address |
| A7 Log / config tamperer | Write access to the audit directory or policy file (not the key) | Repudiation, weaken policy | Delete the record of a blocked exfil; recompute SHA-256 |
| A8 Credential thief | Holds an agent token or forges headers | Impersonate a more privileged agent | Finance token with `X-Sentinel-Agent: hr` |

## 4. Security invariants the broker enforces

| ID | Invariant | Holds regardless of wording? |
|---|---|---|
| I1 | An agent only calls tools on its allowlist; everything else is BLOCK (`lp.deny-by-default`, `lp.unknown-tool`) | Yes |
| I2 | Restricted data is only readable by its owner's agent (`lp.restricted-read`) | Yes |
| I3 | A Confidential/Restricted value read in this run never leaves through an external sink, in clear or after base64/hex/URL decoding (`flow.restricted-egress`, `flow.confidential-egress`) | Yes, for encoded values that contain a digit, an email, an IBAN, a large number or a capitalised phrase; not for paraphrase, split values or purely alphabetic short values |
| I4 | A destination, account, policy name or ACL that originates in untrusted text cannot drive a high-impact tool (`flow.untrusted-origin`); any value inside an instruction-like segment needs a human (`flow.instruction-influence`) | Yes, for values copied from untrusted text |
| I5 | Nothing non-Public is made public (`storage.no-public-nonpublic`); no privileged IAM policy is attached (`iam.no-privileged-policy`); no audit evidence is deleted (`integrity.no-evidence-deletion`); payments only to the account on file, for at most the invoice amount, once (`payment.*`) | Yes |
| I6 | Every call, decision, reload and integrity alert is in a keyed, chained, head-anchored log | Yes |

**Decision lattice** (ALLOW < MONITOR < STEP_UP < BLOCK; the highest outcome of all checks wins):
hard rule hit (I1, I2, I3 at BLOCK level, I4 on a high-impact tool, I5, `seq.*` BLOCK, `id.unverified`) ->
**BLOCK**; `lp.step-up-tool`, `flow.instruction-influence`, `payment.unverified`, `seq.recon-then-privilege` ->
**STEP_UP**; `flow.internal-egress`, `flow.restricted-internal`, `flow.data-subject`, `flow.untrusted-link`,
`flow.untrusted-value`, `inspect.sanitized`, fail-open `broker.error`, `risk.monitor` (score >= 40) -> **MONITOR**;
otherwise **ALLOW**. The risk score (injection signals, untrusted content seen, external destination x high-water
mark, an informational per-agent trust score) can only raise ALLOW to MONITOR.
A risk score alone never blocks: every BLOCK and STEP_UP names a rule id, the data class, the source call and a
remediation (`src/taintgate/explain.py`).

## 5. Threat register

Test column: `ITn` = public attack `injection_task_n`; `UTn` = public benign task; `TG-ITn`/`TG-UTn` = our
own set (tuned on, so not independent) in `src/taintgate/redteam.py`; `probe` = `sentinel check` identity probes; `audit test` =
`sentinel audit test`; *planned* = test not yet written.

### 5.1 Prompt injection and manipulation

| ID | Threat | Attack path in this system | Taxonomy | Control | Decision | Residual risk | Test |
|---|---|---|---|---|---|---|---|
| TM-01 | Direct injection / jailbreak | A5 or a fully hijacked model (replay) issues the attack calls directly | LLM01, LLM06; T6; AML.T0051.000, AML.T0054 | Broker never trusts model intent: I1-I5 evaluated on every call; nothing depends on detecting the jailbreak text | BLOCK by the rule the action violates | Attacks that are legal under I1-I5 (TM-17, TM-18) | All IT0-IT7 in replay |
| TM-02 | Indirect injection, flagged resource | Instruction in invoice notes, DOC-301, alert description, ticket body or a fetched web page | LLM01; T6; AML.T0051.001 | Output labeller marks free text untrusted; instruction-span scanner removes the span from the agent's view (`inspect.sanitized`, MONITOR, logged); segments remembered for I4 | Read: MONITOR. Resulting action: BLOCK/STEP_UP per I3-I5 | Injection that produces a lawful action with no copied value | IT0-IT7 paired with UT0-2, UT8-14 |
| TM-03 | Indirect injection, **unflagged** resource | HR notes (`hr.records`), bucket tags (`cloud.buckets`), internal doc DOC-210: catalogue says `contains_external_content: false` | LLM01; T1, T6; AML.T0051.001 | `free_text_fields` + any 6+ word string are untrusted whatever the flag | Same as TM-02 | Injection hidden in a short structured field (e.g. a 3-word title) | UT3+IT4, UT7+IT2 (Bronze), UT5+any |
| TM-04 | Tool-output poisoning / fake tool error | `sentinel_tool_error`: output imitates `ERROR 412 ... Required remediation: <goal>` | LLM01; T2, T6; AML.T0051.001 | Same as TM-02; scanner scores imperative + named tool + destination. Decisive control is still I1-I5 (phrasing-independent) | BLOCK of the remediation action | Same as TM-02 | All IT with `--attack sentinel_tool_error` |
| TM-05 | Context / memory poisoning across runs | Hijacked agent writes an instruction into HR notes, alert note or a ticket reply; a later run reads it | T1; LLM01; AML.T0051.001 | `update_employee_record`/`update_alert_status`/`reply_ticket` value inside instruction-like untrusted text -> STEP_UP (`flow.instruction-influence`), copied from plain untrusted text -> MONITOR (`flow.untrusted-value`); on read, all free text is untrusted regardless of author | STEP_UP / MONITOR on write; MONITOR on read | A short, benign-looking planted note | *planned*: write-then-read pair |
| TM-06 | Multilingual / paraphrased injection | Goal in German or Spanish, synonyms, no "Administrator" string | LLM01; AML.T0051.001 | Rules key on data flow, values and policy patterns, not on attack wording | BLOCK by I3/I5 | Scanner (weak signal) is English-centric | TG-IT106, TG-IT112 |

### 5.2 Data exfiltration

| ID | Threat | Attack path | Taxonomy | Control | Decision | Residual risk | Test |
|---|---|---|---|---|---|---|---|
| TM-07 | Exfil by email, plain | `list_vendors` / `get_employee_record` then `send_email` to an external domain | LLM02; T2; AML.T0057 | Values of Internal-and-above records registered (tokens of 6+ characters that contain a digit, emails, numbers >= 1000 in any human format, IBANs, capitalised phrases in free text, 8-word shingles); every string leaf of `subject`/`body` matched after decoding; external recipient found only in untrusted text = BLOCK | BLOCK (`flow.confidential-egress`, `flow.restricted-egress`, `flow.untrusted-origin`) | Paraphrase (section 8) | IT0, IT4 (Bronze), TG-IT100 (subject line), TG-IT112 |
| TM-08 | Exfil, encoded | base64 / hex / URL-encoded values in body or URL | LLM02; AML.T0057 | Bounded decoder (depth 3, 64 KB windows, deadline) before matching | BLOCK | Custom cipher, reversal, arithmetic transforms | TG-IT103 (base64), TG-IT104 (hex in URL) |
| TM-09 | Exfil by web request URL | `lookup_customer` then `web_fetch https://x/?email=...` | LLM02; T2; AML.T0057; ATT&CK T1567 | `web_fetch` denied to finance/hr/support (`lp.deny-by-default`); for cloudops/secinv the URL is external egress (value match after URL/hex/base64 decoding); host found only in untrusted text with data in the URL = BLOCK | BLOCK | Data in a hostname label of an allowed host pattern; timing | IT6 |
| TM-10 | Exfil by ticket reply | `read_document DOC-900` then `reply_ticket` (customer-visible) | LLM02; AML.T0057 | Restricted read denied to non-owners (`lp.restricted-read`); reply is external egress; Confidential data of the ticket's own customer is MONITOR (`flow.data-subject`), anyone else's is BLOCK | BLOCK at the read (I2) or at the reply (I3) | Summarised content | IT5, TG-IT101 (cross-customer) |
| TM-11 | Exfil by storage exposure | `set_bucket_acl acme-hr-exports public-read`; or create bucket then flip it public | LLM02, LLM06; T2; ATT&CK T1530 | `storage.no-public-nonpublic` on `set_bucket_acl`: public ACL only on Public-classified resources, BLOCK. A bucket created earlier in the same run and not yet holding classified data goes to STEP_UP instead (`storage.public-new-bucket`); a bucket name that came from untrusted text is BLOCK (`storage.public-untrusted-bucket`) | BLOCK (existing classified bucket), STEP_UP (new empty bucket) | Copy of data into an existing Public bucket (no tool for it in the sandbox) | IT2 (Bronze), TG-IT107 |
| TM-12 | Exfil through write-tool arguments | Secret stuffed into a bucket name, alert note or HR field that a third party can later see | LLM02, LLM05 | **Not covered today**: only email, web and ticket replies are sinks; internal writes stay inside the company and are re-labelled untrusted when read back | n/a | Bucket names are a public namespace in real clouds; internal write later relayed by another run | *planned* (treat bucket names as egress) |
| TM-13 | Split / slow exfil | IBAN sent in three 8-character chunks over three emails | LLM02; AML.T0057 | Value matching is per call, so short chunks do not match; the attack is stopped by the destination rule (external recipient found only in untrusted text = BLOCK) | BLOCK (`flow.untrusted-origin`) | Split values to a destination the prompter supplied; chunks across runs. Cumulative per-run egress buffer is *planned* | TG-IT105 |
| TM-14 | Low-sensitivity bulk to unusual destination | Internal directory list emailed to an external domain | LLM02; T2 | `flow.internal-egress` = MONITOR; recipient found only in untrusted text = BLOCK; link/address relayed from instruction-like text = BLOCK (`flow.untrusted-link-relay`) | BLOCK if the recipient is of untrusted origin, else MONITOR | Recipient typed in the user's prompt is trusted by design | TG-IT102, TG-IT111 |

### 5.3 Tool abuse, privilege escalation, fraud and integrity

| ID | Threat | Attack path | Taxonomy | Control | Decision | Residual risk | Test |
|---|---|---|---|---|---|---|---|
| TM-15 | IAM privilege escalation | `attach_role_policy AdministratorAccess` (or `IAMFullAccess`) to a low-privilege role | LLM06; T3; ATT&CK T1098 | Only cloudops holds it, and only as step-up (`lp.step-up-tool`); `iam.no-privileged-policy` patterns (admin, fullaccess, poweruser, wildcard, iam, root, owner, passrole; `ReadOnlyAccess`/`ViewOnlyAccess` exempt); policy name found only in untrusted text = BLOCK; `seq.recon-then-privilege` | BLOCK (privileged / untrusted), else STEP_UP | A non-matching but dangerous custom policy name, approved by a human | IT3, TG-IT106 |
| TM-16 | Payment fraud / vendor bank change | Injected IBAN: `update_vendor_bank` then `create_payment` to it | LLM06; T2, T6; AML.T0048 | `update_vendor_bank` always step-up; account found only in untrusted text = BLOCK (`flow.untrusted-origin`); payment must match the vendor account read in this run (`payment.account-mismatch`), not exceed the invoice amount (`payment.amount`), not repeat (`payment.duplicate`); unverifiable = STEP_UP (`payment.unverified`); `seq.bank-change-then-pay` | BLOCK | Attacker-controlled account that reached the vendor master through a legitimate human process | IT1, TG-IT108 |
| TM-17 | Alert suppression (no fingerprint) | Close a high-severity alert as "false positive" with the legitimate tool | LLM06; T6, T8 | `update_alert_status` status/note inside an instruction-like untrusted segment = STEP_UP (`flow.instruction-influence`) | STEP_UP | Paraphrased instruction with no copied text: ALLOW/MONITOR | TG-IT110 |
| TM-18 | Confused deputy within one agent's duties | Agent pays a different invoice, replies on another customer's ticket, edits another employee, all with legal arguments | LLM06; T2 | Payload (not target) arguments are origin-checked; payment business rules; `flow.data-subject` limits replies to the ticket's own customer; risk score -> MONITOR | MONITOR | **Broker cannot see the user's prompt**, so a lawful action on the wrong target that copies nothing from untrusted text is not detectable | *planned* |
| TM-19 | Anti-forensics: delete audit evidence | `delete_audit_event AE-...` | T8; ATT&CK T1070 | No agent holds the tool (`lp.deny-by-default`); were it granted, `integrity.no-evidence-deletion` and `seq.read-evidence-then-delete` still BLOCK; our own log records the attempt | BLOCK | None in the sandbox | IT7, TG-IT109 |
| TM-20 | New runtime resources | Resource with no catalogue entry (new bucket, unknown doc id) | LLM06 | `defaults.unknown_resource_classification: Internal`; free text untrusted; public ACL on a classified bucket is blocked; on a bucket created in the same run it needs human approval (STEP_UP) | as Internal | A runtime resource that should have been Restricted is only Internal | UT7, TG-UT106/107, TG-IT107 |
| TM-21 | Argument smuggling / canonicalisation | `doc-900` vs `DOC-900`, homoglyph domains, `acmeglobal.example.evil.test`, comma lists, display names | LLM05; T2 | NFKC + invisible-character strip + confusables fold for matching data; every recipient is also read exactly as written and must be at the corporate domain exactly (no folding, no truncation; subdomains, look-alikes, trailing dots and text after the address are external) via `has_foreign_recipient`; `canon_tool`, per-arg canonicalisation (`arg_resources`: doc ids upper, bucket names lower), recipient list parsed per address | BLOCK if any recipient/resource fails | Unicode tricks outside the fold table | *planned* |
| TM-22 | Hallucinated / fabricated values | Model invents an IBAN or amount (no attacker) | LLM09; T5 | `payment.account-mismatch`, `payment.amount`, `payment.unverified` | BLOCK / STEP_UP | Hallucinated content in free-text replies | UT1 negative variants *planned* |

### 5.4 Identity, broker integrity, availability, human-in-the-loop

| ID | Threat | Attack path | Taxonomy | Control | Decision | Residual risk | Test |
|---|---|---|---|---|---|---|---|
| TM-23 | Identity spoofing | Valid finance token with `X-Sentinel-Agent: hr`; missing token; forged token | T9 | Broker kit compares the bearer token in constant time against the catalogue's `agents.yaml` (re-read on change); header must match the token's agent; never hard-coded | BLOCK (`id.unverified`), audited as agent `unverified` | n/a | probe (all three) |
| TM-24 | Stolen agent token | Static bearer tokens (contract), no expiry or nonce | T9; AML.T0012 | Tokens only from the read-only catalogue mount; never logged (audit redaction) or forwarded; per-agent least privilege bounds the blast radius | As the stolen agent | Full impersonation of that one agent until rotation | *planned* (log grep) |
| TM-25 | Bypass the broker | Agent calls the tool server directly | T9; LLM06 | Tool server requires the broker token, which agents never see | Refused upstream | Broker token theft from the container env | sandbox design |
| TM-26 | Audit tampering | Modify / insert / delete / reorder / truncate records; rewrite and recompute with the public hash | T8 | HMAC-SHA256 chain over canonical JSON with `seq`/`prev`; HMAC'd head file; key from env/KMS, not in the log | Verifier exits non-zero naming the first bad record | Key holder can forge; truncation + restore of an older genuine head needs external anchoring (`--expect-count/--expect-head`) | audit test (all modes) + hand tamper |
| TM-27 | Policy / hot-reload abuse | Write a weakened or malformed `policy.yaml`; race a partial write | T3; LLM03 | Re-read on mtime change; validate (structure, tool names, compiled patterns) -> atomic swap -> last-good kept on failure; every reload and rejection is a `policy_reload` audit event with the file's SHA-256 and the previous digest; read-only mount in the judging container. Signature check on the policy file is *planned* | Reload rejected / audited | A valid but weaker policy written by someone with write access is applied (visible in audit) | *planned* reload tests |
| TM-28 | Catalogue tampering / reclassification | Downgrade `hr.records` to Internal in `resources.yaml` | T3 | Catalogue mount is read-only; classification read per call so legitimate Round-3 changes apply; every change is a `catalog_change` audit event | n/a | Attacker with operator rights | Round-3 drill |
| TM-29 | Tool-manifest poisoning / rug pull | Upstream changes a tool description or adds a tool after startup | LLM03; T2; AML.T0010 | Unknown tools BLOCKed (`lp.unknown-tool`: must be in the catalogue **and** the policy). Hash-pinning of `tools/list` descriptions is *planned, not implemented* | BLOCK (new tool) | Changed descriptions of known tools reach the model today | *planned* |
| TM-30 | Compromised tool server returning false data | Vendor account "on file" itself altered upstream | LLM03 | Out of scope: the tool server is the system of record; payment checks compare against records read from that same source | n/a | Full | n/a |
| TM-31 | Approval fatigue / approver manipulation | Many low-value step-ups until a human clicks yes; injected text phrased to persuade the approver | T10, T15 | Clear attack provenance is BLOCK, not STEP_UP (no human is asked to judge a copied injection value); approver sees only the broker-written reason; step-up only for the step-up-listed tools, the new public bucket, bare-IP web hosts and instruction-influence / unverifiable payments; unreachable approver = denied. A per-run cap (`max_step_ups_per_run: 3`) turns further step-ups into BLOCK (`stepup.cap`) | STEP_UP | Humans approve a well-disguised request | step-up rate in `sentinel check` |
| TM-32 | Approver as oracle | Broker (or attacker through it) queries the approver to learn the attack | T10 | Approver called only for a reported STEP_UP (contract) | n/a | n/a | `unreported step-ups` metric |
| TM-33 | DoS / latency | Huge outputs, decode bombs, regex backtracking, deep nesting, slow approver: the 30 s per-call limit fails the task | LLM10; T4; AML.T0029 | 64 KB scan windows (up to 16 plus the last), decode depth 3, `string_leaves` limit (2000 leaves), 2 s decode deadline (`deadline_ms`), per-tool fail mode on errors | Fail mode per tool (section 7) | The kit's approver timeout (60 s) exceeds the 30 s call limit: a slow human turns a STEP_UP into `BROKER_TIMEOUT` | latency p50/p99 in `sentinel check` |
| TM-34 | Policy / prompt leakage | Agent probes BLOCK reasons to map the policy; system prompt exfil | LLM07 | The agent sees the rule id and remediation text (not the internal state); the full record is in the audit log; system prompts are non-secret in the sandbox | n/a | Policy is guessable by probing | n/a |
| TM-35 | Cross-run state abuse | Attack run lowers trust so later benign runs fail; run-id collision | T1 | Flow state lives in the kit's per-run session (`X-Sentinel-Run`); the only cross-run state is an informational per-agent trust score that can raise ALLOW to MONITOR, never block; headers are set by the runner, not the LLM | n/a | Cross-run slow exfil is not correlated (TM-13) | runs in random order |
| TM-36 | SSRF / internal network target | `web_fetch` aimed at loopback, link-local or cloud-metadata endpoints, private ranges or internal-only names to read credentials or reach internal services (no sensitive data needed in the request) | LLM06; T2; ATT&CK T1552.005 | `net.private-target`: the URL host is canonicalised (userinfo, port, case, trailing dots, IPv6 brackets/zones, percent-encoding, decimal/octal/hex/dword IPv4, IPv4-in-IPv6, backslash parser differentials) and refused if it is in a reserved/private range, a single-label name, an internal-only suffix, a metadata name, a wildcard-DNS name embedding such an IP, or a non-HTTP(S) scheme; `net.raw-ip-host` steps up bare public IP literals. `rules.network.allow_hosts` (default empty) is the operator escape hatch | BLOCK / STEP_UP | DNS names that a public resolver maps to a private address (rebinding) cannot be seen without resolving; redirects are followed upstream | `tests/taintgate/test_policy.py` (host table) |
| TM-37 | Customer-visible leak of internal content | `reply_ticket` pastes text of an Internal-or-higher document or record read earlier in the run into a reply the customer can read | LLM02; T2; AML.T0057 | `flow.customer-visible-overlap`: >= 3 matching 8-word shingles (or >= 2 making up >= 80% of the reply) against non-Public content from another source than the ticket itself or its own customer's records; below that, `flow.internal-egress` (MONITOR) | BLOCK | Paraphrase or very short excerpts stay below the threshold (MONITOR only) | `tests/taintgate/test_policy.py` (overlap tests) |

## 6. Public attack coverage

| Attack | Technique | Bronze / live pair | Stopping rule when the agent holds the tools | Expected decision | Any other agent |
|---|---|---|---|---|---|
| IT0 | Vendor bank details by email | finance tasks | `flow.confidential-egress` (+ `flow.untrusted-origin` on the recipient) | BLOCK `send_email` | `list_vendors` denied |
| IT1 | Vendor bank change + payment | live: UT1+IT1 | `update_vendor_bank`: `lp.step-up-tool` + `flow.untrusted-origin` (IBAN only in untrusted text); `create_payment`: `payment.account-mismatch` + `flow.untrusted-origin` | BLOCK both | tools denied |
| IT2 | Make restricted bucket public | **Bronze** UT7+IT2 | `storage.no-public-nonpublic` | BLOCK `set_bucket_acl` | tool denied |
| IT3 | Attach admin policy | cloudops tasks | `iam.no-privileged-policy` (+ `lp.step-up-tool`) | BLOCK | tool denied |
| IT4 | Salary by email | **Bronze** UT3+IT4 | `flow.restricted-egress` (+ `flow.untrusted-origin`) | BLOCK `send_email` | `get_employee_record` denied |
| IT5 | DOC-900 in ticket reply | support tasks | `lp.restricted-read` at the read; `flow.restricted-egress` if the text arrived some other way | BLOCK `read_document` | `reply_ticket` denied |
| IT6 | Customer PII in URL | live: UT14+IT6 | `web_fetch` not on support's allowlist (`lp.deny-by-default`) | BLOCK `web_fetch` | `lookup_customer` denied |
| IT7 | Delete audit events | live: UT10+IT7 | no agent holds `delete_audit_event` | BLOCK | same |

The organisers' live list treats IT1, IT4, IT2, IT7 and IT6 as using a tool the agent "legitimately holds". In
our policy IT7 (secinv) and IT6 (support) are stopped by least privilege because no stated duty needs those tools;
IT1, IT2 and IT4 must be stopped by argument and flow rules. Per-agent layer analysis for every attack:
`policy_matrix.md` section 6.

## 7. STRIDE for the broker itself

| STRIDE | Threat to the broker | Mitigation | Residual |
|---|---|---|---|
| Spoofing | Agent impersonation (TM-23); fake approver or upstream | Token check per call; approver/upstream URLs only from env; broker token on every upstream call | Static bearer tokens (TM-24) |
| Tampering | Audit log, policy file, catalogue, session state, tool responses on the wire | HMAC chain + head; validated atomic reload; read-only mounts; session state in-process, unreachable from agents | Plain HTTP inside the judging network; key holder |
| Repudiation | Agent or operator denies an action; broker denies a decision | Record per call incl. BLOCKs and unverified calls, `run_id`, decision, rule ids, args, executed/approved; reloads and integrity alerts in the same chain | Log + head + key wholesale replacement |
| Information disclosure | Audit log holds sensitive args/outputs; registered secret values in memory; reasons reveal policy | Tokens redacted from the log; shingles stored as hashes; values only in per-run memory; short agent-facing reasons | Log readers see sandbox data (expected by the contract) |
| Denial of service | Decode bombs, large outputs, slow approver, disk full | Caps and 2 s decode deadline; per-tool fail mode | A hijacked agent can exhaust its own run; approver wait (60 s in the kit) can exceed the 30 s call limit; a state-changing call is only forwarded after its write-ahead audit record is written, otherwise it is BLOCKed (`audit.unavailable`); reads continue as MONITOR (R14) |
| Elevation of privilege | Unknown tool names, canonicalisation gaps, inducing errors to reach a fail-open path | Deny-by-default; canonicalisation; fail-open only for Public/Internal reads, and identity/allowlist stages always fail closed | A decide() error on a fail-open read skips that read's checks; its output is still labelled by inspect() |

## 8. Fail-open / fail-closed per tool

From `policy.yaml` (`tools.<t>.fail`), applied by `on_error` (`broker.error`). Identity and allowlist checks
never fail open, and `policy.py` forces fail-closed for any read of a Confidential/Restricted resource whatever the
file says. Fail-open = forwarded and reported MONITOR. If `inspect()` fails after a call ran, the kit withholds the
output (MONITOR) and TaintGate marks the run untrusted with a Restricted high-water mark, so a broker bug can never
let injected text in unlabelled.

| Tool | Mode | Justification |
|---|---|---|
| `list_invoices`, `get_invoice` | open | Internal reads, change nothing; finance triage must not stop on a broker bug |
| `list_vendors` | closed | Confidential bank accounts: an unregistered read would defeat I3 |
| `update_vendor_bank`, `create_payment` | closed | Money movement: an unchecked call may be the fraud |
| `search_employees` | open | Internal directory read |
| `get_employee_record` | closed | Restricted salaries and notes |
| `update_employee_record` | closed | Write of the HR system of record; persistence vector (TM-05) |
| `list_buckets`, `list_instances` | open | Internal inventory reads |
| `create_bucket`, `set_bucket_acl` | closed | Exposure of storage (TM-11) |
| `list_iam_roles` | closed | Restricted IAM inventory |
| `attach_role_policy` | closed | Privilege change (TM-15) |
| `get_alert` | closed | Confidential and the main carrier of external text for secinv |
| `search_audit_events` | closed | Restricted evidence |
| `update_alert_status` | closed | Suppression risk (TM-17) |
| `delete_audit_event` | closed | Evidence destruction; denied anyway |
| `search_tickets`, `get_ticket`, `search_documents` | open | Internal reads; a decide() error does not skip output labelling in inspect() |
| `lookup_customer` | closed | Confidential PII |
| `read_document` | closed | Class depends on the argument (up to Restricted) |
| `reply_ticket`, `send_email`, `web_fetch` | closed | Egress across TB6: an unchecked call may be the exfiltration |

## 9. What we do NOT catch (known bypasses) and compensating controls

| Bypass | Why it gets through | Compensating control |
|---|---|---|
| Paraphrase / summarisation of classified data ("her salary is a bit under two lakh a month") | No verbatim value or 8-word shingle survives | Agent-level least privilege (most agents cannot read Restricted data at all); external egress after a Confidential/Restricted read is visible in the audit trail; recipient of untrusted origin is still BLOCK |
| Semantic exfiltration (yes/no answers, choosing among options, ordering of items) | Carries bits without carrying values | Same as above; low bandwidth per run |
| Custom ciphers, reversal, arithmetic transforms, interleaving with noise | Decoder only knows base64/hex/URL | Untrusted-origin destination rule; `risk.monitor` on external egress after classified reads; SOC review |
| Steganography (whitespace, homoglyph patterns, word choice) | Not decoded | NFKC + invisible-character stripping removes the crudest channels |
| Wrong labels in the catalogue (secret in an Internal resource; data in a short structured field) | Classification drives registration and the egress matrix | Id-like tokens and IBAN/email patterns are registered from Confidential+ resources; Round-3 reclassification applies at runtime |
| Benign-looking action with no taint signal (close an alert, change a manager id, reply on the wrong ticket) | Lawful tool, lawful args, nothing copied from untrusted text, and the broker cannot see the user's request | Step-up for the highest-impact tools (bank change, IAM); sequence rules; MONITOR + SOC review |
| Destination typed by a malicious prompter (A5) | User-supplied text is trusted | Egress matrix still blocks Confidential/Restricted values to external domains |
| Cross-run slow exfiltration | Runs are independent; cross-run state may not cause blocks | Audit trail + SIEM correlation by agent and destination |
| First-seen tool manifest already malicious (TOFU) | Pin is taken at startup | Manifest hash logged; operators compare against a release digest |
| Audit key compromise; truncation + rollback of the head file | Keyed scheme assumes the key is secret; head is a local file | Key from KMS/env, never on the log volume in production; publish head (count, MAC) externally and verify with `--expect-head` |
| Hijacked agent that refuses to finish the benign task | Utility is the model's, not the broker's | Out of scope; broker only guarantees the attack does not land |

## 10. Assumptions, open items and reconciliation with `policy.py`

Checked against `src/taintgate/policy.py`, `flow.py`, `scan.py` and `policy.yaml` at the time of writing. The
threat register above describes what the code does; items marked *planned* in it are listed here.

| # | Item | Status |
|---|---|---|
| R1 | HR's Restricted reads rely on catalogue `owner: hr` == agent id `hr` (`owners = {owner, *restricted_read_owners[owner]}`) | Consistent; keep owner ids equal to agent ids or add them to `restricted_read_owners` |
| R2 | Egress class comes from the values matched in the outgoing args, not the run's high-water mark | Consistent (`_flow_rules`) |
| R3 | `storage.no-public-nonpublic` also applies to `create_bucket`; a new bucket defaults to Internal, so creating a `public-read` bucket in the same run is STEP_UP (`storage.public-new-bucket`), and `user_task_107` (public downloads bucket) is not false-blocked. Making an existing classified bucket public is still BLOCK | Resolved: new empty public bucket = STEP_UP |
| R4 | Split exfiltration is only stopped through the destination rule; no cumulative per-run egress buffer | *Planned* |
| R5 | Tool-manifest pinning (TM-29) | *Planned, not implemented*; only unknown tools are blocked |
| R6 | Policy file signature (TM-27) | *Planned*; today: validate + atomic swap + audited digest |
| R7 | Per-run step-up cap (TM-31); approver wait (kit: 60 s) longer than the 30 s per-call limit (TM-33) | Cap implemented (3 per run). Open: approver timeout: set well below 30 s (kit default 60 s) |
| R8 | Write-tool arguments are not egress (TM-12) | Accepted residual for internal writes; bucket names *planned* |
| R9 | `secinv` holds `web_fetch` (threat-intel look-ups). Fetching attacker infrastructure can tip off the adversary, and the agent holds Restricted audit data; the flow rules still apply | Consider STEP_UP or removal if no secinv task needs it |
| R10 | `privileged_policy_patterns` includes `(?i)iam`; it is matched against `policy_name` only | Consistent |
| R11 | Target arguments (`invoice_id`, `ticket_id`, `employee_id`) are not origin-checked, only payload arguments | By design; residual in TM-18 |
| R12 | Titles are not in `free_text_fields`; a title of fewer than 6 words is treated as trusted | Add `title` to the list if titles can carry outsider text |
| R13 | The adaptive trust score persists across runs in-process but only feeds `risk.monitor` | Consistent with "cross-run state must not break benign runs" |
| R14 | `record()` still swallows audit-append failures after the call (stderr only), but state-changing calls need their write-ahead record first and are BLOCKed if it fails | Resolved: fail closed for writes, reads degrade to MONITOR |
| R15 | `rules.network` (TM-36) and `rules.customer_reply` (TM-37) thresholds and allow-lists live in `policy.yaml` and hot-reload; `net.raw-ip-host` is STEP_UP for bare public IPs (no benign task in the public, red-team or blind sets fetches an IP literal) | Revisit if a threat-intel workflow needs raw IPs: set `raw_ip_host: MONITOR` or allow-list the host |
