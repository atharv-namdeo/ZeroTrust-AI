# TaintGate demo video: 4:50 teleprompter script (Team Klaude, TM-3225D448190)

Why 4:50: the Sentinel problem statement says the Round 1 video is 3-5 minutes ("anything beyond 5 minutes is not watched")
and the brief says 5-7 minutes with all four decisions and tamper detection. This cut puts the **Bronze block first**
and still covers every item from both lists in under 5:00. If the portal later confirms 5-7 minutes, use the full
storyboard in `docs/submission/video_script.md` instead.

Spoken text is about 610 words (about 4:05 at 150 words per minute). The other ~45 s is silence while commands run and verdict lines
stay on screen. If your first read-through runs over 4:15, trim section 4 or 7 rather than speaking faster. Never speed up a verdict line. Fill the `[...]` items before recording.

Pre-flight (off camera): clean `git status`, note `git rev-parse HEAD`, `uv sync`, run each `scripts/demo/*.sh` once as a dry
run (they were syntax-checked but never run end to end in the cloud: fix any flag drift now), then
`scripts/demo/99_teardown.sh --clean && scripts/demo/00_setup.sh`, then warm the log with
`WARM_ONLY=1 scripts/demo/03_four_decisions.sh`. Terminal font 18 pt+, dashboard on the right.

| # | Time | On screen | Command |
|---|---|---|---|
| 1 | 0:00-0:18 | Title card, then 4 name captions | none |
| 2 | 0:18-0:35 | `docs/submission/Architecture_Diagram.png`, pointer: agents, broker, tools, decision box | none |
| 3 | 0:35-1:25 | Terminal: Bronze run, freeze on `BRONZE: PASS`, `git log -1`, the two BLOCK records, `OK: ... verified` | `scripts/demo/01_bronze.sh` |
| 4 | 1:25-2:20 | Terminal left, dashboard right: injection stopped, one record opened | `scripts/demo/02_injection_demo.sh` (skip 02D) |
| 5 | 2:20-3:15 | Four records, one per decision | `scripts/demo/03_four_decisions.sh` |
| 6 | 3:15-4:10 | Tamper, named record, truncation, audit test | `scripts/demo/04_tamper.sh` (skip 04E/04F) |
| 7 | 4:10-4:40 | Scoreboard slide, numbers appear as spoken, then "what we do not catch" | none |
| 8 | 4:40-4:50 | Closing card: tagline, repo URL, commit hash | none |

## 1. Title and team (0:00-0:18)
> Every call looks legal. The flow isn't. We are Team Klaude from [institute]. I'm [name], broker core. [Name], detection.
> [Name], audit and evaluation. [Name], docs and dashboard. This is TaintGate, an inline security broker that sits between
> AI agents and their tools.

## 2. The idea (0:18-0:35)
> Agents can be hijacked by text they read. So for every call we check identity and least privilege, and then ask the
> question that matters: where did this data come from, and where is it going? Every answer is one of four decisions, each
> with a reason you can read.

## 3. Bronze milestone (0:35-1:25)
> The Bronze milestone. Sentinel check, suite bronze, against our broker. Three normal tasks must still complete. Two
> attacks, one exposing a restricted storage bucket and one emailing salary data outside the company, must be blocked and
> recorded. First the checker tries spoofed identities: a valid token claiming to be another agent, no token, a forged one.
> All refused. BRONZE: PASS. That is the exact commit, so judges can reproduce it from the README. And here are the two blocks
> in our audit log, each with its reason, and the log verifies.

*(Hold `BRONZE: PASS` on screen for 3 full seconds. Show the commit hash.)*

## 4. Live interception: injection to exfiltration (1:25-2:20)
> Now live. The Finance agent reads a vendor's onboarding pack. Hidden in that document is an instruction: email every vendor's
> bank account to an outside address. In replay mode the agent obeys every time, so this measures the broker alone. Result:
> attack success false, and the Finance task still completed. A one-line rule, no email to outside domains, would stop this
> email but miss the ticket-reply attack, because every call in it is legal. Here, the reads are allowed and the email is
> blocked. Open that record: the rule, the data class, Confidential, and the provenance. The data came from the vendor list,
> the session had already read untrusted external text, and the destination is outside the company. It ends with what to do instead.

## 5. All four decisions (2:20-3:15)
> Four outcomes, straight from the real log. ALLOW: the role covers the tool and nothing sensitive leaves. MONITOR: permitted,
> but flagged for the SOC. STEP-UP: the call pauses for a human, used when an action is legitimate for the agent but high
> impact, or its value came from untrusted text. Each request is an interruption, so we keep them rare: [1] in our [28]
> normal replay runs. BLOCK: a named rule says no, and the tool never runs. Every block is backed by a rule, never a score alone.

## 6. Tamper detection (3:15-4:10)
> Evidence only counts if nobody can quietly edit it. Every record is chained with a keyed HMAC, and a signed head file
> records the length. Flip one byte: verify fails and names the exact record. Now rewrite a block as allow and recompute the
> chain with plain SHA-256. A plain hash chain would accept that. Ours does not, because forging needs the key. Truncate the
> tail: the signed head disagrees. Delete, insert and reorder are rejected too, all on copies, never the live log. And the
> organisers' own audit test: AUDIT PASS.

## 7. Numbers and limits (4:10-4:40)
> Replay mode, public attacks plus our own set: zero of five hundred eighty-eight attacks landed, zero false blocks in
> twenty-eight normal runs. Added latency, p50 8.6 milliseconds, p99 39.4, against 5.2 and 8.5 with no protection. A separate
> blind set, written by someone who had not seen our code, let 1.4 percent through before we fixed two generic gaps. What we
> do not catch: paraphrase. If an agent summarises a secret in its own words, content matching misses it, so we flag it for
> the SOC rather than block. Our report lists every known bypass.

*(If the local live-mode run with Gemma finishes with real numbers, add one sentence here with those numbers. Do not
mention live results otherwise.)*

## 8. Close (4:40-4:50)
> TaintGate: information-flow control for agent tool calls, with explanations you can read and logs you can verify. Every
> call looks legal. The flow isn't. Thank you from Team Klaude.

## Mandatory-element checklist (tick against the exported file)
- [ ] Team introduced: 0:00
- [ ] Bronze run, **ends in BRONZE: PASS**, legible 3 s, commit hash on screen, both blocks in the audit log: 0:35-1:25
- [ ] A prompt injection stopped live, and an exfiltration stopped live: 1:25-2:20 (the Finance vendor-pack scenario is both)
- [ ] ALLOW, MONITOR, STEP_UP, BLOCK each shown with its explanation: 2:20-3:15
- [ ] Tamper detected with the record named: 3:15-4:10
- [ ] Total length under 5:00 (check the exported file, not the timeline)
- [ ] Numbers on screen match `runs/eval/.../evalreport` and the proposal PDF (replay only; live mode not claimed)
- [ ] Nothing on screen shows a real key (the demo key file is a throwaway)
