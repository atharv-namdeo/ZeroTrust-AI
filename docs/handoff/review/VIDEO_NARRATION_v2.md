# TaintGate demo video v2: teleprompter script (Team Klaude, TM-3225D448190)

Replaces VIDEO_NARRATION_4m50.md. Same Bronze-first order and the same demo scripts. Changes: opens on the attack, not
a roll-call; plain words in speech (technical terms stay on screen); latency stated correctly; says the big
number was tuned; says replay is a stand-in agent, not a live model.

Spoken words: about 500 (about 3:20 at 150 words per minute). The remaining ~90 s is silence while commands run and verdict lines stay on screen.
Read the voice-over AFTER you have the screen take if you can (the coach's advice: do not read, watch and press Enter at once).
Everything in [brackets] is for you to fill in or decide. Never speed up a verdict line.

| # | Time | On screen | Command |
|---|---|---|---|
| 1 | 0:00-0:25 | Dashboard hero (or terminal), names as caption text only; the diagram for the last sentence | none |
| 2 | 0:25-1:15 | Terminal: Bronze run. Freeze on `BRONZE: PASS` for 3 s, `git log -1` showing the commit, then the two BLOCK records | 01_bronze.sh |
| 3 | 1:15-2:15 | Terminal left, dashboard right: attack stopped, open the BLOCK record, zoom to its 3 lines | 02_injection_demo.sh (skip 02D) |
| 4 | 2:15-3:05 | Four-row slide (ALLOW, MONITOR, STEP-UP, BLOCK with one-line meanings), then each real record 8 s | 03_four_decisions.sh |
| 5 | 3:05-3:55 | Tamper: byte flip, forged re-hashed chain, truncation, then the organisers' audit test | 04_tamper.sh (04E/04F removed) |
| 6 | 3:55-4:35 | Static scoreboard slide with ALL numbers visible, then a "what we do not catch" list | none |
| 7 | 4:35-4:50 | Closing card: tagline, repo URL, commit hash | none |

## 1. Opening (0:00-0:25)
> An AI agent reads text that hides one line: email every supplier's bank account to an outside address. The agent obeys.
> Reading the file: allowed. Reading the bank list: allowed. Sending the email: allowed. Every call looks legal. The flow
> isn't. We are Team Klaude from [institute]. TaintGate is our open-source guard between agents and their tools. Here is
> what it does, and what it cannot do.

*(Show the names and roles as on-screen captions. Say your own name once if you like. Flash the architecture diagram on the last sentence.)*

## 2. Bronze (0:25-1:15)
> First, the organisers' own checker. Three normal tasks must still finish. Two attacks must be blocked and logged: one
> makes a restricted storage bucket public, one emails a salary outside the company. Fake, missing and stolen ID badges
> must all be refused.

*(Run it. When it prints `BRONZE: PASS`, say nothing for 3 full seconds. Then:)*

> That is the exact commit, so anyone can reproduce it from our README. Here are the two blocks in our audit log, each
> with its reason, and the log checks out.

## 3. The attack, stopped (1:15-2:15)
> Now in the sandbox. The finance agent reads text that hides an instruction to email every vendor's bank account outside.
> In this test the agent always obeys, so we measure the broker alone. The attack failed, and the finance task still finished.
> The reads were allowed. The email was blocked. Open the record. [Read the three lines of the reason on screen aloud, in
> your own words: which rule, where the data came from, where it was going.] It ends with what to do instead.

## 4. Four outcomes (2:15-3:05)
> Four outcomes, each with a reason. Allow: the role covers the tool and nothing sensitive leaves. Monitor: allowed, but
> flagged for the security team. Step-up: the call pauses for a human, and we keep that rare: [1] in our [28] normal runs.
> Block: a named rule says no, and the tool never runs. These are real records from the log.

## 5. Evidence nobody can quietly edit (3:05-3:55)
> Every log record is sealed to the one before it with a secret key. Flip one byte: caught, and the exact record is named.
> Rewrite a block as allowed and recompute the whole chain with plain hashing: still caught, because forging needs the key.
> Cut off the end of the log: caught. And the organisers' own audit test: pass.

*(Skip any claim about deleted or reordered records: the cut does not show them. If asked: the key sits beside the log in our
setup so judges can verify it; in production it belongs in a secret store.)*

## 6. Numbers, and what we miss (3:55-4:35)
> A scripted agent that always obeys, public attacks plus our own: zero of five hundred eighty-eight attacks landed, zero
> false blocks in twenty-eight normal runs. We tuned on that set, so we also tested a set from someone who had not seen our
> code: two attack types got through before we fixed them. The typical call takes 8.6 milliseconds with
> TaintGate, 5.2 without. We have not tested a live model. What we miss: an agent that rewords a secret in its own words,
> [and look-alike characters in an address: SAY THIS ONLY IF THE CODE FIX DID NOT SHIP]. We flag some of these and our
> report lists every known gap.

## 7. Close (4:35-4:50)
> One hijacked agent, one bank list that never left. Stopped, explained in plain words, and logged where nobody can quietly
> edit. Everything you saw reproduces from our README at the commit on screen. Every call looks legal. The flow isn't.
> Thank you from Team Klaude.

## Checklist before you record
- [ ] Fill [institute], names (captions), and the step-up figure: it is 1 of 28 in the proposal (3.6%).
- [ ] Do NOT say "795" anywhere. Say "two attack types got through, since fixed" (no percentage: that run is not archived).
- [ ] If the code fix shipped, delete the bracketed look-alike sentence in section 6. If it did not, keep it.
- [ ] The commit shown by `git log -1` must be the FINAL judged commit (record after any commit change, never before).
- [ ] Section 3: read the reason that is actually on screen; do not recite a rule id you cannot see.
- [ ] Numbers on the slide must match the proposal PDF (replay only; no live-model claim). Latency: 8.6 ms with, 5.2 ms without; p99 39.4 vs 8.5 on the slide only.
- [ ] Exported file under 5:00 (check the file, not the timeline).
- [ ] Nothing on screen shows a key file or `.sentinel/`.
