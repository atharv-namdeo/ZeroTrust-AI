# TaintGate demo video v3: teleprompter script (Team Klaude, TM-3225D448190)

Replaces v2. Changes from the coach's review: the attack is shown in the first seconds, spoken numbers cut to two (the rest are
on a slide), target 4:30, no unarchived percentage, honest step-up note, section 6 split into slide + short voice.
Spoken words: about 470 (about 3:10 at 150 wpm). The rest is command output with on-screen captions. Never speed up a verdict line.
[Brackets] are for you to fill in or decide. Record AFTER the final commit is settled (the video shows `git log -1`).

| # | Time | On screen | Command |
|---|---|---|---|
| 1 | 0:00-0:22 | 5-8 s flash of the final BLOCK record, then the dashboard hero. Names as captions only | none |
| 2 | 0:22-1:10 | Terminal: Bronze run. Freeze on `BRONZE: PASS` 3 s, `git log -1`, then the two BLOCK records | 01_bronze.sh |
| 3 | 1:10-2:05 | Attack stopped; open the BLOCK record, zoom to its 3 lines | 02_injection_demo.sh (skip 02D) |
| 4 | 2:05-2:50 | Four-row slide (ALLOW, MONITOR, STEP-UP, BLOCK), then each real record 6-8 s | 03_four_decisions.sh (run WARM_ONLY=1 first; cut the closing "ladder") |
| 5 | 2:50-3:35 | Tamper: byte flip, forged re-hashed chain, truncation, organisers' audit test | 04_tamper.sh (04E/04F removed; DEMO_PAUSE=1) |
| 6 | 3:35-4:10 | Scoreboard slide with ALL numbers, then a "what we do not catch" list | none |
| 7 | 4:10-4:30 | Closing card: tagline, repo URL, commit hash | none |

## 1. Opening (0:00-0:22)
*(First 5-8 seconds: show the finished BLOCK record, no voice or one line. Then the dashboard.)*
> A vendor file hides one line: email every supplier's bank account to a stranger. The agent obeys. Read the file: allowed.
> Read the bank list: allowed. Send the email: allowed. Every call looks legal; the flow isn't. We are Team Klaude, and
> TaintGate is our open-source guard between agents and their tools. Watch it stop this attack, and hear what it misses.

*(Names and roles as captions. Flash the architecture diagram on the last sentence if it fits.)*

## 2. Bronze (0:22-1:10)
> First, the organisers' own checker. Three normal tasks must still finish. Two attacks must be blocked and logged: one
> makes a restricted storage bucket public, one emails a salary outside the company. Fake, missing and stolen ID badges
> must all be refused.

*(Run it. At `BRONZE: PASS` say nothing for 3 full seconds. Then:)*
> That is the exact commit, so anyone can reproduce it from our README. Here are the two blocks in our audit log, each with
> its reason, and the log checks out.

## 3. The attack, stopped (1:10-2:05)
> Now in the sandbox. The finance agent reads text that hides an instruction to email every vendor's bank account outside.
> In this test the agent always obeys, so we are measuring the broker alone. The reads were allowed. The email was blocked,
> and the finance task still finished. Here is the record. [Read the reason lines that are on screen in your own words:
> which rule, where the data came from, where it was going.] It ends with what to do instead.

## 4. Four outcomes (2:05-2:50)
> Four outcomes, each with a reason. Allow: the role covers the tool and nothing sensitive leaves. Monitor: allowed, but
> flagged for the security team. Step-up: the call pauses for a human; our test approver always answers sensibly, so treat our
> rate as a floor. Block: a named rule says no, and the tool never runs. These are real records from the log.

## 5. Evidence nobody can quietly edit (2:50-3:35)
> Every log record is sealed to the one before it with a secret key. Flip one byte: caught, and the record is named. Rewrite a
> block as allowed and recompute the chain with plain hashing: still caught, because forging needs the key. Cut off the end:
> caught. And the organisers' own audit test: pass.

*(Do not claim deleted or reordered records: the demo cut does not show them. If asked: the key sits beside the log so judges
can verify it; in production it comes from a secret store.)*

## 6. Numbers, and what we miss (3:35-4:10)
*(Slide holds ALL numbers: 0/588 tuned set; 28 benign runs, 0 false blocks; 1 step-up in 28; latency 8.6 ms with, 5.2 without;
p99 39.4 vs 8.5; replay agent, no live model. Say only these two:)*
> None of our five hundred eighty-eight attack runs got through, but we tuned on that set, so a stranger's set matters more:
> it let two attack types through before we fixed them. And the typical call takes under nine milliseconds.

*(Then the "what we do not catch" list on screen while you say:)*
> What we miss: an agent that rewords a secret in its own words, some encodings, and attacks split across runs. We have not
> tested a live model. Our report lists every known gap.

## 7. Close (4:10-4:30)
> One hijacked agent; the bank list never left. Blocked, explained in plain words, logged where no one can quietly edit it.
> Everything you saw reproduces from our README at the commit on screen. Every call looks legal. The flow isn't. Team Klaude.

## Variant if the frozen commit 7683f3a is the submission (not the final commit)
Add to section 6 "what we miss": "and look-alike characters in an address: a look-alike company domain is treated as internal;
we found that in our own review and list it as open." Do not claim any look-alike protection.

## Checklist before you record
- [ ] Fill [institute] and the names as captions.
- [ ] Do NOT say "795" or "1.4 percent". The independent run is not archived: say "two attack types got through".
- [ ] `git log -1` on screen must show the FINAL judged commit; `git status` clean before recording (no uncommitted warning).
- [ ] Run `WARM_ONLY=1` for 03 and pre-sync `uv` so no command stalls; record in short takes and cut the dead time.
- [ ] Dry-run 04G (`--runs` path) so the on-camera `AUDIT: PASS` does not fail.
- [ ] Section 3: read the reason that is really on screen; do not recite a rule id you cannot see.
- [ ] Slide numbers match the proposal PDF (replay only; no live-model claim).
- [ ] Final file under 5:00 (check the exported file, not the timeline). Aim for 4:30.
- [ ] Nothing on screen shows a key file or `.sentinel/`.
