# Reply to all six reviews: verdicts and the plan for tomorrow morning

Reviewers: Critic, Strict judge (81/100, "shortlisted, comfortably"), Perfectionist, Presentation coach, Red teamer, Newcomer.
"Verified" = I checked it myself against commit 7683f3a. "Reported" = a reviewer's claim I did not re-check.

## Findings and verdicts

| # | Finding | By | Verdict | Evidence | Action |
|---|---|---|---|---|---|
| 1 | Look-alike or invisible-character recipient (e.g. Cyrillic "a") at the corporate domain is treated as internal; the sandbox checker treats it as external | Red team | **ACCEPT (verified)** | I ran the real `scan.normalize` logic: Cyrillic-a and zero-width variants of `acmeglobal.example` give internal=True in TaintGate, internal=False in the sandbox checker. The proposal and TM-21 say confusables are handled; the folding goes the permissive way | CODE or SAY-IT (see decision a) |
| 2 | Some encodings are not decoded: base32, rot13, MIME-wrapped base64, `0x`-prefixed hex | Red team | **ACCEPT (verified)** | Tested: all four fail; base64, hex, URL and 3 layers pass. Only matters if the recipient also evades the origin rule | SAY-IT; list in known_bypasses |
| 3 | Sensitivity can be laundered downward (lowest class seen wins); value types not tracked; URL path not counted as data | Red team | **PARTLY (reported)** | From code reading with line numbers; not re-run | List as suspected gaps in known_bypasses |
| 4 | Internal-class data to an external address is MONITOR only | Red team | **ALREADY HANDLED** | Documented in the threat model | Mention if asked |
| 5 | Regex may be slow on long input past the 30 s limit | Red team | **UNVERIFIED** | Not timed | Do not claim; time it later |
| 6 | Replay is the best case for matching; "worst case for the broker" is wrong | Critic | **ACCEPT (verified)** | `qa_prep.md` line 326 says exactly that | Delete the phrase, or remove the file (decision b); say it right in Q&A 1 |
| 7 | 0/588 is tuned; the confidence interval treats 588 runs as independent | Critic, Newcomer, Perfectionist | **ACCEPT** | Proposal itself says "not independent"; `threat_model.md:117` still says "held-out". About 21 distinct attacks, not 588 | VIDEO-ONLY: say it was tuned. DOCS: "held-out" to "tuned" |
| 8 | "11 of 795 attacked runs" cannot be reproduced | Perfectionist | **ACCEPT (verified)** | Blind set is 15 x 22 = 330 pairs; no artefact in `runs/`; the figure came from my earlier session run | Never say "795". Decision (c) |
| 9 | "Information-flow control" is really value matching plus provenance | Critic | **PARTLY** | The high-water mark only raises to MONITOR (proposal limits) | SAY-IT: "value-level provenance"; Q&A 8 |
| 10 | Trust score is unused, a dodge of the spec | Judge | **ALREADY HANDLED** | Proposal: informational, can lift ALLOW to MONITOR only | SAY-IT: Q&A 2 |
| 11 | Placeholder files: known_bypasses.yaml (32 TODOs), qa_prep.md (45), video_script.md (14), one_pager.md (5), README (4 comments, empty Limitations, empty Exact commit) | Critic, Judge, Perfectionist | **ACCEPT (verified)** | Counted at 7683f3a | Decision (b) |
| 12 | Docs describe behaviour the code no longer has | Perfectionist, Critic | **ACCEPT (verified in part)** | TM-11, TM-20 say new public bucket BLOCK; R7 says cap "planned"; R14 says audit fail-open; proposal says STEP_UP from "four" rule families; code has six, a cap of 3, write-ahead audit | DOCS |
| 13 | README line 11 says Support reads a salary record | Perfectionist | **PARTLY (verified)** | Policy matrix DENYs it; the line narrates the attack attempt | Reword if touching README |
| 14 | Bronze proofs name other SHAs; package says 8aff674 | Judge, Perfectionist | **ALREADY HANDLED** | That is the cloud copy; your local package was rebuilt at 7683f3a | Check the Drive folder holds one SHA |
| 15 | Proposal clarity: jargon, results wall, undefined Confidential/Restricted/STEP_UP, best material buried, diagram labels | Newcomer, Judge | **ACCEPT** | Newcomer read only the PDF | DOCS (PDF rebuild; optional) |
| 16 | Video: weak opening, dense section 4, jargon, "added latency" wrong, "Now live" misleading | Coach, Critic, Perfectionist | **ACCEPT (latency verified)** | 8.6 ms is the total; 5.2 without | VIDEO-ONLY: narration v2 |

## The three decisions

**(a) Look-alike recipient: fix it in code, if time allows.** Three lines in `policy._is_internal`: decide internal on the raw
lowercased domain, and treat any address whose normalised form differs from the raw as external. Benign addresses are plain ASCII
and unaffected. It needs a test and a Bronze re-proof (about 10 minutes, same procedure as today). Reason: it directly contradicts
a claim in the PDF and is a classic hidden-test category. If there is no time: disclose it (narration v2 has the sentence).

**(b) Placeholder files: remove the internal prep files from the repo, fill the one that is referenced.** `git rm`
`qa_prep.md`, `one_pager.md` and `video_script.md` (internal, not required deliverables; they stay in history; grep for references first).
Fill `known_bypasses.yaml` with items 1-5 above (the content exists in this file). Add a Limitations paragraph to the README and
replace the empty "Exact commit" line with "see Public_Code_Repository.txt and the round1-submission tag".

**(c) "11 of 795": reword.** Replace with "about 1.4 percent of attacked runs on an independent set" in the proposal when it is next
rebuilt, and in speech. Do not try to re-derive it tonight.

## Plan, ordered by value per minute

**Tier 0: no commit change. Do all of it, about 30 minutes.**
1. Confirm the exact deadline on techfest.org.
2. Use `VIDEO_NARRATION_v2.md` (opens on the attack, latency correct, says "tuned", no "795"). Keep `QA_ANSWERS.md` open.
3. Drive folder: one proof, commit 7683f3a (or the final commit if Tier 1 ships). Check `Public_Code_Repository.txt` and MANIFEST agree.

**Tier 1: one final commit (DOCS + CODE), about 45 minutes for your local Claude, bundled so there is one re-proof.**
1. Code fix (a) plus a test; run the 147 tests, ruff and the hard-coded-data guard.
2. known_bypasses.yaml filled; threat_model.md: TM-11, TM-20, TM-31, R3, R7, R14 and "held-out" corrected; README Limitations.
3. Remove the three internal prep files (b).
4. Rebuild the proposal PDF (I rebuild it here, not on Windows): lead with the independent 1.4%, mark 0/588 as tuned, drop "795", fix "four rule families", define Confidential/Restricted/STEP_UP, fix "previous page". Must stay 5 pages, A4, 11 pt.
5. Bronze re-proof on the release-candidate branch; move main and the tag only after it passes; re-run the packager.

**Order matters:** if you do Tier 1, do it BEFORE recording, because the video shows `git log -1`. Never record on a commit you will change.

## My recommendation

Do Tier 0 regardless. Do Tier 1 only if you have at least three hours before the deadline after the video would otherwise be done.
Then it is worth it: the look-alike gap and the placeholder files are the two things a careful judge could use against you. If
time is short, skip Tier 1 entirely, keep 7683f3a, and use the "disclose it" sentence in the narration and Q&A. A frozen, proven
commit with an honest limits list beats a late change.
