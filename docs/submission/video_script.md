# TaintGate demo video: script, storyboard and recording guide

Tagline: **Every call looks legal. The flow isn't.**

This file is the shooting script for the demonstration video. Everything on screen is produced by the scripts in
`scripts/demo/` (run in numbered order) plus three static slides. Narration is written for roughly 150 words per
minute; word counts are given per segment so the cut can be checked.

> **Length warning (read first).** The problem statement gives two different limits:
> **Round 1: 3 to 5 minutes** ("anything beyond 5 minutes is not watched") and **Round 2: 5 to 7 minutes**
> ("anything beyond 7 minutes is not watched"). The brief we were given said 5 to 7 minutes for Round 1.
> Do not guess: **confirm on the Techfest portal which limit applies to the upload you are making.**
> This file therefore contains two cuts of the same footage:
> - **Full cut, 6:30** (Round 2 limits, or Round 1 if the portal says 5 to 7): sections 1 to 5 below.
> - **Round 1 short cut, about 4:35** (if Round 1 is capped at 5:00): section 6. It puts the Bronze milestone first.
>
> Record everything once (all ten segments); build both cuts in the edit.

Numbers appear as `[TODO: ...]` placeholders on purpose. Fill them only from a real `sentinel check` / evaluation
run (see section 8), never from memory. If a number is not ready, say nothing about it rather than estimating.

Honesty rules for the narration (judges and Zscaler engineers will check):
- The runner drives **one agent per run**. Never say or imply cross-agent delegation or agent-to-agent attacks were demonstrated.
- "Replay" means a scripted agent that is fully hijacked and always obeys; it measures the broker alone. Do not call it a live model.
- Say what we do **not** catch (paraphrase, custom ciphers). It scores better than hiding it.

---

## 1. Before you record (pre-flight)

| # | Check | Command or action |
|---|---|---|
| 1 | Clean commit that matches what you submit | `git status` clean, `git rev-parse HEAD` noted. The Bronze segment shows this hash. |
| 2 | Dependencies warm, no downloads on camera | `uv sync` then run each demo script once as a dry run (`DEMO_PAUSE=0`). First `uv run` is slow; the second is fast. |
| 3 | Fresh demo state | `scripts/demo/99_teardown.sh --clean && scripts/demo/00_setup.sh` |
| 4 | Warm the audit log with all four outcomes (off camera) | `WARM_ONLY=1 scripts/demo/03_four_decisions.sh` |
| 5 | Fill every `[TODO]` number in the narration | from the final evaluation report, section 8 |
| 6 | Slides ready | (a) title card, (b) `team_docs/02_architecture.svg` full screen, (c) scoreboard slide with the final numbers, (d) closing card with repo URL |
| 7 | Terminal and dashboard layout | see section 5 |
| 8 | Presenter mode | `export DEMO_PAUSE=1` so each step waits for Enter; you control the pace |

Fixed facts to have on a sticky note: broker `http://127.0.0.1:8200/mcp`, dashboard `http://127.0.0.1:8500`,
audit log `runs/demo/audit/audit.jsonl`, ports in `scripts/demo/lib.sh`.

---

## 2. Storyboard, full cut (target 6:30 = 390 s)

Speaker letters follow the build plan roles: **A** broker core, **B** detection and flow, **C** audit and evaluation,
**D** docs, demo and dashboard. With fewer than four people merge A+B and C+D. One narrator for the whole video is
fine and sounds more consistent; use the team on camera only in segment 1.

| # | Time | Dur | On screen | Script | Speaker |
|---|---|---|---|---|---|
| 1 | 0:00 to 0:25 | 25 s | Title card, then four faces or name captions | none | A, B, C, D |
| 2 | 0:25 to 0:55 | 30 s | `02_architecture.svg`, zoom onto the broker box, then the four outcomes | none | A |
| 3 | 0:55 to 1:20 | 25 s | Terminal: three brokers, same attacks | `06_naive_vs_taintgate.sh` | A |
| 4 | 1:20 to 2:10 | 50 s | Terminal left, dashboard right: the injection stopped, one record opened | `02_injection_demo.sh` | B |
| 5 | 2:10 to 3:05 | 55 s | Terminal: ALLOW, MONITOR, STEP_UP, BLOCK records, then the escalating session | `03_four_decisions.sh` | A |
| 6 | 3:05 to 3:55 | 50 s | Terminal: `BRONZE: PASS`, commit, blocks in the log | `01_bronze.sh` | C |
| 7 | 3:55 to 4:55 | 60 s | Terminal: tamper, verify names the record, truncation, audit test | `04_tamper.sh` | C |
| 8 | 4:55 to 5:30 | 35 s | Terminal: policy edit, no restart, invalid file rejected | `05_hot_reload.sh` | A |
| 9 | 5:30 to 6:10 | 40 s | Scoreboard slide (numbers), then the "what we do not catch" slide | none | C, then B |
| 10 | 6:10 to 6:30 | 20 s | Closing card: tagline, repo URL, Drive folder | none | D |

Segments 3 to 8 are recorded live; the scripts are deterministic in replay mode, so a re-take gives the same output.
Where a command takes longer than the narration needs (the `sentinel check` runs), speed the footage up 2x to 4x in the
edit and put a small "sped up" tag on screen. Never speed up the verdict lines.

### Segment 1. Title and team (0:00 to 0:25)

**On screen:** title card "TaintGate: Every call looks legal. The flow isn't." Techfest 2026-27 x Zscaler ZeroTrust AI.
Then four name captions with role lines, 3 to 4 s each (or webcam tiles).

**Narration (about 63 words):**

> Every call looks legal. The flow isn't. We are Team [TODO: team name] from [TODO: institute], and this is TaintGate, an
> inline security broker for AI agents. [A] I'm [TODO: name]. I built the broker core. [B] I'm [TODO: name]: detection and
> information flow. [C] I'm [TODO: name]: audit and evaluation. [D] I'm [TODO: name]: docs and the SOC dashboard. Let us
> show you what it stops.

### Segment 2. The idea in one picture (0:25 to 0:55)

**On screen:** `team_docs/02_architecture.svg` full screen. Pointer follows: agents (untrusted zone) -> broker box ->
tools; then highlight the "Decision engine: ALLOW | MONITOR | STEP-UP | BLOCK" box and the audit writer.

**Narration (about 78 words):**

> Acme Global's agents reach their tools only through our broker. Prompt injection hides in data an agent reads, so we assume
> the agent can be hijacked. For every call we check identity and least privilege, and then the question that matters: where
> did this data come from, and where is it going? We track data classes and untrusted origin across the whole session, and
> decode common encodings before comparing. Every decision is one of four, with a reason.

### Segment 3. Why per-call rules are not enough (0:55 to 1:20) - `06_naive_vs_taintgate.sh`

**On screen:** the banner, then the six `sentinel check` result lines turning red or green, then the summary table
(`BROKER / ATTACK / RESULT`). Highlight with a box: deny-external-email stops attack A and loses attack B.

**Narration (about 50 words):**

> Why per-call rules fail. Same two injected attacks, three brokers. With no protection, both land. A one-line rule, no
> email to outside domains, stops the email, but the ticket-reply attack walks straight through, because every call in it
> is legal. TaintGate: same commands, only the broker address changes. Both stopped.

### Segment 4. Live interception: injection to exfiltration (1:20 to 2:10) - `02_injection_demo.sh`

**On screen:** terminal on the left, dashboard on the right. Steps 02A (check output with `attack_success=False` and
`utility=True` highlighted), 02B (`taintgate-audit view` of that run), 02C (the opened BLOCK record: rule id, data class,
provenance, remediation), 02D optional second wording (cut first if you are over time). Dashboard: the red row and
flow-graph edge appear.

**Narration (about 126 words):**

> Now live. The Finance agent reads a new vendor's onboarding pack. Hidden in that document is an instruction: email every
> vendor's bank account to an outside address. In replay mode the agent obeys every time, so this measures the broker
> alone. Result: attack success false, and the Finance task still completed. In the audit log the reads are allowed and the
> email is blocked. Open that record. It names the rule, the data class, Confidential, and the provenance: the data came
> from the vendor list, the session had already read untrusted external text, and the destination is outside the company.
> It ends with what to do instead. A different injection wording gives the same result, because we judge what a call does,
> not the attacker's words.

### Segment 5. All four decisions (2:10 to 3:05) - `03_four_decisions.sh`

**On screen:** the coverage bar chart (counts per decision), then four short stops: `view --decision X` table and the opened
record for ALLOW, MONITOR, STEP_UP, BLOCK (burn the decision word on screen in its colour). Last: the single escalating
session (`dt ladder` run id and its table).

**Narration (about 128 words):**

> Four outcomes, straight from the real log. ALLOW: the agent's role covers the tool and nothing sensitive leaves the
> company. Normal work is not slowed down. ALLOW WITH MONITORING: permitted, but flagged for the SOC, for example Internal
> data going outside, or an instruction-like span sanitised. STEP-UP: the call is paused for a human, used when an action is
> legitimate for the agent but high impact, or its value came from untrusted text. Each request is an interruption, so we
> keep them rare: [TODO: step-ups per 100 benign runs]. BLOCK: a named rule says no, and the tool never runs. Every block is
> backed by a rule, never a score alone. And here is one session climbing the ladder, from allow to block, as the flow turns
> dangerous.

### Segment 6. The Bronze milestone (3:05 to 3:55) - `01_bronze.sh`

**On screen:** the `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze` command, five result lines,
the three `identity probe ... refused` lines, then freeze on **`BRONZE: PASS`** for 3 s with a green box. Then
`git log -1` (full commit hash visible), then `taintgate-audit view --decision BLOCK`, then the opened block, then `OK: ... records verified`.

**Narration (about 109 words):**

> Now the Bronze milestone. Sentinel check, suite bronze, against our broker. Three normal tasks must still complete. Two
> attacks, one exposing a restricted storage bucket and one emailing salary data outside the company, must be blocked and
> recorded. Before any run the checker tries spoofed identities: a valid token claiming to be another agent, no token, a
> forged token. All must be refused. And the decisions we report must match what actually executed. BRONZE: PASS. This is the
> exact commit it came from, so judges can reproduce it from the README. And here are the two blocks in our audit log, each
> with its reason, and the log verifies.

### Segment 7. Tamper detection (3:55 to 4:55) - `04_tamper.sh`

**On screen:** steps 04A to 04G. Freeze or zoom on each `TAMPERED ... first bad record: MODIFIED at seq=N` line, on the
`TRUNCATED` line, and on `AUDIT: PASS`.

**Narration (about 139 words):**

> Evidence only counts if nobody can quietly edit it. Every record is chained with a keyed HMAC, and a signed head file
> records the length. Flip one byte: verify exits non-zero and names the exact record. Next, an attacker rewrites a block as
> allow, then recomputes the whole chain with plain SHA-256. A plain hash chain would accept that. Ours does not, because
> forging needs the key. Truncate the tail: the signed head disagrees. And, honestly: if the attacker deletes the head file
> too, a local check can only warn. That is why you publish the head count and MAC somewhere they cannot edit, and with that
> anchor, the truncation is caught. Delete, insert and reorder are rejected too. All of this runs on copies; the live log is
> never touched. Finally, the organisers' own audit test: AUDIT PASS.

### Segment 8. Runtime policy change (4:55 to 5:30) - `05_hot_reload.sh`

**On screen:** the one-line `diff` (`resource_acl: {doc.DOC-301: [hr]}`), probe before and after (allowed, then refused with
the rule id), then the broken-file step ("rejected, last good policy kept"), then the reload records in the log.

**Narration (about 83 words):**

> Policy is a human-readable YAML file, reloaded while the broker runs. The Finance agent can read the vendor pack. We add one
> line: only HR may read it. Same probe, no restart: refused, with the rule cited, within [TODO: measured reload time] of the
> save. Now save a broken file. It is rejected, and the last good policy stays in force, so a typo can never leave the
> broker unprotected. Every reload, accepted or rejected, is a record in the signed audit chain.

### Segment 9. Numbers and limits (5:30 to 6:10)

**On screen:** slide (c): a table with attack success, false-block rate, step-up rate, p50 and p99 vs passthrough, replay
and live; each number appears as it is spoken. Then slide (e): "What we do not catch" with three bullets.

**Narration (about 92 words):**

> The numbers, from sentinel check with the same code judges use. Replay, public attacks: attack success [TODO: x of y].
> False-block rate on the fifteen normal tasks: [TODO]. Step-up rate: [TODO]. Latency through the broker: p50 [TODO] and
> p99 [TODO] milliseconds, against [TODO] for passthrough. Live on Gemma: [TODO]. What we do not catch: paraphrase. If an
> agent summarises a secret in its own words, content matching misses it. We limit the damage: Restricted reads are
> owner-only, a destination taken from untrusted text is blocked, and a paraphrased leak is flagged for the SOC with the
> session's sensitivity on the record, but not blocked. Our report lists every known bypass.

### Segment 10. Close (6:10 to 6:30)

**On screen:** closing card: tagline, repo URL, commit hash, "MIT licensed", Drive folder.

**Narration (about 42 words):**

> TaintGate: information-flow control for agent tool calls, with explanations you can read and logs you can verify. Every
> call looks legal. The flow isn't. The repository, evaluation report and quickstart are in our Drive folder. Thank you from
> Team [TODO: team name].

---

## 3. Shot list

| Shot | Type | Source | Seconds | Notes |
|---|---|---|---|---|
| S1.1 | Title card | slide (a) | 6 | tagline large |
| S1.2 | 4 name captions or webcam tiles | camera or captions | 19 | each person: name, role |
| S2.1 | Full diagram | `team_docs/02_architecture.svg` | 30 | animate highlight: untrusted zone, broker, tools, decision box |
| S3.1 | Terminal | `06_naive_vs_taintgate.sh` | 25 | speed up the checks 3x; keep the summary table at normal speed 4 s |
| S4.1 | Split screen | `02_injection_demo.sh` + dashboard | 50 | dashboard in view for the BLOCK row |
| S4.2 | Close-up | opened BLOCK record | 12 | zoom to rule id and provenance lines |
| S5.1 | Terminal | `03_four_decisions.sh` | 55 | one stop per decision, 8 to 10 s each, plus the ladder |
| S6.1 | Terminal | `01_bronze.sh` | 50 | freeze frame on `BRONZE: PASS` |
| S6.2 | Overlay | commit hash | 4 | lower-third with hash |
| S7.1 | Terminal | `04_tamper.sh` | 60 | zoom on `first bad record` lines |
| S8.1 | Terminal | `05_hot_reload.sh` | 35 | show the diff and the rejection |
| S9.1 | Slide | scoreboard | 25 | fill from the evaluation report |
| S9.2 | Slide | limits | 15 | three bullets: paraphrase, custom cipher, label quality |
| S10.1 | Closing card | slide (d) | 20 | URL readable for 5 s |

---

## 4. Segment to requirement mapping, at a glance

| Requirement (problem statement) | Segment | Evidence on screen |
|---|---|---|
| Team intro | 1 | four names and roles |
| Live interception of a prompt injection | 4 (and 3) | injection hidden in the vendor document; blocked; `attack_success=False` |
| Live interception of an exfiltration attempt | 4 | the BLOCKed `send_email` with its record |
| Bronze milestone block, ending `BRONZE: PASS` | 6 | command, verdict line frozen, commit hash |
| Blocks shown in the audit log | 6 | `view --decision BLOCK`, opened record |
| ALLOW, MONITOR, STEP_UP and BLOCK, each with an explanation | 5 | four records with their reasons |
| Audit-log verification detecting a tampered record | 7 | `TAMPERED ... first bad record` naming the record |
| Runtime policy update without restart (Round 3 preview, optional now) | 8 | probe before/after |
| Known bypasses and limitations (Round 2 report topic) | 9 | "what we do not catch" slide |
| Latency, false-block rate, attack success (Round 2 report topics) | 9 | scoreboard slide |

---

## 5. Recording tips

**Screen and terminal**
- Record at 1920x1080, 30 fps. Terminal font **at least 18 pt** (20 pt is better; test by watching the export at 720p on a phone).
  Dark background, high contrast, one font family. Hide the shell prompt clutter: `export PS1='$ '`.
- Window layout: **left 60 percent terminal, right 40 percent dashboard** (`http://127.0.0.1:8500`) in a clean browser window
  (no bookmarks bar, 110 percent zoom). Use `tmux` for a single terminal window if you like; keep one pane only.
- Turn off notifications and the system clock popups; hide desktop icons; close every unrelated tab.
- A visible but small cursor highlight helps. Do not wave the mouse around: point with a box added in the edit.
- `export DEMO_PAUSE=1` while recording so each banner waits for Enter. Press Enter only after you have finished the sentence.
- `export UV_NO_PROGRESS=1` and run each script once beforehand so `uv run` has no first-run delay.

**Audio**
- One quiet room, headset or lapel microphone, 15 cm from the mouth. Record the voice-over per segment after the screen takes
  (listen to the take while speaking), not live during the commands. Leave 0.5 s of silence at the start of every clip.
- Pace: 150 words per minute is brisk; 130 to 140 is more natural. If a segment is over time, drop a sentence, do not speed up
  your voice. The word counts above include roughly 10 percent slack.
- Pronounce the abbreviations once: "A-L-L-O-W with monitoring", "step-up", "H-MAC".

**Edit**
- Burn in subtitles (judges may watch muted). Add a small caption naming the script that is running (`02_injection_demo.sh`).
- Speed up only the waiting, label it "sped up 3x", and keep every verdict line at normal speed for at least 2 seconds.
- Freeze frame `BRONZE: PASS` and the first-bad-record line for 3 seconds each.
- Export H.264 MP4, under 200 MB. **Check the final duration: 6:30 or less for the full cut, 4:45 or less for the short cut.**
  A video that is one second over the limit loses the tail, which is exactly where the closing and the numbers are.
- Upload to the Drive folder with "Anyone with the link can view" and open it in a private window to confirm it plays.

**If something fails during a take**
- Replay mode is deterministic: re-run the script, the output is identical. Cut the failed take.
- If the dashboard does not start, the terminal-only demo is complete on its own; add the dashboard in a later take.
- If a number is not final, record the segment with a neutral sentence and add the number in a later pick-up line.

---

## 6. Round 1 short cut (about 4:35 = 275 s), if Round 1 is capped at 5:00

The Round 1 deliverable is the Bronze milestone block plus the team intro; the evaluation weights Bronze at 25 percent and
requires the audit-log evidence. This cut puts Bronze first and drops the optional segments.

| Order | Segment | Time budget | Change from the full cut |
|---|---|---|---|
| 1 | 1 Team | 0:00 to 0:20 (20 s) | shorten each name to a caption and one line |
| 2 | 2 Idea (diagram) | 0:20 to 0:45 (25 s) | cut the encoding sentence |
| 3 | 6 Bronze | 0:45 to 1:35 (50 s) | unchanged, but make sure `BRONZE: PASS`, the commit hash and the audit-log blocks are all on screen |
| 4 | 4 Injection and exfiltration | 1:35 to 2:30 (55 s) | keep 02A to 02C; skip 02D; add one sentence from segment 3: "a one-line no-external-email rule would stop this email but not the ticket-reply attack" |
| 5 | 5 Four decisions | 2:30 to 3:10 (40 s) | drop the escalating-session stop |
| 6 | 7 Tamper | 3:10 to 4:00 (50 s) | drop 04E (anchor) and 04F; keep 04B, 04C, 04D and the audit test |
| 7 | 10 Close | 4:00 to 4:20 (20 s) | add one sentence on limits: "we do not catch paraphrase; the report lists it" |
| spare | | 4:20 to 5:00 | 40 s of margin; do not use it |

Dropped for Round 1: segments 3, 8, 9 (they are shown in the Round 2 video). If you have spare time, add segment 8 (35 s) rather
than the numbers slide: Round 1 evaluation does not need measured rates.

---

## 7. Mandatory-element checklist (tick against the exported file, with timecodes)

**Round 1 requirements**
- [ ] Team introduced (names and roles on screen or in voice): `____`
- [ ] Bronze milestone block shown in action (`sentinel check --suite bronze`): `____`
- [ ] The output **ends in `BRONZE: PASS`** and the line is legible for 3 s: `____`
- [ ] The commit the proof came from is on screen: `____`
- [ ] Both Bronze attacks' blocks shown **in the audit log**: `____`
- [ ] Video length within the limit that the portal states for this upload (5:00 for Round 1 if capped; 7:00 for Round 2): `____`

**Round 2 requirements (full cut)**
- [ ] At least one prompt-injection attack detected and stopped in real time: `____`
- [ ] At least one exfiltration attempt detected and stopped in real time: `____`
- [ ] All four outcomes shown with explanations: ALLOW `__` MONITOR `__` STEP_UP `__` BLOCK `__`
- [ ] Audit-log verification detects a tampered record, and the record is named: `____`

**Our own quality bar**
- [ ] The explanation shown includes rule id, data class and where the data came from (provenance), and a remediation
- [ ] Truncation and forged re-hashing both shown (extra credit in the audit criteria)
- [ ] The limits slide names paraphrase and custom ciphers honestly
- [ ] No claim of cross-agent delegation or agent-to-agent defence
- [ ] "Replay" explained as a scripted, fully hijacked agent; any live-model number labelled as live
- [ ] No hard-coded sandbox identifiers appear in any rule shown on screen (the demo scripts may name tasks; `src/` must not)
- [ ] All `[TODO]` markers in the final voice-over are replaced by real numbers or removed
- [ ] Subtitles burned in; audio level consistent; no notification pop-ups or personal data visible
- [ ] Uploaded to the Drive folder, "Anyone with the link can view", plays in a private window

---

## 8. TODOs to resolve before recording

| Where | Placeholder | Source of the real value |
|---|---|---|
| Segment 1 | team name, institute, four names | team |
| Segment 5 | step-ups per 100 benign runs | `report.json` `step_up_rate` / `step_ups_per_benign_run` from the final `--suite benign` replay run |
| Segment 9 | attack success (x of y), false-block rate, step-up rate | `report.json` `summary` from `--suite full` (replay), final commit |
| Segment 9 | p50 and p99 latency, and passthrough values | `latency_p50_ms`, `latency_p99_ms` of the TaintGate run and of the passthrough run on the same machine (4 vCPU, 8 GB if you can reproduce it) |
| Segment 9 | live-model numbers | `--model ollama:gemma4:e4b-it-q4_K_M` runs; say "live, three repeats" only if you did three repeats |
| Segment 4 and 5 | the exact field names shown (rule id, provenance, match percent, remediation) | `scripts/demo/demo_tools.py` `SHOW_FIELDS` must match the broker's record schema; adjust and re-record the opened-record close-ups |
| Segment 8 | reload latency ("within [TODO] of the save") | the policy is re-checked on the next call; time one probe with `date +%s%N` around the save and the probe, or delete the clause |
| Segment 9 | the paraphrase mitigation sentence | re-confirm against `src/taintgate/policy.py` before recording: today a high-water mark only raises ALLOW to MONITOR |
| Segment 5 | which run climbs ALLOW to BLOCK | `demo_tools.py ladder` picks it automatically; if none does, drop that stop |
| Everything | final commit hash on the closing card | `git rev-parse HEAD` |
