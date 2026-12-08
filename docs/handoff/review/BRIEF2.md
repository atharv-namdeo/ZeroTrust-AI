# Shared brief, round 2 (you have no other context)

A student team ("Klaude") submits to Techfest 2026-27 (IIT Bombay x Zscaler), problem "ZeroTrust AI: Securing the Agentic
Enterprise". They built **TaintGate**, an open-source inline MCP security broker between AI agents and their tools.
Pitch: "Every call looks legal. The flow isn't."

## Contest (read the files; do not trust this summary)
- /home/user/taintgate/docs/contest/ZeroTrust_AI_Problem_Statement.md and ZeroTrust_AI_Problem_Summary.md
- Round 1 deliverables: technical proposal PDF (max 5 pages), architecture diagram, Bronze proof (broker blocks 2 attacks,
  passes 3 normal tasks, audit log), public repo, 3-5 minute demo video.
- Round 1 weights per the problem statement: Threat Model 30, Architecture 25, Bronze 25, Clarity 20.

## The two candidate states (this is the new question)
- **A = commit 7683f3a**: on `main` and tag `round1-submission`, already proven with Bronze PASS in Docker. Frozen.
- **B = commit 9b2e3cb**: branch `final-fixes` (one commit on top of A, NOT on main). The working tree
  /home/user/taintgate is checked out on B. B changes: (1) `policy._is_internal` now treats look-alike/invisible-character
  recipient domains as external; (2) known_bypasses.yaml filled in; (3) threat_model.md rows corrected to match code;
  (4) README Limitations section; (5) three internal prep files removed (qa_prep.md, one_pager.md, video_script.md);
  (6) Technical_Proposal.pdf rebuilt (independent ~1.4% result first, 588-run set labelled tuned, terms defined).
  Cloud result on B: 634 tests pass, ruff clean, `BRONZE: PASS` via scripts/bronze_proof.sh (no Docker). The Docker re-proof
  would be done by the team's local machine (~45 min) before moving main.
- See the difference: `git -C /home/user/taintgate diff 7683f3a 9b2e3cb --stat`. To read an old file: `git show 7683f3a:<path>`.

Other material: README.md, src/taintgate/ (policy.py, flow.py, scan.py, audit.py, explain.py, netcheck.py, policy.yaml),
docs/submission/ (Technical_Proposal.pdf, Architecture_Diagram.png/.pdf, threat_model.md, policy_matrix.md,
known_bypasses.yaml), narration /home/user/handoff/review/VIDEO_NARRATION_v2.md, Q&A /home/user/handoff/review/QA_ANSWERS.md,
earlier review reply /home/user/handoff/review/REPLY_ALL.md.

## Facts established earlier (verified by the lead unless marked)
- The scripted test agent always obeys; no live-model run was completed.
- 0/588 attacked runs landed on a set the team tuned on; an independent 15-benign/22-attack set let about 1.4% through before
  two gaps were fixed.
- Known gaps: paraphrase, base32/rot13/0x-hex encodings (MIME-wrapped base64 DOES decode), split exfiltration, label gaps.
- Deadline: 8 Dec 2026 (today); exact time unconfirmed. The team records the video and submits themselves.

## Ground rules
- READ-ONLY on /home/user/taintgate: do not edit, create or delete files there; no network; no servers. Scratch scripts only
  under /tmp/<yourname>/. `git show`, `grep`, `pdftotext`, running Python on the repo from a scratch dir are fine.
- Be concrete: file names, line numbers, exact quotes, exact inputs/outputs. Separate "reproduced" from "suspected".
- Prefer 5 sharp findings to 20 vague ones. Obey the word limit in your task.
