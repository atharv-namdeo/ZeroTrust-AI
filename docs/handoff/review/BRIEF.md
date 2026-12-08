# Shared brief for independent reviewers (you have no other context)

A student team ("Klaude") is submitting to a university hackathon: Techfest 2026-27 (IIT Bombay x Zscaler),
problem "ZeroTrust AI: Securing the Agentic Enterprise". They built **TaintGate**, an open-source inline MCP
security broker that sits between AI agents and their tools. Their pitch line: "Every call looks legal. The flow isn't."

## What the contest asks (see the files, do not trust this summary)
- /home/user/taintgate/docs/contest/ZeroTrust_AI_Problem_Statement.md (the sandbox problem statement)
- /home/user/taintgate/docs/contest/ZeroTrust_AI_Problem_Summary.md (the brief)
Round 1 deliverables: a technical proposal PDF (max 5 pages), an architecture diagram, a Bronze milestone proof
(the broker blocks 2 attacks and passes 3 normal tasks, with an audit log), a public repo, a 3-5 minute demo video.
The documents disagree on some details (e.g. video length 3-5 vs 5-7 min, what is scored in Round 1). The
problem-statement weights for Round 1 are: Threat Model 30%, Architecture 25%, Bronze 25%, Clarity 20%.

## What was built (the final, frozen commit is 7683f3a on main of /home/user/taintgate)
- Broker: src/taintgate/ (policy.py, flow.py, scan.py, audit.py, explain.py, netcheck.py, policy.yaml).
  Per-agent least-privilege policy, taint/provenance tracking of data classes across calls, untrusted-text origin
  detection, four graded decisions (ALLOW, MONITOR, STEP_UP, BLOCK) each with a rule id and a readable explanation,
  keyed-HMAC tamper-evident audit log with a verifier CLI, hot-reloaded policy, SOC dashboard.
- Submission documents: docs/submission/Technical_Proposal.pdf (read it with `pdftotext -layout`),
  Architecture_Diagram.png/.pdf, threat_model.md, policy_matrix.md, qa_prep.md, one_pager.md, video_script.md,
  known_bypasses.yaml, and the narration script /home/user/handoff/VIDEO_NARRATION_4m50.md.
- README.md at the repo root.

## Ground rules for you
- READ-ONLY. Do not edit, create or delete any file inside /home/user/taintgate. Do not use the network.
  Do not run servers. Reading files and running `pdftotext`, `grep`, `git log`, `git show` is fine.
- The code and the judged commit are FROZEN: any code change forces the team to redo a costly proof. What CAN
  still change before the deadline (tomorrow morning): the video content and narration, the Q&A answers, the
  wording of documents (cheap, but each document change also alters the commit), and what the team says.
- Be concrete: cite file names, line numbers or exact quotes. Prefer 5 sharp findings to 20 vague ones.
- Classify every finding as: FIX-NOW (cheap, before submission), SAY-IT (handle in the video or Q&A), or LATER.
- Keep your final answer under 700 words. Do not pad.
