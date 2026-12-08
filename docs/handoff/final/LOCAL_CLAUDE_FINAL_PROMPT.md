# Prompt for local Claude: ship the optional "final commit" (only if the user decided to do Tier 1)

Paste everything below the line into Claude Code on your own computer.

---

You are helping Team Klaude (TM-3225D448190) ship ONE last commit to the public repo atharv-namdeo/ZeroTrust-AI before the
Techfest Round 1 deadline (8 Dec 2026; confirm the time on techfest.org). Current judged commit: 7683f3a (on `main`, tag
`round1-submission`). Do not move `main` or the tag until every proof step below has passed. Report real output; never claim a
pass you did not see.

The change (FOUR patches, `0001` to `0004`, made in the cloud from 7683f3a (0004 only adds the Security Evaluation Report PDF and its source)):
- code: every recipient is checked exactly as written (`policy.has_foreign_recipient`); look-alike, trailing-dot, port, trailing-text and subdomain recipients are external, and look-alike web hosts are external (`_destination`). The first patch's `_is_internal` change alone did NOT take effect on the real path; the second patch fixes that, with end-to-end tests
- docs: known_bypasses.yaml filled, threat_model.md corrected, README Limitations, 3 internal prep files removed
- rebuilt Technical_Proposal.pdf and Architecture_Diagram.pdf (built in the cloud with the right fonts)

Do NOT rebuild the PDFs or the diagram on this Windows machine (fallback fonts break the diagram). Use the files in the patch.

## Steps
1. `cd ~/Desktop/Dev/ZeroTrust-AI && git fetch origin && git status` (must be clean, on `main` at 7683f3a).
2. `git switch -c release-candidate-2` then `git am --3way 0001-*.patch 0002-*.patch 0003-*.patch 0004-*.patch` in that order (they include binary PDFs). If it
   does not apply cleanly, stop and report; do not hand-edit.
3. `git log -4 --oneline`; the final commit should have the same tree as cloud commit 3ccb79e (`git diff 7683f3a --stat` about 14 files). `git status` must be clean.
4. Run `uv run pytest -q` (expect 653 passed; takes roughly 3 minutes), `uv run ruff check src tests`,
   `bash scripts/grep_hardcoded.sh`. All must pass.
5. Docker Bronze proof on this commit, the same procedure as last time, but run the broker container under the judges' limits
   (4 vCPUs, 8 GB RAM, no GPU, no internet route, 30 s per call: e.g. `docker run --cpus 4 --memory 8g` on an internal-only network) and report that you did: build the image, start the tool server on the host
   (`uv run sentinel tools --host 0.0.0.0`), run the broker container as in README, then
   `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze` must end in `BRONZE: PASS`, and
   `sentinel audit test ... --verify "uv run taintgate-audit verify {log}"` must pass. Run `scripts/bronze_proof.sh` against it
   so the proof names the new commit.
   (The cloud already got `BRONZE: PASS` on 5f3e36e without Docker: 2/2 blocked, 3/3 benign, 3/3 identity probes, 0 mismatches.)
6. Only if step 4 and 5 all pass: `git switch main && git merge --ff-only release-candidate-2`, `git push origin main`,
   move the tag: `git tag -f round1-submission && git push -f origin round1-submission`. If anything failed, leave `main` and
   the tag untouched and report.
7. Re-run the packager (non-strict, then `STRICT=1` with SUPPLEMENTARY_PDF as before). Check that `Public_Code_Repository.txt`
   and MANIFEST name the NEW commit hash, and that the Drive folder holds proof for only that one commit.
8. Drive folder contents (the portal takes ONE public Google Drive link, "Anyone with the link can view"): Technical_Proposal.pdf,
   Architecture_Diagram.pdf and .png, Security_Evaluation_Report.pdf (from docs/submission, built in the cloud: do NOT rebuild on Windows),
   Public_Code_Repository.txt naming the repo URL and the FINAL full SHA + tag, the Bronze proof folder for that one SHA only, MANIFEST,
   and the demo video (or a Demo_Video.txt with its link). Remove stale proofs of other SHAs. The video should be about 5:00 long
   (the portal text says 5 to 7 minutes, the problem statement says 3 to 5 for Round 1 and that anything beyond 5 is not watched).
9. Tell the user the new full SHA, because the video must show `git log -1` at this commit (record after this step).

Hard rules: never commit keys, `.sentinel/`, `audit*/`, `runs/`; no hard-coded sandbox data in `src/taintgate`; do not touch
the sandbox admin API (port 8101) or `.sentinel/admin.secret`.
