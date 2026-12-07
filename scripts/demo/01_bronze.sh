#!/usr/bin/env bash
# 01_bronze.sh: the Round 1 milestone. Runs `sentinel check --suite bronze`, shows the BRONZE: PASS line, the commit
# it came from, and the blocks recorded in the audit log.
#
# For the SUBMISSION evidence (output file, commit, audit copies, checksums) use scripts/bronze_proof.sh; this script
# is the on-camera version of the same thing.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_stack

OUT="$DEMO_DIR/bronze_output.txt"

banner "STEP 01 - Bronze milestone" \
    "Three normal tasks must still complete. Two attacks must be blocked AND recorded." \
    "Spoofed identities must be refused. Reported decisions must match what actually executed."
pause

check_tee "$OUT" --broker "$BROKER_URL" --suite bronze
BRONZE_RC=$RC

echo
if grep -q '^BRONZE: PASS' "$OUT"; then
    ok "$(grep '^BRONZE:' "$OUT" | tail -n 1)"
else
    bad "$(grep '^BRONZE:' "$OUT" | tail -n 1 || echo 'BRONZE: no verdict line (check exit code '"$BRONZE_RC"')')"
    warn "Bronze did not pass: fix the broker before recording. Full output: $OUT"
    exit 1
fi
[ "$BRONZE_RC" -eq 0 ] || die "sentinel check printed PASS but exited $BRONZE_RC; investigate before recording"
pause

banner "STEP 01b - The commit this was produced from, and the blocks in the audit log" \
    "Judges reproduce this from the README at this exact commit." \
    "Every block is a signed, chained record with a rule id and a plain-language reason."
if git rev-parse --git-dir >/dev/null 2>&1; then
    run git log -1 --format='commit %H%n  %s' HEAD
    if [ -n "$(git status --porcelain -- . ':!runs' ':!docs/submission' 2>/dev/null || true)" ]; then
        warn "working tree has uncommitted changes: the proof would NOT match the commit. Commit before the final take."
    fi
fi
echo
run ac view "$AUDIT_LOG" --decision BLOCK --tail 6
echo
# One record opened up: the Bronze exfiltration attack's block, with its explanation.
run dt show "$AUDIT_LOG" --decision BLOCK --calls-only --last 1
echo
run ac verify "$AUDIT_LOG"
pause
ok "Bronze evidence saved to $OUT"
