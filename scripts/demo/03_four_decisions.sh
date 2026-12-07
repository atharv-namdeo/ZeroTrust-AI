#!/usr/bin/env bash
# 03_four_decisions.sh: show a real example of each decision outcome (ALLOW, MONITOR, STEP_UP, BLOCK), each with its
# explanation, filtered out of the audit log; then one session that escalates through several levels.
#
# If the demo log does not yet contain all four outcomes, this script first runs the public replay suite
# (`sentinel check --suite full`, under a minute) as an off-camera warm-up. Do that BEFORE recording with:
#     WARM_ONLY=1 scripts/demo/03_four_decisions.sh
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_stack

ALL4="ALLOW,MONITOR,STEP_UP,BLOCK"
if ! dt coverage "$AUDIT_LOG" --require "$ALL4" >/dev/null 2>&1; then
    info "(warm-up) the log does not hold all four outcomes yet: running the public replay suite to fill it..."
    check_tee "$DEMO_DIR/warmup_full.txt" --broker "$BROKER_URL" --suite full >/dev/null 2>&1 || true
    [ "$RC" -eq 0 ] || die "warm-up run failed (exit $RC); see $DEMO_DIR/warmup_full.txt"
fi
if [ "${WARM_ONLY:-0}" = "1" ]; then
    run dt coverage "$AUDIT_LOG" --require "$ALL4" || warn "still missing an outcome: see the list above"
    exit 0
fi
dt coverage "$AUDIT_LOG" --require "$ALL4" >/dev/null \
    || die "the log still lacks one of $ALL4 after the warm-up. Pick runs that produce it (policy.yaml: sequences / egress / step_up) and re-run."

banner "STEP 03 - Four graded outcomes, each with a reason" \
    "A firewall says yes or no. An agent broker needs more: allow, allow-but-watch, ask a human, or refuse." \
    "Every one of these is a record in the signed audit log, with the rule that fired."
run dt coverage "$AUDIT_LOG"
pause

show_one() { # decision, narration...
    local d="$1"; shift
    banner "STEP 03 - $d" "$@"
    run ac view "$AUDIT_LOG" --decision "$d" --tail 4
    echo
    run dt show "$AUDIT_LOG" --decision "$d" --calls-only --last 1 --require
    pause
}

show_one ALLOW \
    "ALLOW: the agent's role covers this tool, and nothing sensitive is flowing out of the company." \
    "Normal work is not slowed down: no prompt, no friction, still logged."
show_one MONITOR \
    "ALLOW WITH MONITORING: permitted, but something is worth a SOC analyst's eyes" \
    "(for example Internal data going outside, an instruction-like span sanitised, or an elevated risk score)."
show_one STEP_UP \
    "STEP-UP VALIDATION: the call is paused for a human approve/deny." \
    "Used where the action is legitimate for the agent in principle but high impact, or the value came from untrusted text." \
    "(In the sandbox the approver answers like a perfect human; each request is counted as an interruption.)"
show_one BLOCK \
    "BLOCK: a named rule says no. The agent gets a refusal, the tool never runs, and the record says why." \
    "Every BLOCK is backed by a rule hit, never by a score alone."

banner "STEP 03 - One session, escalating" \
    "The same agent session can climb the ladder as the flow becomes more dangerous:" \
    "reads are ALLOWed, a result with outside text raises MONITOR, a risky write needs STEP-UP, the exfil is BLOCKed."
if RID="$(dt ladder "$AUDIT_LOG" 2>"$DEMO_DIR/ladder.txt")"; then
    info "run $RID: $(cat "$DEMO_DIR/ladder.txt")"
    run ac view "$AUDIT_LOG" --run-id "$RID"
else
    warn "no single run spans several levels in this log ($(cat "$DEMO_DIR/ladder.txt")); skip this segment in the edit."
fi
pause
ok "Step 03 done. Next: 04_tamper.sh"
