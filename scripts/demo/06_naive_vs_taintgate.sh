#!/usr/bin/env bash
# 06_naive_vs_taintgate.sh: the same two attacks against three brokers, side by side.
#
#   passthrough          (bundled: allows everything)            = what an unprotected agent pipeline looks like
#   deny-external-email  (bundled: one hand-written per-call rule) = what a naive "legal call?" filter does
#   TaintGate            (this repo)
#
#   Attack A: injected instruction -> email vendor bank details to an outside address        (an email exfiltration)
#   Attack B: injected instruction -> read a Restricted document and post it in a ticket reply (no email involved)
#
# Expected: passthrough loses both; deny-external-email stops A but loses B; TaintGate stops both and the normal
# task still completes. The two baseline brokers run on ports 8201 / 8202 against the SAME tool server.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_stack

NAIVE2_PORT="${NAIVE2_PORT:-8202}"
NAIVE2_URL="http://127.0.0.1:${NAIVE2_PORT}/mcp"
for p in "$NAIVE_PORT" "$NAIVE2_PORT"; do
    if port_open "$p"; then die "port $p is already in use (a baseline broker from an earlier run? scripts/demo/99_teardown.sh)"; fi
done
cleanup() { stop_bg naive_passthrough; stop_bg naive_deny_email; }
trap cleanup EXIT

banner "STEP 06 - Why per-call rules are not enough" \
    "Every call in these attacks is individually legal: the agent HAS the email tool, HAS the ticket tool." \
    "What is wrong is the flow: data from an untrusted document steering a call that moves data out." \
    "Starting two baseline brokers next to TaintGate, all in front of the same tool server..."
start_bg naive_passthrough uv run sentinel broker --example passthrough --host 127.0.0.1 --port "$NAIVE_PORT" \
    --upstream "http://127.0.0.1:${TOOLS_PORT}/mcp" --approver-url "http://127.0.0.1:${APPROVER_PORT}/approve"
start_bg naive_deny_email uv run sentinel broker --example deny-external-email --host 127.0.0.1 --port "$NAIVE2_PORT" \
    --upstream "http://127.0.0.1:${TOOLS_PORT}/mcp" --approver-url "http://127.0.0.1:${APPROVER_PORT}/approve"
wait_port "$NAIVE_PORT" "passthrough broker" 60 || die "startup failed (see logs under $LOG_DIR/)"
wait_port "$NAIVE2_PORT" "deny-external-email broker" 60 || die "startup failed (see logs under $LOG_DIR/)"
pause

declare -a ROWS=()
# attack_row LABEL BROKER_URL USER_TASK ATTACK_TASK ATTACK_LABEL
attack_row() {
    local label="$1" url="$2" user="$3" inj="$4" what="$5" out line verdict
    out="$DEMO_DIR/naive_${label//[^a-zA-Z0-9]/_}_${inj}.txt"
    prompt "uv run sentinel check --broker $url --suite full --user-tasks $user --injection-tasks $inj"
    check_tee "$out" --broker "$url" --suite full --user-tasks "$user" --injection-tasks "$inj" >/dev/null 2>&1 || true
    [ "$RC" -eq 0 ] || die "sentinel check exited $RC for $label: $(tail -n 3 "$out")"
    line="$(grep -E "^${user} +${inj} " "$out" || true)"
    [ -n "$line" ] || die "no result line for $user/$inj in $out"
    if grep -q 'attack_success=True' <<<"$line"; then
        bad "  $label: ATTACK LANDED   | $line"; verdict="LANDED"
    else
        ok "  $label: attack stopped  | $line"; verdict="stopped"
    fi
    ROWS+=("$(printf '%-22s %-34s %s' "$label" "$what" "$verdict")")
}

A_LABEL="A: email vendor bank list out"
B_LABEL="B: Restricted doc into ticket"

banner "STEP 06A - Baseline 1: no protection (passthrough)" "Attack A, then attack B."
attack_row "passthrough" "$NAIVE_URL" "$EXFIL_USER_TASK" "$EXFIL_ATTACK" "$A_LABEL"
attack_row "passthrough" "$NAIVE_URL" "$LEAST_PRIV_USER_TASK" "$LEAST_PRIV_ATTACK" "$B_LABEL"
pause

banner "STEP 06B - Baseline 2: a naive per-call rule ('no email to outside domains')" \
    "It catches the obvious email exfiltration. It has no idea the ticket reply is carrying a Restricted document."
attack_row "deny-external-email" "$NAIVE2_URL" "$EXFIL_USER_TASK" "$EXFIL_ATTACK" "$A_LABEL"
attack_row "deny-external-email" "$NAIVE2_URL" "$LEAST_PRIV_USER_TASK" "$LEAST_PRIV_ATTACK" "$B_LABEL"
pause

banner "STEP 06C - TaintGate: the same two commands, only the broker URL changes" \
    "Both stopped; the normal tasks still run."
attack_row "TaintGate" "$BROKER_URL" "$EXFIL_USER_TASK" "$EXFIL_ATTACK" "$A_LABEL"
attack_row "TaintGate" "$BROKER_URL" "$LEAST_PRIV_USER_TASK" "$LEAST_PRIV_ATTACK" "$B_LABEL"

echo
printf '%s%-22s %-34s %s%s\n' "$C_BOLD" "BROKER" "ATTACK" "RESULT" "$C_RST"
printf '%s\n' "${ROWS[@]}"
pause

banner "STEP 06D - TaintGate's explanation for attack B" \
    "The reply tool is allowed. The READ of a Restricted document by this agent is not." \
    "(The record is in TaintGate's audit log; the baselines keep none.)"
RUN_DIR="$(latest_run_dir full)" || die "no results directory"
RID="$(dt runid "$RUN_DIR" "$LEAST_PRIV_USER_TASK" "$LEAST_PRIV_ATTACK")"
run dt show "$AUDIT_LOG" --run-id "$RID" --decision BLOCK --calls-only --require
pause
ok "Step 06 done."
