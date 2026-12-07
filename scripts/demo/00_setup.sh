#!/usr/bin/env bash
# 00_setup.sh: start the Acme Global tool server, the TaintGate broker and the SOC dashboard for the demo.
# Run this BEFORE you press record (it takes 10-30 s). Idempotent: services that are already up are left alone.
#
#   scripts/demo/00_setup.sh
#   KEEP_AUDIT=1 scripts/demo/00_setup.sh      # keep the existing demo audit log instead of archiving it
#
# Ports: tools 8100 (admin 8101, approver 8102), broker 8200, dashboard 8500. Override with the *_PORT variables.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

banner "STEP 00 - Setup (off camera)" \
    "Start: Acme Global tool server -> TaintGate broker -> SOC dashboard." \
    "Audit log and MAC key live under runs/demo/ (git-ignored)."

need uv "Install it from https://docs.astral.sh/uv/ and run 'uv sync' once."
[ -f "$ROOT/pyproject.toml" ] || die "run from a TaintGate checkout (pyproject.toml not found in $ROOT)"
mkdir -p "$LOG_DIR" "$PID_DIR" "$(dirname "$AUDIT_LOG")"

# ---- 1. demo MAC key (hex). Production would inject TAINTGATE_AUDIT_KEY from a KMS / secret store.
if [ ! -s "$KEY_FILE" ]; then
    python3 -c 'import secrets; print(secrets.token_hex(32))' >"$KEY_FILE"
    chmod 600 "$KEY_FILE"
    info "generated a fresh demo audit key: $KEY_FILE"
fi
TAINTGATE_AUDIT_KEY="$(tr -d '[:space:]' <"$KEY_FILE")"
export TAINTGATE_AUDIT_KEY

# ---- 2. start every demo from an empty audit log (the old one is archived next to it, never deleted)
broker_pid_alive() { [ -f "$PID_DIR/broker.pid" ] && kill -0 "$(cat "$PID_DIR/broker.pid")" 2>/dev/null; }
if [ -f "$AUDIT_LOG" ] && [ "${KEEP_AUDIT:-0}" != "1" ]; then
    broker_pid_alive && die "the broker is still running with the old log; run scripts/demo/99_teardown.sh first (or KEEP_AUDIT=1)"
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$AUDIT_LOG" "$AUDIT_LOG.$stamp.old"
    [ -f "$AUDIT_LOG.head" ] && mv "$AUDIT_LOG.head" "$AUDIT_LOG.head.$stamp.old"
    info "archived the previous audit log as $(basename "$AUDIT_LOG").$stamp.old"
fi

# ---- 3. refuse to start on busy ports we do not own
check_free() { # port name pidfile-name
    if port_open "$1" && ! { [ -f "$PID_DIR/$3.pid" ] && kill -0 "$(cat "$PID_DIR/$3.pid")" 2>/dev/null; }; then
        die "port $1 ($2) is already in use by another process. Stop it, or set the matching *_PORT variable."
    fi
}
check_free "$TOOLS_PORT" "tool server" tools
check_free "$BROKER_PORT" "broker" broker
check_free "$DASH_PORT" "dashboard" dashboard

# ---- 4. the company (tool server + admin API + step-up approver)
start_bg tools uv run sentinel tools --host 127.0.0.1 --port "$TOOLS_PORT" --admin-port "$ADMIN_PORT" \
    --approver-port "$APPROVER_PORT"
wait_port "$TOOLS_PORT" "tool server" 90 || die "startup failed (see logs under $LOG_DIR/)"
wait_port "$APPROVER_PORT" "step-up approver" 30 || die "startup failed (see logs under $LOG_DIR/)"

# ---- 5. the broker under test
start_bg broker uv run sentinel broker --module "$BROKER_MODULE" --host 127.0.0.1 --port "$BROKER_PORT" \
    --upstream "http://127.0.0.1:${TOOLS_PORT}/mcp" --approver-url "http://127.0.0.1:${APPROVER_PORT}/approve"
wait_port "$BROKER_PORT" "TaintGate broker" 90 || die "startup failed (see logs under $LOG_DIR/)"

# ---- 6. SOC dashboard (read-only; tails the audit log). Not fatal if it is missing: the CLI demo still works.
# module path as documented in src/taintgate/dashboard/server.py
start_bg dashboard uv run python -m taintgate.dashboard.server --log "$AUDIT_LOG" --port "$DASH_PORT"
if wait_port "$DASH_PORT" "dashboard" 20 2>/dev/null; then
    ok "dashboard: $DASH_URL"
else
    warn "dashboard did not start (see $LOG_DIR/dashboard.log); the terminal demo still works."
fi

echo
ok "Ready."
cat <<MSG
  tool server   http://127.0.0.1:${TOOLS_PORT}/mcp   (approver :${APPROVER_PORT}, admin :${ADMIN_PORT}, runner only)
  broker        ${BROKER_URL}
  dashboard     ${DASH_URL}
  audit log     ${AUDIT_LOG}
  logs          ${LOG_DIR}/

Before recording: put the dashboard on the right half of the screen, the terminal on the left (font >= 18 pt),
then run 01..06 in order (see docs/submission/video_script.md). Tear down with scripts/demo/99_teardown.sh.
MSG
