#!/usr/bin/env bash
# 99_teardown.sh: stop everything 00_setup.sh (and 06) started. The audit log, results and evidence are kept.
#
#   scripts/demo/99_teardown.sh            stop the services
#   scripts/demo/99_teardown.sh --clean    also delete runs/demo (audit log, MAC key, tamper copies, outputs)
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

CLEAN=0
case "${1:-}" in
    "") ;;
    --clean) CLEAN=1 ;;
    -h|--help) sed -n '2,6p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) die "unknown argument '$1' (use --clean or nothing)" ;;
esac

banner "STEP 99 - Teardown" "Stopping the dashboard, baseline brokers, TaintGate broker and tool server."
for name in dashboard naive_passthrough naive_deny_email broker tools; do
    stop_bg "$name"
done

# Belt and braces: report (do not kill) anything still holding our ports.
for p in "$TOOLS_PORT" "$ADMIN_PORT" "$APPROVER_PORT" "$BROKER_PORT" "$NAIVE_PORT" "${NAIVE2_PORT:-8202}" "$DASH_PORT"; do
    port_open "$p" && warn "port $p is still open (not started by these scripts, or slow to exit)"
done

# Make sure the demo policy edit of 05_hot_reload.sh did not survive an interrupted run.
if [ -f "$DEMO_DIR/policy.yaml.orig" ] && [ -f "$POLICY_FILE" ] && ! cmp -s "$DEMO_DIR/policy.yaml.orig" "$POLICY_FILE"; then
    warn "policy file differs from the copy saved by 05_hot_reload.sh: restoring it"
    cp -p "$DEMO_DIR/policy.yaml.orig" "$POLICY_FILE"
fi

if [ "$CLEAN" -eq 1 ]; then
    rm -rf "$DEMO_DIR"
    info "removed $DEMO_DIR"
else
    info "kept $DEMO_DIR (audit log, outputs). Use --clean to delete it."
fi
ok "Done."
