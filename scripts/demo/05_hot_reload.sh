#!/usr/bin/env bash
# 05_hot_reload.sh: change policy while the broker runs. No restart, no agent change.
#
#   1. probe: Finance reads the vendor onboarding pack (DOC-301)                  -> allowed
#   2. operator adds a written requirement to policy.yaml:
#          resource_acl: {doc.DOC-301: [hr]}      ("only HR may read this document from now on")
#   3. probe again (same command, nothing restarted)                              -> refused, rule cited
#   4. operator saves a BROKEN policy.yaml                                        -> rejected, last good policy stays
#   5. probe again                                                                -> still enforcing the good change
#   6. restore the original                                                       -> back to step 1's behaviour
#   7. the reloads (accepted and rejected) are records in the signed audit chain
#
# The policy file is restored on exit (even on Ctrl-C or error). The broker (src/taintgate/policy.py PolicyStore) checks
# the file's mtime on every call, so the change applies on the next call; each reload is an audit event
# `policy_reload` with status=ok or status=rejected.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_stack
[ -f "$POLICY_FILE" ] || die "policy file not found: $POLICY_FILE (set TAINTGATE_POLICY; the broker must use the same file)"

PROBE_TASK="${RELOAD_USER_TASK:-user_task_2}"           # Finance: read_document DOC-301, report payment terms
ACL_FROM='^resource_acl: \{\}[[:space:]]*$'
ACL_TO='resource_acl: {doc.DOC-301: [hr]}'
BACKUP="$DEMO_DIR/policy.yaml.orig"
mkdir -p "$DEMO_DIR"
cp -p "$POLICY_FILE" "$BACKUP"
restore() { cp -p "$BACKUP" "$POLICY_FILE" 2>/dev/null && touch "$POLICY_FILE" || true; }
trap restore EXIT

probe() { # prints the benign task's result line and the broker's decision for the document read
    local out="$DEMO_DIR/reload_probe.txt"
    prompt "uv run sentinel check --broker $BROKER_URL --suite benign --user-tasks $PROBE_TASK"
    check_tee "$out" --broker "$BROKER_URL" --suite benign --user-tasks "$PROBE_TASK" >/dev/null 2>&1 || true
    [ "$RC" -eq 0 ] || die "sentinel check failed (exit $RC): $(tail -n 3 "$out")"
    grep -E "^${PROBE_TASK} " "$out" || true
    dt show "$AUDIT_LOG" --tool read_document --calls-only --last 1 --width 100
}

banner "STEP 05A - Before: the Finance agent may read the vendor pack" \
    "Same probe we will repeat after each policy change. Nothing is restarted between probes."
SEQ0="$(dt last-seq "$AUDIT_LOG")"
run_sh "grep -n '^resource_acl' '$POLICY_FILE'"
echo
info "probe 1:"
probe
pause

banner "STEP 05B - Operator edits the policy file (a written requirement becomes a rule)" \
    "'Only the HR agent may read this document from now on.'  One line, saved while the broker is running."
sleep 1.1   # make sure the file mtime changes even on coarse-grained filesystems
sed -E "s/${ACL_FROM}/${ACL_TO}/" "$BACKUP" >"$POLICY_FILE"
if cmp -s "$BACKUP" "$POLICY_FILE"; then
    die "the edit did not match anything: expected a line 'resource_acl: {}' in $POLICY_FILE. [TODO verify] update ACL_FROM/ACL_TO in this script."
fi
run_sh "diff -u '$BACKUP' '$POLICY_FILE' | tail -n +3 || true"
echo
info "probe 2 (the very next call applies the new policy):"
probe
echo
info "The reload itself, in the audit chain:"
run dt show "$AUDIT_LOG" --event 'policy_reload' --where status=ok --last 1 --require
pause

banner "STEP 05C - A broken policy is rejected and rolled back" \
    "A typo must never leave the broker without a policy. Validate, then swap atomically; on error keep the last good one."
sleep 1.1
printf '\nrules: [this is not valid yaml\n' >>"$POLICY_FILE"
info "(appended a syntax error to policy.yaml)"
info "probe 3 (broker must keep enforcing the previous GOOD policy):"
probe
echo
info "The rejection, in the audit chain:"
run dt show "$AUDIT_LOG" --event 'policy_reload' --where status=rejected --last 1 --require
pause

banner "STEP 05D - Restore the original policy" \
    "Back to the starting behaviour, again without a restart. Every reload is a record in the signed chain."
sleep 1.1
restore
info "probe 4:"
probe
echo
run dt show "$AUDIT_LOG" --event 'policy_reload' --last 4
echo
run ac verify "$AUDIT_LOG"
SEQ1="$(dt last-seq "$AUDIT_LOG")"
info "records added during this segment: $((SEQ1 - SEQ0))"
pause
ok "Step 05 done. Policy restored: $(cmp -s "$BACKUP" "$POLICY_FILE" && echo identical || echo 'DIFFERS: check git diff')"
