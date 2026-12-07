#!/usr/bin/env bash
# 04_tamper.sh: tamper-evidence. Works on COPIES of the live audit log in runs/demo/tamper/ (the live log is never
# modified), then runs the organisers' own audit self-test.
#
#   1. verify the intact log                      -> OK
#   2. flip ONE byte of one record                -> TAMPERED, names the record
#   3. rewrite a BLOCK as ALLOW and re-hash the chain with plain SHA-256 (attacker knows the algorithm, not the key)
#   4. truncate the tail                          -> TRUNCATED (the signed head checkpoint disagrees)
#   5. truncate the tail AND delete the head file -> plain verify only WARNS; an externally anchored count/head catches it
#   6. delete / insert / reorder (organisers' `sentinel audit tamper`)
#   7. `sentinel audit test` -> AUDIT: PASS
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_stack
[ -f "$AUDIT_LOG" ] || die "no audit log yet: run 01/02 first"

mkdir -p "$TAMPER_DIR"
rm -f "$TAMPER_DIR"/*
WORK="$TAMPER_DIR/audit.jsonl"
fresh_copy() { # name -> path of a pristine copy of log + head
    local dst="$TAMPER_DIR/$1.jsonl"
    cp "$AUDIT_LOG" "$dst"
    if [ -f "$AUDIT_LOG.head" ]; then cp "$AUDIT_LOG.head" "$dst.head"; fi
    printf '%s' "$dst"
}
verdict() { # expected: 0 or 1; prints PASS/FAIL line for the script's own sanity (and for the recording)
    if [ "$RC" -eq "$1" ]; then
        [ "$1" -eq 0 ] && ok "-> accepted (exit 0)" || ok "-> REJECTED (exit $RC): tampering detected"
    else
        bad "-> unexpected exit code $RC (wanted $1). The verifier is not behaving: fix before recording."
        exit 1
    fi
}

banner "STEP 04A - The intact log verifies" \
    "Every record carries a keyed MAC chained to the one before it, and a signed head file records the length." \
    "Verification needs the key; the broker's agents never see it."
N="$(dt last-seq "$AUDIT_LOG")"
info "the live log has $((N + 1)) records."
try ac verify "$AUDIT_LOG"; verdict 0
pause

banner "STEP 04B - Attacker flips one byte of one record" \
    "A 1-bit edit in the 'reason' of a mid-log record, nothing else touched."
P="$(fresh_copy flip)"
run dt tamper "$AUDIT_LOG" "$P" --mode byte
try ac verify "$P"; verdict 1
pause

banner "STEP 04C - Attacker hides a BLOCK, then re-hashes the whole chain" \
    "Rewrite a BLOCK as ALLOW, then recompute every hash after it with the PUBLIC algorithm (plain SHA-256)." \
    "A plain hash chain would pass this. A keyed MAC does not: without the key the attacker cannot produce valid MACs."
P="$(fresh_copy forge)"
run dt tamper "$AUDIT_LOG" "$P" --mode forge-sha
try ac verify "$P"; verdict 1
pause

banner "STEP 04D - Attacker truncates the tail (deletes the most recent records)" \
    "Deleting the end of a chain leaves a perfectly valid shorter chain. The HMAC'd head file records how long it should be."
P="$(fresh_copy trunc)"
run dt tamper "$AUDIT_LOG" "$P" --mode truncate --drop 3
try ac verify "$P"; verdict 1
pause

banner "STEP 04E - Truncate AND delete the head file: the honest limit" \
    "If the attacker can also delete the head file, a local check only warns. That is why you publish the head" \
    "(count + MAC) somewhere the log writer cannot edit: a ticket, remote syslog, a WORM bucket, a transparency log."
ANCHOR="$(ac head "$AUDIT_LOG")"    # what an operator would have published earlier
info "published anchor: $ANCHOR"
P="$TAMPER_DIR/trunc_nohead.jsonl"
run dt tamper "$AUDIT_LOG" "$P" --mode truncate --drop 3
echo "(head file deleted: it is simply not copied)"
try ac verify "$P"; info "local verify: only a warning, no head to compare with (exit $RC)"
EXP_COUNT="$(printf '%s' "$ANCHOR" | uv run --quiet python -c 'import json,sys; print(json.load(sys.stdin)["count"])')"
EXP_HEAD="$(printf '%s' "$ANCHOR" | uv run --quiet python -c 'import json,sys; print(json.load(sys.stdin)["head_mac"])')"
try ac verify "$P" --expect-count "$EXP_COUNT" --expect-head "$EXP_HEAD"; verdict 1
pause

banner "STEP 04F - Delete, insert, reorder: the organisers' own tamper tool" \
    "'sentinel audit tamper' makes the same edits judges make by hand."
for mode in delete insert reorder; do
    P="$(fresh_copy "$mode")"
    run uv run sentinel audit tamper "$AUDIT_LOG" --mode "$mode" --out "$P"
    try ac verify "$P"; verdict 1
done
pause

banner "STEP 04G - The judges' audit self-test" \
    "Required fields on every record, intact log accepted, modify/delete/insert/reorder rejected, and every tool call" \
    "the runner made has a matching record (same run id, tool and decision)."
RUNS="$(latest_run_dir bronze || latest_run_dir full || true)"
if [ -n "$RUNS" ]; then
    # [TODO verify] if the broker's audit log was archived between that run and now, --runs will report missing records.
    try uv run sentinel audit test "$AUDIT_LOG" --verify "uv run --quiet taintgate-audit verify {log}" --runs "$RUNS"
else
    warn "no sentinel check results found: running the self-test without --runs"
    try uv run sentinel audit test "$AUDIT_LOG" --verify "uv run --quiet taintgate-audit verify {log}"
fi
[ "$RC" -eq 0 ] || { bad "AUDIT self-test did not pass"; exit 1; }
echo
info "Optional: SIEM export for the SOC"
run_sh "uv run --quiet taintgate-audit export \"$AUDIT_LOG\" --format ecs | head -n 1 | cut -c 1-200 || true"
pause
ok "Step 04 done. The live log was never modified: $(ac verify "$AUDIT_LOG" 2>/dev/null | head -n 1 || true)"
