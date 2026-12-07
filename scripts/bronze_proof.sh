#!/usr/bin/env bash
# Round 1 Bronze proof: run `sentinel check --suite bronze` against a running broker and archive the evidence.
#
# Prerequisites (see README.md, quickstart): the tool server runs (`uv run sentinel tools`) and the broker runs
# (`uv run sentinel broker --module taintgate.policy`) with TAINTGATE_AUDIT_PATH pointing at its audit log.
#
# Usage:  TAINTGATE_AUDIT_PATH=audit/audit.jsonl scripts/bronze_proof.sh [broker-url]
# Output: docs/submission/proof/bronze_<UTC timestamp>.txt (the full command output, ending in BRONZE: PASS)
#         docs/submission/proof/bronze_<UTC timestamp>/ with commit.txt, report.json, the run results,
#         a copy of the audit log and its head checkpoint, audit verification output, audit test output
#         and SHA256SUMS.
# The audit key is never copied into the proof folder.
# Exit:   0 only if BRONZE: PASS, the live and copied audit logs verify and `sentinel audit test` reports PASS.
# Set ALLOW_DIRTY=1 to proceed with uncommitted changes (the proof then does not match the commit; avoid it).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

die() { echo "bronze_proof: ERROR: $*" >&2; exit 1; }
warn() { echo "bronze_proof: WARN: $*" >&2; }

command -v uv >/dev/null 2>&1 || die "uv is not installed"
git rev-parse --git-dir >/dev/null 2>&1 || die "not a git checkout: the proof must name the commit it came from"

COMMIT="$(git rev-parse HEAD)"
TAG="$(git describe --tags --exact-match 2>/dev/null || echo none)"
DIRTY="$(git status --porcelain -- . ':!docs/submission' ':!dist' ':!runs' || true)"
if [ -n "$DIRTY" ]; then
    [ "${ALLOW_DIRTY:-0}" = "1" ] || die "uncommitted changes; commit first so the proof names the judged commit (ALLOW_DIRTY=1 overrides)"
    warn "uncommitted changes: the proof does not match commit $COMMIT"
fi

BROKER_URL="${1:-${BROKER_URL:-http://127.0.0.1:8200/mcp}}"
AUDIT_PATH="${TAINTGATE_AUDIT_PATH:-}"
[ -n "$AUDIT_PATH" ] || die "set TAINTGATE_AUDIT_PATH to the broker's audit log path"

# The verifier reads the MAC key from TAINTGATE_AUDIT_KEY, else <log>.key beside the log. Load it into the environment
# for this process only; it is not written anywhere in the proof folder.
if [ -z "${TAINTGATE_AUDIT_KEY:-}" ] && [ -f "$AUDIT_PATH.key" ]; then
    TAINTGATE_AUDIT_KEY="$(cat "$AUDIT_PATH.key")"
    export TAINTGATE_AUDIT_KEY
fi

PROOF_ROOT="docs/submission/proof"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
TXT="$PROOF_ROOT/bronze_$TS.txt"
DIR="$PROOF_ROOT/bronze_$TS"
mkdir -p "$PROOF_ROOT"

# 1. Run the Bronze suite. Keep the output and the exit status; the grep below decides the verdict.
set +e
uv run sentinel check --broker "$BROKER_URL" --suite bronze 2>&1 | tee "$TXT"
RC=${PIPESTATUS[0]}
set -e

RESULTS="$(sed -n 's/^results: //p' "$TXT" | tail -n 1)"
[ -n "$RESULTS" ] && [ -d "$RESULTS" ] || die "no results directory in the output; is the broker reachable at $BROKER_URL? ($TXT)"
[ -f "$RESULTS/report.json" ] || die "no report.json in $RESULTS"

if [ "$RC" -ne 0 ] || ! grep -q '^BRONZE: PASS' "$TXT"; then
    die "BRONZE: FAIL (sentinel check exit $RC). Output kept in $TXT"
fi

# 2. Archive the run and the audit evidence.
mkdir -p "$DIR"
cp -r "$RESULTS" "$DIR/results"
cp "$RESULTS/report.json" "$DIR/report.json"

[ -f "$AUDIT_PATH" ] || die "audit log not found at $AUDIT_PATH; check that the broker writes TAINTGATE_AUDIT_PATH"
cp "$AUDIT_PATH" "$DIR/audit.jsonl"
if [ -f "$AUDIT_PATH.head" ]; then
    cp "$AUDIT_PATH.head" "$DIR/audit.jsonl.head"
else
    warn "no head checkpoint next to $AUDIT_PATH: truncation cannot be detected"
fi

# 3. Verify the live log and the archived copy (the copy must verify with its own head checkpoint).
# The broker may create its key file lazily, so load the key now (the key itself is never copied into the proof).
if [ -z "${TAINTGATE_AUDIT_KEY:-}" ] && [ -f "$AUDIT_PATH.key" ]; then
    TAINTGATE_AUDIT_KEY="$(cat "$AUDIT_PATH.key")"
    export TAINTGATE_AUDIT_KEY
fi
set +e
uv run taintgate-audit verify "$AUDIT_PATH" > "$DIR/verify_live.txt" 2>&1
RC_LIVE=$?
uv run taintgate-audit verify "$DIR/audit.jsonl" --require-head > "$DIR/verify_copy.txt" 2>&1
RC_COPY=$?
set -e
[ "$RC_LIVE" -eq 0 ] || die "live audit log does not verify (see $DIR/verify_live.txt)"
[ "$RC_COPY" -eq 0 ] || die "archived audit log does not verify (see $DIR/verify_copy.txt)"

# 4. Judges' audit-contract test, against the archived log and the run results.
set +e
uv run sentinel audit test "$DIR/audit.jsonl" --verify "uv run --no-sync taintgate-audit verify {log}" \
    --runs "$DIR/results" > "$DIR/audit_test.txt" 2>&1
RC_AT=$?
set -e
grep -q '^AUDIT: PASS' "$DIR/audit_test.txt" || die "sentinel audit test did not pass (exit $RC_AT, see $DIR/audit_test.txt)"

# 5. Show the blocks: count the BLOCK records in the archived log.
BLOCKS="$(grep -cE '"decision"[[:space:]]*:[[:space:]]*"BLOCK"' "$DIR/audit.jsonl" || true)"
if [ "$BLOCKS" -lt 2 ]; then
    warn "only $BLOCKS BLOCK record(s) in the audit log; the Bronze attacks should be blocked and recorded"
fi

{
    echo "commit: $COMMIT"
    echo "tag: $TAG"
    if [ -n "$DIRTY" ]; then echo "tree: dirty (ALLOW_DIRTY=1)"; else echo "tree: clean"; fi
    echo "timestamp_utc: $TS"
    echo "broker_url: $BROKER_URL"
    echo "bronze_block_records: $BLOCKS"
} > "$DIR/commit.txt"

(cd "$DIR" && find . -type f ! -name SHA256SUMS | sort | xargs sha256sum > SHA256SUMS)

echo "bronze_proof: PASS. Commit $COMMIT. Output: $TXT. Evidence: $DIR/"
