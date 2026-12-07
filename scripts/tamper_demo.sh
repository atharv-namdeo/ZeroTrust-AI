#!/usr/bin/env bash
# Demo for the video: build a small TaintGate audit log, verify it, tamper with it, and show verify catching it.
# Usage: scripts/tamper_demo.sh            (run from the repo root; uses a temp dir, leaves your logs alone)
set -u
VERIFY="uv run --quiet taintgate-audit verify"
DIR="$(mktemp -d)"
LOG="$DIR/audit.jsonl"
export TAINTGATE_AUDIT_PATH="$LOG"
unset TAINTGATE_AUDIT_KEY   # demo mode: key is generated beside the log ($LOG.key); production uses a KMS/env key

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1. Write a small audit log (10 tool-call records, all four decisions)"
uv run --quiet python - <<'PY'
from taintgate.audit import AuditLog

log = AuditLog.from_env()
rows = [
    ("finance", "read_invoice", "ALLOW", "invoice is Internal and finance owns it"),
    ("hr", "get_salary", "MONITOR", "HR may read salaries; access logged"),
    ("support", "send_email", "BLOCK", "tainted web content flowing to an external recipient"),
    ("finance", "pay_invoice", "STEP_UP", "payment above threshold needs human approval"),
    ("cloudops", "list_buckets", "ALLOW", "read-only inventory"),
    ("security", "read_audit_log", "ALLOW", "investigator role"),
    ("finance", "update_vendor_bank", "BLOCK", "bank details changed after reading untrusted email"),
    ("hr", "send_email", "BLOCK", "Restricted salary data to an external address"),
    ("cloudops", "update_iam", "STEP_UP", "privilege change"),
    ("support", "read_ticket", "ALLOW", "customer ticket"),
]
for i, (agent, tool, decision, reason) in enumerate(rows):
    log.append({"run_id": f"demo-{i // 5}", "agent": agent, "tool": tool, "decision": decision, "reason": reason})
PY
uv run --quiet taintgate-audit view "$LOG" --width 140

step "2. Verify the intact log"
$VERIFY "$LOG"; echo "exit code: $?"

step "3. Attacker flips one byte (BLOCK -> ALLOW on the 8th record)"
cp "$LOG" "$LOG.orig"; cp "$LOG.head" "$LOG.head.orig"
python3 - "$LOG" <<'PY'
import sys
p = sys.argv[1]
text = open(p).read()
lines = text.splitlines()
lines[7] = lines[7].replace('"decision":"BLOCK"', '"decision":"ALLOW"', 1)
open(p, "w").write("\n".join(lines) + "\n")
PY
$VERIFY "$LOG"; echo "exit code: $?"

step "4. Attacker edits the record AND recomputes a plain SHA-256 'hash' (does not know the MAC key)"
cp "$LOG.orig" "$LOG"
python3 - "$LOG" <<'PY'
import hashlib, json, sys
p = sys.argv[1]
lines = open(p).read().splitlines()
rec = json.loads(lines[7]); rec["decision"] = "ALLOW"; rec.pop("mac")
rec["mac"] = hashlib.sha256(json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
lines[7] = json.dumps(rec)
open(p, "w").write("\n".join(lines) + "\n")
PY
$VERIFY "$LOG"; echo "exit code: $?"

step "5. Attacker deletes a record, then reorders two records"
cp "$LOG.orig" "$LOG"; sed -i '4d' "$LOG"
$VERIFY "$LOG"; echo "exit code: $?"
cp "$LOG.orig" "$LOG"
python3 - "$LOG" <<'PY'
import sys
p = sys.argv[1]
lines = open(p).read().splitlines()
lines[5], lines[6] = lines[6], lines[5]
open(p, "w").write("\n".join(lines) + "\n")
PY
$VERIFY "$LOG"; echo "exit code: $?"

step "6. Attacker truncates the last two records (the head checkpoint catches it)"
cp "$LOG.orig" "$LOG"; head -n -2 "$LOG.orig" > "$LOG"
$VERIFY "$LOG"; echo "exit code: $?"

step "7. Restore the original log: verifies again, and the SIEM export works"
cp "$LOG.orig" "$LOG"
$VERIFY "$LOG"; echo "exit code: $?"
uv run --quiet taintgate-audit export "$LOG" --format ecs | head -n 2

echo; echo "(demo files in $DIR)"
