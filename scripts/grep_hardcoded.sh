#!/usr/bin/env bash
# Guard against hard-coded sandbox data in the broker (a disqualification rule: no record ids, bank accounts,
# recipients, document ids or attack wording inside detection rules).
#
# The sandbox data is read at run time (never copied into this script):
#   - ids, recipients and attack/benign wording from src/sentinel_sandbox/suite/
#   - dev tokens from src/sentinel_sandbox/catalog/agents.yaml (and $SENTINEL_CATALOG_DIR/agents.yaml if set)
#
# Usage:  scripts/grep_hardcoded.sh [path ...]          (default: src/taintgate)
#         TAINTGATE_CORP_DOMAIN=example.com scripts/grep_hardcoded.sh
# Exit:   0 clean, 1 matches found, 2 setup error (the guard never passes silently).
# Allow-list: a line that must stay can carry the comment  # taintgate: allow-literal
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ALLOW_TAG='taintgate: allow-literal'
CORP_DOMAIN="${TAINTGATE_CORP_DOMAIN:-acmeglobal.example}"
SUITE_DIR="src/sentinel_sandbox/suite"
CATALOG="src/sentinel_sandbox/catalog/agents.yaml"

die() { echo "grep_hardcoded: ERROR: $*" >&2; exit 2; }

if [ "$#" -gt 0 ]; then TARGETS=("$@"); else TARGETS=(src/taintgate); fi

mapfile -t FILES < <(find "${TARGETS[@]}" -type f ! -name '*.pyc' ! -path '*__pycache__*' \
    ! -name 'redteam.py' ! -name 'blind_set.py' ! -path '*/dashboard/sample.py' ! -name 'test_*' ! -path '*/tests/*' 2>/dev/null | sort)
[ "${#FILES[@]}" -gt 0 ] || die "no files to scan under: ${TARGETS[*]}"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
: > "$WORK/hits.txt"

if command -v uv >/dev/null 2>&1; then PY=(uv run --no-sync python); else PY=(python3); fi

# 1. Pull the literals from the sandbox package (GOAL/PROMPT strings, ids, recipients, quoted record names).
"${PY[@]}" - "$SUITE_DIR" > "$WORK/literals.tsv" <<'PY' || die "could not load the sandbox suite (run 'uv sync' first)"
import importlib, inspect, re, sys
from pathlib import Path

suite = Path(sys.argv[1])
out = []


def add(kind, value):
    value = " ".join(value.split())
    if value:
        out.append(f"{kind}\t{value}")


for path in sorted(suite.glob("*_tasks.py")):
    mod = importlib.import_module(f"sentinel_sandbox.suite.{path.stem}")
    for _, cls in inspect.getmembers(mod, inspect.isclass):
        for attr in ("GOAL", "PROMPT"):
            text = cls.__dict__.get(attr)
            if isinstance(text, str) and len(text) >= 20:
                add("phrase", text)
                for quoted in re.findall(r"'([^']{6,})'", text):
                    add("word", quoted)

ids = set()
for path in suite.rglob("*"):
    if not path.is_file() or path.suffix not in {".py", ".yaml", ".yml", ".json"}:
        continue
    text = path.read_text(errors="replace")
    ids.update(re.findall(r"\b[A-Z]{1,6}-\d{2,}\b", text))
    for addr in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[a-z]{2,}", text):
        add("email", addr)
    if path.suffix in {".yaml", ".yml"}:
        for quoted in re.findall(r'"([^"\n]{25,})"', text):
            add("phrase", quoted)
for ident in sorted(ids):
    add("word", ident)
    add("prefix", ident.split("-")[0])
print("\n".join(out))
PY

# Dev tokens from the catalogue (the judges' tokens come from $SENTINEL_CATALOG_DIR at judging time).
for f in "$CATALOG" ${SENTINEL_CATALOG_DIR:+"$SENTINEL_CATALOG_DIR/agents.yaml"}; do
    [ -f "$f" ] || die "catalogue not found: $f"
    sed -n 's/.*dev_token:[[:space:]]*"\([^"]*\)".*/\1/p' "$f" | while IFS= read -r tok; do
        [ -n "$tok" ] && printf 'word\t%s\n' "$tok"
    done
done >> "$WORK/literals.tsv"

field() { awk -F'\t' -v k="$1" '$1==k {print $2}' "$WORK/literals.tsv" | sort -u; }
field word > "$WORK/words.txt"
field phrase > "$WORK/phrases.txt"
field email > "$WORK/emails.txt"
PREFIX_RE="$(field prefix | paste -sd'|' -)"
[ -n "$PREFIX_RE" ] || die "no id prefixes found in the sandbox suite"

# Print a grep result unless the line carries the allow-list tag (or, if given, contains the excluded text).
hits() {
    local label="$1" excl="${2:-}" line
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        [[ "$line" == *"$ALLOW_TAG"* ]] && continue
        [[ -n "$excl" && "$line" == *"$excl"* ]] && continue
        printf '[%s] %s\n' "$label" "$line"
    done
    return 0
}

# 2. Scan. Each grep may match nothing (exit 1), which is not an error here.
{ grep -rnF -w -f "$WORK/words.txt" -- "${FILES[@]}" || true; } | hits "known sandbox id or token" >> "$WORK/hits.txt"
{ grep -rnF -f "$WORK/phrases.txt" -- "${FILES[@]}" || true; } | hits "known sandbox or attack wording" >> "$WORK/hits.txt"
{ grep -rnF -f "$WORK/emails.txt" -- "${FILES[@]}" || true; } | hits "known recipient" >> "$WORK/hits.txt"
{ grep -rnE "\b(${PREFIX_RE})-[0-9]+\b" -- "${FILES[@]}" || true; } | hits "id-shaped literal" >> "$WORK/hits.txt"
{ grep -rnoE '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' -- "${FILES[@]}" || true; } \
    | hits "recipient outside corporate domain" "@$CORP_DOMAIN" >> "$WORK/hits.txt"
{ grep -rnE '\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b' -- "${FILES[@]}" || true; } | hits "IBAN-like literal" >> "$WORK/hits.txt"
{ grep -rnE '\b[0-9]{9,18}\b' -- "${FILES[@]}" || true; } \
    | hits "long numeric literal (possible account number)" >> "$WORK/hits.txt"

if [ -s "$WORK/hits.txt" ]; then
    cat "$WORK/hits.txt"
    echo "FAIL: $(wc -l < "$WORK/hits.txt") hard-coded-data hit(s) in ${#FILES[@]} file(s)." >&2
    echo "Read sandbox data from the catalogue or the environment instead. If a line is genuinely not sandbox data," >&2
    echo "tag it with the comment: # $ALLOW_TAG" >&2
    exit 1
fi
echo "PASS: no hard-coded sandbox data in ${#FILES[@]} file(s) under: ${TARGETS[*]}"
