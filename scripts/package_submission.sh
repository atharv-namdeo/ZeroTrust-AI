#!/usr/bin/env bash
# Assemble the Round 1 Google Drive folder in dist/techfest_submission/ and write MANIFEST.txt with SHA-256 sums.
#
# Source files are read from docs/submission/ (proposal, diagram, evaluation report, supplementary index, proof).
# Anything missing or over its page limit is reported as a WARN line and in MANIFEST.txt; nothing fails silently.
# Set STRICT=1 to make any warning fatal. Set REPO_URL and DEMO_VIDEO_URL to fill the link files.
#
# Usage:  REPO_URL=https://github.com/<org>/taintgate DEMO_VIDEO_URL=<link> scripts/package_submission.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

SUB="docs/submission"
PROOF_ROOT="$SUB/proof"
DIST="dist/techfest_submission"
WARNINGS=()

warn() { WARNINGS+=("$*"); echo "WARN: $*" >&2; }
die() { echo "ERROR: $*" >&2; exit 1; }

git rev-parse --git-dir >/dev/null 2>&1 || die "not a git checkout: the submission must name a commit"
COMMIT="$(git rev-parse HEAD)"
TAG="$(git describe --tags --exact-match 2>/dev/null || echo none)"
REPO_URL="${REPO_URL:-$(git remote get-url origin 2>/dev/null || true)}"

# 0. Refuse to package if the broker contains hard-coded sandbox data (disqualification rule).
scripts/grep_hardcoded.sh >&2 || die "hard-coded sandbox data found; fix it before packaging"

DIRTY="$(git status --porcelain || true)"
[ -z "$DIRTY" ] || warn "working tree has uncommitted changes; the judged commit is $COMMIT only"
[ -n "$REPO_URL" ] || warn "no repository URL: set REPO_URL (the Round 1 repo must be public or readable by the organisers)"

rm -rf "$DIST"
mkdir -p "$DIST"

# Page-limit check for a PDF (pages beyond the limit are not read by the judges).
check_pages() { # file max-pages label
    local pages
    if ! command -v pdfinfo >/dev/null 2>&1; then
        warn "pdfinfo not installed: $3 page count not checked (limit $2)"
        return 0
    fi
    pages="$(pdfinfo "$1" 2>/dev/null | awk '/^Pages:/ {print $2}')"
    if [ -z "$pages" ]; then
        warn "$3: could not read the page count of $1"
    elif [ "$pages" -gt "$2" ]; then
        warn "$3 has $pages pages; the limit is $2 (pages beyond the limit are not read)"
    else
        echo "ok: $3 has $pages page(s) (limit $2)"
    fi
}

# 1. Technical Proposal PDF (max 5 pages, A4, 11 pt+). Font size is not checked here; see the checklist.
if [ -f "$SUB/Technical_Proposal.pdf" ]; then
    cp "$SUB/Technical_Proposal.pdf" "$DIST/Technical_Proposal.pdf"
    check_pages "$DIST/Technical_Proposal.pdf" 5 "Technical_Proposal.pdf"
else
    warn "Technical_Proposal.pdf missing: expected $SUB/Technical_Proposal.pdf"
fi

# 2. Architecture diagram (PDF, PNG or SVG).
ARCH="$(find "$SUB" -maxdepth 1 -name 'Architecture_Diagram.*' \( -name '*.pdf' -o -name '*.png' -o -name '*.svg' \) | sort | head -n 1)"
if [ -n "$ARCH" ]; then
    cp "$ARCH" "$DIST/Architecture_Diagram.${ARCH##*.}"
else
    warn "Architecture diagram missing: expected $SUB/Architecture_Diagram.{pdf,png,svg}"
fi

# 3. Public code repository: URL plus the exact commit (and tag, if one points at it).
{
    echo "Repository URL: ${REPO_URL:-TODO: set REPO_URL}"
    echo "Judged commit (exact SHA): $COMMIT"
    echo "Tag at this commit: $TAG"
    echo "Licence: MIT (see LICENSE in the repository)"
    echo "Reproduce: see the README in the repository at this commit (quickstart and scripts/bronze_proof.sh)."
    VIS="$(gh repo view "$REPO_URL" --json visibility -q .visibility 2>/dev/null || true)"
    if [ "$VIS" = "PUBLIC" ]; then
        echo "Repository visibility: public (checked with gh at packaging time)"
    else
        echo "Repository visibility: TODO confirm public, or private with read access granted to the organisers."
    fi
} > "$DIST/Public_Code_Repository.txt"
grep -q "visibility: public" "$DIST/Public_Code_Repository.txt" || warn "repository visibility not confirmed public (gh repo view failed or not PUBLIC)"
[ -n "$REPO_URL" ] || warn "Public_Code_Repository.txt has no URL"

# The README's exact-commit placeholder, filled in for this submission (the repository file is left as is).
awk -v c="$COMMIT" -v t="$TAG" '
    /<!-- EXACT_COMMIT:BEGIN -->/ { print; print "Exact commit judged for Round 1: `" c "` (tag: " t ")"; skip = 1; next }
    /<!-- EXACT_COMMIT:END -->/ { skip = 0 }
    !skip { print }
' README.md > "$DIST/Code_README_at_commit.md" || warn "could not write Code_README_at_commit.md"

# 4. Bronze milestone proof: the proof folder as produced by scripts/bronze_proof.sh.
if [ -d "$PROOF_ROOT" ] && ls "$PROOF_ROOT"/bronze_*.txt >/dev/null 2>&1; then
    cp -r "$PROOF_ROOT" "$DIST/Bronze_Milestone_Proof"
    LATEST="$(ls "$PROOF_ROOT"/bronze_*.txt | sort | tail -n 1)"
    grep -q '^BRONZE: PASS' "$LATEST" || warn "latest Bronze output ($LATEST) does not end in BRONZE: PASS"
    PROOF_COMMIT="$(sed -n 's/^commit: //p' "$PROOF_ROOT/$(basename "${LATEST%.txt}")/commit.txt" 2>/dev/null || true)"
    [ "$PROOF_COMMIT" = "$COMMIT" ] || warn "Bronze proof was made at ${PROOF_COMMIT:-an unknown commit}, not at $COMMIT: rerun scripts/bronze_proof.sh and commit"
else
    warn "Bronze proof missing: run scripts/bronze_proof.sh (expected $PROOF_ROOT/bronze_*.txt)"
fi

# 5. Demonstration video (3 to 5 minutes for Round 1): a link file, the video itself is uploaded separately.
{
    echo "Demonstration video (Round 1: 3 to 5 minutes; anything longer is not watched)"
    echo "Link: ${DEMO_VIDEO_URL:-TODO: paste the link here}"
    echo "Access: must be viewable by anyone with the link"
} > "$DIST/Demo_Video.txt"
[ -n "${DEMO_VIDEO_URL:-}" ] || warn "DEMO_VIDEO_URL not set: Demo_Video.txt is a placeholder"

# 6. Security evaluation report (Round 2 item, max 5 pages): included when it exists.
if [ -f "$SUB/Security_Evaluation_Report.pdf" ]; then
    cp "$SUB/Security_Evaluation_Report.pdf" "$DIST/Security_Evaluation_Report.pdf"
    check_pages "$DIST/Security_Evaluation_Report.pdf" 5 "Security_Evaluation_Report.pdf"
elif [ "${ROUND:-1}" = "2" ]; then
    warn "Security_Evaluation_Report.pdf not present (required in Round 2)"
else
    echo "note: Security_Evaluation_Report.pdf not included (Round 2 item; set ROUND=2 to require it)" >&2
fi

# 7. Supplementary materials index: the rules require one organised master PDF or Google Doc.
# SUPPLEMENTARY_PDF: a PDF exported from the filled Markdown of a previous (non-strict) packaging run.
if [ -n "${SUPPLEMENTARY_PDF:-}" ] && [ -f "$SUPPLEMENTARY_PDF" ]; then
    cp "$SUPPLEMENTARY_PDF" "$DIST/Supplementary_Materials_Index.pdf"
elif [ -f "$SUB/Supplementary_Materials_Index.pdf" ]; then
    cp "$SUB/Supplementary_Materials_Index.pdf" "$DIST/Supplementary_Materials_Index.pdf"
elif [ -f "$SUB/supplementary_index.md" ]; then
    sed -e "s|<!-- TODO exact SHA, filled from \`git rev-parse HEAD\` at packaging -->|$COMMIT|" \
        -e "s|<!-- TODO SHA -->|$COMMIT|" \
        -e "s|<!-- TODO repository URL -->|${REPO_URL:-TODO repository URL}|" \
        -e "s|<!-- TODO link -->|${DEMO_VIDEO_URL:-TODO link}|" \
        "$SUB/supplementary_index.md" > "$DIST/Supplementary_Materials_Index.md"
    warn "supplementary index is Markdown: export $DIST/Supplementary_Materials_Index.md to PDF and re-run with SUPPLEMENTARY_PDF=<pdf>"
else
    warn "supplementary index missing: expected $SUB/supplementary_index.md"
fi

# Manifest with SHA-256 of every file in the folder (the manifest itself is excluded).
{
    echo "TaintGate submission manifest"
    echo "commit: $COMMIT"
    echo "tag: $TAG"
    echo "built_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "warnings: ${#WARNINGS[@]}"
    for w in ${WARNINGS[@]+"${WARNINGS[@]}"}; do echo "  - $w"; done
    echo
    (cd "$DIST" && find . -type f ! -name MANIFEST.txt | sort | xargs sha256sum)
} > "$DIST/MANIFEST.txt"

echo "Packaged into $DIST/ (${#WARNINGS[@]} warning(s)); see $DIST/MANIFEST.txt"
if [ "${STRICT:-0}" = "1" ] && [ "${#WARNINGS[@]}" -gt 0 ]; then
    die "STRICT=1 and ${#WARNINGS[@]} warning(s)"
fi
