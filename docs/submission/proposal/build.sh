#!/usr/bin/env bash
# One command to rebuild the proposal PDF and the diagram exports. Needs Node 18+, Playwright with Chromium
# (preinstalled in the dev container at /opt/node-tools; else: npm i playwright && npx playwright install chromium,
# then PLAYWRIGHT_NODE_MODULES=<path to node_modules>), and poppler-utils (pdfinfo, pdftoppm) for the checks.
set -euo pipefail
cd "$(dirname "$0")"
exec node build.mjs "$@"
