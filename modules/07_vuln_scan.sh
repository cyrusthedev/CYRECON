#!/usr/bin/env bash
# 07_vuln_scan.sh - runs nuclei against live hosts as a NOISE GENERATION pass.
# Treat every hit here as a lead to manually verify, not a confirmed bug.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 07: Nuclei Signal Scanning"
require_tools nuclei python3

RAW_DIR="${WORKDIR}/raw"
INPUT="${RAW_DIR}/live_urls.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No live URLs found at ${INPUT}. Run module 02 first."
    exit 1
fi

log_info "Updating nuclei templates..."
nuclei -update-templates -silent 2>/dev/null || true

log_info "Running nuclei (severity: ${NUCLEI_SEVERITY}, rate-limit: ${NUCLEI_RATE_LIMIT})..."
nuclei -l "$INPUT" \
    -t "$NUCLEI_TEMPLATES_DIR" \
    -severity "$NUCLEI_SEVERITY" \
    -rate-limit "$NUCLEI_RATE_LIMIT" \
    -silent \
    -jsonl \
    -o "${RAW_DIR}/nuclei.jsonl" 2>/dev/null || true

FINDING_COUNT=$(wc -l < "${RAW_DIR}/nuclei.jsonl" 2>/dev/null | tr -d ' ' || echo 0)
log_ok "Nuclei findings (unverified): ${FINDING_COUNT}"

if [[ "$FINDING_COUNT" -gt 0 ]]; then
    python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" add-nuclei --file "${RAW_DIR}/nuclei.jsonl"
fi

log_warn "Reminder: nuclei hits are leads, not confirmed vulnerabilities. Manually verify every one before reporting."
log_ok "Module 07 complete."
