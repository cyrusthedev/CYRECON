#!/usr/bin/env bash
# 01_subdomain_enum.sh - passive (and optional active) subdomain enumeration.
# Reads ROOT_DOMAIN from config, writes deduped + scope-filtered list to
# $WORKDIR/raw/subdomains_all.txt and ingests into DB.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 01: Subdomain Enumeration"
require_tools subfinder assetfinder python3

RAW_DIR="${WORKDIR}/raw"
mkdir -p "$RAW_DIR"

ACTIVE_MODE="${2:-passive}"   # pass "active" as 2nd arg to include amass active + brute force

log_info "Running subfinder..."
subfinder -d "$ROOT_DOMAIN" -all -silent -o "${RAW_DIR}/subfinder.txt" || true

log_info "Running assetfinder..."
assetfinder --subs-only "$ROOT_DOMAIN" > "${RAW_DIR}/assetfinder.txt" 2>/dev/null || true

if command -v amass &>/dev/null; then
    log_info "Running amass (passive)..."
    amass enum -passive -d "$ROOT_DOMAIN" -o "${RAW_DIR}/amass_passive.txt" 2>/dev/null || true
else
    log_warn "amass not installed, skipping"
fi

log_info "Pulling crt.sh certificate transparency logs..."
curl -s "https://crt.sh/?q=%25.${ROOT_DOMAIN}&output=json" \
    | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(0)
seen = set()
for entry in data:
    for name in entry.get('name_value', '').split('\n'):
        name = name.strip().lstrip('*.')
        if name and name not in seen:
            seen.add(name)
            print(name)
" > "${RAW_DIR}/crtsh.txt" || true

if [[ "$ACTIVE_MODE" == "active" ]]; then
    log_warn "Active mode requested - running amass active + brute force. Confirm this is within scope's allowed testing types."
    if command -v amass &>/dev/null; then
        amass enum -active -d "$ROOT_DOMAIN" -o "${RAW_DIR}/amass_active.txt" 2>/dev/null || true
    fi
    if command -v puredns &>/dev/null && [[ -f "$SUBDOMAIN_WORDLIST" ]]; then
        log_info "Running puredns brute force..."
        puredns bruteforce "$SUBDOMAIN_WORDLIST" "$ROOT_DOMAIN" -q > "${RAW_DIR}/puredns_brute.txt" 2>/dev/null || true
    fi
fi

log_info "Merging, deduping, and applying scope filter..."
cat "${RAW_DIR}"/*.txt 2>/dev/null \
    | tr 'A-Z' 'a-z' \
    | sort -u \
    | filter_scope "${BASE_DIR}/${SCOPE_FILE}" "${BASE_DIR}/${OUT_OF_SCOPE_FILE}" \
    > "${RAW_DIR}/subdomains_all.txt"

COUNT=$(wc -l < "${RAW_DIR}/subdomains_all.txt" | tr -d ' ')
log_ok "Total in-scope subdomains: ${COUNT}"

log_info "Ingesting into database..."
python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" add-subdomains \
    --file "${RAW_DIR}/subdomains_all.txt" --source "merged"

log_ok "Module 01 complete. Output: ${RAW_DIR}/subdomains_all.txt"
