#!/usr/bin/env bash
# 02_resolve_probe.sh - resolves subdomains with dnsx, then probes for live
# HTTP(S) services with httpx, capturing status/title/tech-stack.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 02: DNS Resolution + HTTP Probing"
require_tools dnsx httpx python3

RAW_DIR="${WORKDIR}/raw"
INPUT="${RAW_DIR}/subdomains_all.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No subdomains found at ${INPUT}. Run module 01 first."
    exit 1
fi

log_info "Resolving with dnsx..."
dnsx -l "$INPUT" -silent -a -resp-only -o "${RAW_DIR}/resolved.txt" 2>/dev/null || true

RESOLVED_COUNT=$(wc -l < "${RAW_DIR}/resolved.txt" 2>/dev/null | tr -d ' ' || echo 0)
log_ok "Resolved hosts: ${RESOLVED_COUNT}"

log_info "Marking resolved hosts in DB..."
# dnsx -resp-only prints "host [ip]" per line at times depending on flags; extract host safely.
awk '{print $1}' "${RAW_DIR}/resolved.txt" > "${RAW_DIR}/resolved_hosts_only.txt" || true
python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" mark-resolved --file "${RAW_DIR}/resolved_hosts_only.txt"

log_info "Probing for live HTTP(S) with httpx (rate-limit ${HTTPX_RATE_LIMIT})..."
httpx -l "$INPUT" \
    -silent \
    -status-code \
    -title \
    -tech-detect \
    -content-length \
    -follow-redirects \
    -rate-limit "$HTTPX_RATE_LIMIT" \
    -threads "$THREADS" \
    -json \
    -o "${RAW_DIR}/httpx.json" 2>/dev/null || true

LIVE_COUNT=$(wc -l < "${RAW_DIR}/httpx.json" 2>/dev/null | tr -d ' ' || echo 0)
log_ok "Live HTTP(S) hosts: ${LIVE_COUNT}"

log_info "Ingesting live hosts into database..."
python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" add-live-hosts --file "${RAW_DIR}/httpx.json"

# Plain list of live URLs for downstream modules (katana, nuclei, etc.)
python3 -c "
import json
with open('${RAW_DIR}/httpx.json') as f, open('${RAW_DIR}/live_urls.txt', 'w') as out:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = obj.get('url')
        if url:
            out.write(url + '\n')
"

log_ok "Module 02 complete. Live URLs: ${RAW_DIR}/live_urls.txt"
