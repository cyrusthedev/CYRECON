#!/usr/bin/env bash
# 04_js_monitor.sh - extracts .js URLs from discovered endpoints, downloads
# them, and hands off to diff_js.py for hashing + secret/endpoint grepping.
# Run this on a schedule (see master.sh --schedule note) to catch new JS
# deploys - one of the highest-signal recon events for bug hunting.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 04: JS File Monitoring"
require_tools python3 curl

RAW_DIR="${WORKDIR}/raw"
JS_DIR="${WORKDIR}/js"
mkdir -p "$JS_DIR"

ENDPOINTS_FILE="${RAW_DIR}/endpoints_unauth.txt"
[[ -f "${RAW_DIR}/endpoints_auth_only.txt" ]] && ENDPOINTS_FILE="${RAW_DIR}/endpoints_unauth.txt ${RAW_DIR}/endpoints_auth_only.txt"

log_info "Extracting .js URLs from discovered endpoints..."
cat $ENDPOINTS_FILE 2>/dev/null | grep -Ei '\.js($|\?)' | sort -u > "${RAW_DIR}/js_urls.txt" || true

if command -v subjs &>/dev/null; then
    log_info "Running subjs against live hosts for additional JS discovery..."
    subjs -i "${RAW_DIR}/live_urls.txt" >> "${RAW_DIR}/js_urls.txt" 2>/dev/null || true
    sort -u "${RAW_DIR}/js_urls.txt" -o "${RAW_DIR}/js_urls.txt"
fi

JS_COUNT=$(wc -l < "${RAW_DIR}/js_urls.txt" | tr -d ' ')
log_ok "JS files found: ${JS_COUNT}"

if [[ "$JS_COUNT" -eq 0 ]]; then
    log_warn "No JS files found. Skipping download/diff."
    exit 0
fi

log_info "Downloading JS files..."
> "${RAW_DIR}/js_url_map.txt"
i=0
while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    i=$((i+1))
    fname="${JS_DIR}/$(echo -n "$url" | sha1sum | cut -d' ' -f1).js"
    if curl -s -m 15 -o "$fname" "$url"; then
        echo -e "${url}\t${fname}" >> "${RAW_DIR}/js_url_map.txt"
    fi
    # light throttling to be polite
    (( i % 20 == 0 )) && sleep 1
done < "${RAW_DIR}/js_urls.txt"

log_info "Hashing, diffing against previous run, and grepping for secrets/endpoints..."
python3 "${BASE_DIR}/db/diff_js.py" --db "$DB_FILE" --url-map "${RAW_DIR}/js_url_map.txt"

log_ok "Module 04 complete."
