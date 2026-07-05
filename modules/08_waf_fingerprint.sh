#!/usr/bin/env bash
# 08_waf_fingerprint.sh - identifies WAF/CDN in front of each live host so you
# know upfront whether payload-based testing needs obfuscation, and flags it
# in the DB for later reference.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 08: WAF / CDN Fingerprinting"

RAW_DIR="${WORKDIR}/raw"
INPUT="${RAW_DIR}/live_urls.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No live URLs found at ${INPUT}. Run module 02 first."
    exit 1
fi

if ! command -v wafw00f &>/dev/null; then
    log_warn "wafw00f not installed - skipping. Install: pip3 install wafw00f"
    exit 0
fi

log_info "Fingerprinting WAF/CDN per host (this can take a while for large scope)..."
> "${RAW_DIR}/waf_results.txt"
while IFS= read -r url; do
    [[ -z "$url" ]] && continue
    host=$(echo "$url" | sed -E 's#https?://##' | cut -d/ -f1)
    result=$(wafw00f "$url" -a 2>/dev/null | grep -i "is behind" || echo "")
    waf_name="none_detected"
    if [[ -n "$result" ]]; then
        waf_name=$(echo "$result" | sed -E 's/.*is behind (.*) WAF.*/\1/' | head -1)
    fi
    echo -e "${host}\t${waf_name}" >> "${RAW_DIR}/waf_results.txt"
    python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" update-waf --host "$host" --waf "$waf_name"
done < "$INPUT"

log_ok "Module 08 complete. Results: ${RAW_DIR}/waf_results.txt"
