#!/usr/bin/env bash
# 05_param_discovery.sh - discovers hidden/unlinked parameters with arjun on
# discovered endpoints, then tags each param with a likely vuln class
# (idor, ssrf, lfi, ssti, sqli, xss...) so your manual queue is pre-prioritized.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 05: Parameter Discovery + Tagging"
require_tools python3

RAW_DIR="${WORKDIR}/raw"
INPUT="${RAW_DIR}/endpoints_unauth.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No endpoints found at ${INPUT}. Run module 03 first."
    exit 1
fi

if ! command -v arjun &>/dev/null; then
    log_warn "arjun not installed. Extracting params already present in URLs instead."
    grep -oE '\?[^ ]+' "$INPUT" | tr '&' '\n' | grep '=' | cut -d= -f1 | sed 's/^\?//' | sort -u \
        > "${RAW_DIR}/params_from_urls.txt"
    # build "param url" pairs (best-effort, url-level not param-level precision)
    > "${RAW_DIR}/params_plain.txt"
    while IFS= read -r url; do
        query="${url#*\?}"
        [[ "$query" == "$url" ]] && continue
        IFS='&' read -ra pairs <<< "$query"
        for pair in "${pairs[@]}"; do
            key="${pair%%=*}"
            [[ -n "$key" ]] && echo -e "${key}\t${url}" >> "${RAW_DIR}/params_plain.txt"
        done
    done < "$INPUT"

    python3 "${BASE_DIR}/db/tag_params.py" --db "$DB_FILE" --lines "${RAW_DIR}/params_plain.txt"
else
    log_info "Running arjun against discovered endpoints (this can take a while)..."
    # Sample a reasonable number of endpoints per host to keep runtime sane;
    # remove `head` if you want full coverage on a small scope.
    arjun -i "$INPUT" -oJ "${RAW_DIR}/arjun_output.json" -t "$THREADS" --stable 2>/dev/null || true

    if [[ -s "${RAW_DIR}/arjun_output.json" ]]; then
        python3 "${BASE_DIR}/db/tag_params.py" --db "$DB_FILE" --file "${RAW_DIR}/arjun_output.json"
    else
        log_warn "arjun produced no output."
    fi
fi

log_ok "Module 05 complete. Query high-value params with:"
echo "    python3 ${BASE_DIR}/db/db_helper.py --db ${DB_FILE} query --sql \\"
echo "      \"select param, url, vuln_class from parameters where vuln_class != 'unclassified' limit 50\""
