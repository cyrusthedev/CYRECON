#!/usr/bin/env bash
# 03_endpoint_discovery.sh - crawls live hosts for endpoints/URLs using katana
# and gau. If AUTH_COOKIE/AUTH_HEADER is set in config, also runs an
# authenticated crawl and diffs it against the unauthenticated one so you can
# see which endpoints only appear once logged in (BAC/IDOR hunting ground).

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 03: Endpoint / URL Discovery"
require_tools katana python3

RAW_DIR="${WORKDIR}/raw"
INPUT="${RAW_DIR}/live_urls.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No live URLs found at ${INPUT}. Run module 02 first."
    exit 1
fi

log_info "Running katana (unauthenticated crawl)..."
katana -list "$INPUT" -silent -jc -kf all -o "${RAW_DIR}/katana_unauth.txt" 2>/dev/null || true

if command -v gau &>/dev/null; then
    log_info "Running gau (wayback/otx/commoncrawl)..."
    cat "$INPUT" | sed 's#https\?://##' | sort -u | gau --subs > "${RAW_DIR}/gau.txt" 2>/dev/null || true
else
    log_warn "gau not installed, skipping"
    touch "${RAW_DIR}/gau.txt"
fi

cat "${RAW_DIR}/katana_unauth.txt" "${RAW_DIR}/gau.txt" 2>/dev/null | sort -u > "${RAW_DIR}/endpoints_unauth.txt"
UNAUTH_COUNT=$(wc -l < "${RAW_DIR}/endpoints_unauth.txt" | tr -d ' ')
log_ok "Unauthenticated endpoints discovered: ${UNAUTH_COUNT}"

python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" add-endpoints \
    --file "${RAW_DIR}/endpoints_unauth.txt" --source "katana+gau"

if [[ -n "${AUTH_COOKIE}${AUTH_HEADER}" ]]; then
    log_info "Auth session detected in config - running authenticated crawl..."
    KATANA_AUTH_ARGS=()
    [[ -n "$AUTH_COOKIE" ]] && KATANA_AUTH_ARGS+=(-H "Cookie: ${AUTH_COOKIE}")
    [[ -n "$AUTH_HEADER" ]] && KATANA_AUTH_ARGS+=(-H "${AUTH_HEADER}")

    katana -list "$INPUT" -silent -jc -kf all "${KATANA_AUTH_ARGS[@]}" \
        -o "${RAW_DIR}/katana_auth.txt" 2>/dev/null || true

    sort -u "${RAW_DIR}/katana_auth.txt" -o "${RAW_DIR}/katana_auth.txt" 2>/dev/null || true

    comm -23 "${RAW_DIR}/katana_auth.txt" "${RAW_DIR}/endpoints_unauth.txt" \
        > "${RAW_DIR}/endpoints_auth_only.txt" 2>/dev/null || true

    AUTH_ONLY_COUNT=$(wc -l < "${RAW_DIR}/endpoints_auth_only.txt" 2>/dev/null | tr -d ' ' || echo 0)
    log_ok "Endpoints ONLY visible when authenticated: ${AUTH_ONLY_COUNT}"
    log_warn "These are your BAC / IDOR / privilege-escalation priority queue: ${RAW_DIR}/endpoints_auth_only.txt"

    if [[ "$AUTH_ONLY_COUNT" -gt 0 ]]; then
        python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" add-endpoints \
            --file "${RAW_DIR}/endpoints_auth_only.txt" --source "katana_auth" --auth-only
    fi
else
    log_info "No AUTH_COOKIE/AUTH_HEADER set in config.env - skipping authenticated crawl."
    log_info "Set these to unlock auth-diff endpoint discovery (recommended for BAC/IDOR hunting)."
fi

log_ok "Module 03 complete."
