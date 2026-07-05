#!/usr/bin/env bash
# master.sh - runs the full recon pipeline end to end, in order, against the
# target defined in config.env.
#
# Usage:
#   ./master.sh                       # full run, passive recon only
#   ./master.sh --active              # include active subdomain brute force
#   ./master.sh --only 01,02,03       # run only specific modules
#   ./master.sh --config other.env    # use a different config file
#   ./master.sh --skip-vuln-scan       # skip nuclei (e.g. quick recon-only run)

set -uo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${BASE_DIR}/lib/common.sh"

CONFIG="${BASE_DIR}/config.env"
ACTIVE_MODE="passive"
ONLY_MODULES=""
SKIP_VULN_SCAN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --active) ACTIVE_MODE="active"; shift ;;
        --only) ONLY_MODULES="$2"; shift 2 ;;
        --config) CONFIG="$2"; shift 2 ;;
        --skip-vuln-scan) SKIP_VULN_SCAN=1; shift ;;
        -h|--help)
            grep '^#' "$0" | sed 's/^# //; s/^#//'
            exit 0
            ;;
        *) log_err "Unknown argument: $1"; exit 1 ;;
    esac
done

load_config "$CONFIG"

echo -e "${C_BOLD}"
echo "###############################################################"
echo "#  reconsys - $(date)"
echo "#  Program : ${PROGRAM_NAME}"
echo "#  Domain  : ${ROOT_DOMAIN}"
echo "#  Mode    : ${ACTIVE_MODE}"
echo "#  DB      : ${DB_FILE}"
echo "###############################################################"
echo -e "${C_RESET}"

log_info "Initializing database (safe to re-run, non-destructive)..."
python3 "${BASE_DIR}/db/db_helper.py" --db "$DB_FILE" init

declare -A MODULE_MAP=(
    [01]="modules/01_subdomain_enum.sh $CONFIG $ACTIVE_MODE"
    [02]="modules/02_resolve_probe.sh $CONFIG"
    [03]="modules/03_endpoint_discovery.sh $CONFIG"
    [04]="modules/04_js_monitor.sh $CONFIG"
    [05]="modules/05_param_discovery.sh $CONFIG"
    [06]="modules/06_screenshot.sh $CONFIG"
    [07]="modules/07_vuln_scan.sh $CONFIG"
    [08]="modules/08_waf_fingerprint.sh $CONFIG"
)
ORDER=(01 02 03 04 05 06 07 08)

if [[ -n "$ONLY_MODULES" ]]; then
    IFS=',' read -ra ORDER <<< "$ONLY_MODULES"
fi

START_TIME=$(date +%s)

for mod in "${ORDER[@]}"; do
    if [[ "$mod" == "07" && "$SKIP_VULN_SCAN" -eq 1 ]]; then
        log_warn "Skipping module 07 (nuclei) as requested"
        continue
    fi
    entry="${MODULE_MAP[$mod]:-}"
    if [[ -z "$entry" ]]; then
        log_warn "No module numbered '$mod', skipping"
        continue
    fi
    # shellcheck disable=SC2086
    if ! bash "${BASE_DIR}/"${entry}; then
        log_err "Module ${mod} failed (non-fatal, continuing to next module)"
    fi
done

END_TIME=$(date +%s)
ELAPSED=$((END_TIME - START_TIME))

log_step "Run complete in ${ELAPSED}s"
log_ok "Database: ${DB_FILE}"
log_info "Quick summary queries:"
echo "  Live hosts:      python3 db/db_helper.py --db ${DB_FILE} query --sql \"select host,status_code,tech_stack from live_hosts\""
echo "  Tagged params:   python3 db/db_helper.py --db ${DB_FILE} query --sql \"select param,url,vuln_class from parameters where vuln_class!='unclassified'\""
echo "  Auth-only URLs:  python3 db/db_helper.py --db ${DB_FILE} query --sql \"select url from endpoints where auth_only=1\""
echo "  JS findings:     python3 db/db_helper.py --db ${DB_FILE} query --sql \"select js_url,finding,context from js_findings\""
echo "  Nuclei leads:    python3 db/db_helper.py --db ${DB_FILE} query --sql \"select host,template_id,severity from nuclei_findings\""

if [[ -n "${NOTIFY_WEBHOOK:-}" ]]; then
    curl -s -X POST "$NOTIFY_WEBHOOK" -d "{\"text\":\"reconsys run finished for ${PROGRAM_NAME} in ${ELAPSED}s\"}" >/dev/null 2>&1 || true
fi
