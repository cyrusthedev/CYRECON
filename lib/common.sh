#!/usr/bin/env bash
# common.sh - shared helpers sourced by every module. Not meant to be run directly.

set -uo pipefail

# ---- Colors -----------------------------------------------------------------
C_RESET='\033[0m'
C_RED='\033[0;31m'
C_GREEN='\033[0;32m'
C_YELLOW='\033[0;33m'
C_BLUE='\033[0;34m'
C_BOLD='\033[1m'

log_info()  { echo -e "${C_BLUE}[*]${C_RESET} $*"; }
log_ok()    { echo -e "${C_GREEN}[+]${C_RESET} $*"; }
log_warn()  { echo -e "${C_YELLOW}[!]${C_RESET} $*"; }
log_err()   { echo -e "${C_RED}[-]${C_RESET} $*" >&2; }
log_step()  { echo -e "\n${C_BOLD}==> $*${C_RESET}"; }

# ---- Config loading -----------------------------------------------------------
load_config() {
    local cfg="${1:-config.env}"
    if [[ ! -f "$cfg" ]]; then
        log_err "Config file '$cfg' not found. Copy config.env.example to config.env and edit it."
        exit 1
    fi
    # shellcheck disable=SC1090
    source "$cfg"

    mkdir -p "$WORKDIR" "$WORKDIR/js" "$WORKDIR/screenshots" "$WORKDIR/raw" "$WORKDIR/logs"
}

# ---- Dependency check ---------------------------------------------------------
# Usage: require_tools subfinder httpx nuclei
require_tools() {
    local missing=()
    for t in "$@"; do
        if ! command -v "$t" &>/dev/null; then
            missing+=("$t")
        fi
    done
    if (( ${#missing[@]} > 0 )); then
        log_err "Missing required tools: ${missing[*]}"
        log_err "Run ./install.sh to install them, or install manually."
        exit 1
    fi
}

# ---- Scope enforcement --------------------------------------------------------
# Filters stdin (list of hosts) against SCOPE_FILE / OUT_OF_SCOPE_FILE.
# Wildcards in scope files like *.example.com match any subdomain.
filter_scope() {
    local scope_file="$1"
    local oos_file="$2"

    python3 - "$scope_file" "$oos_file" <<'PYEOF'
import sys, re

def to_regex(pattern):
    pattern = pattern.strip()
    if not pattern:
        return None
    escaped = re.escape(pattern).replace(r'\*', '.*')
    return re.compile(rf'^{escaped}$')

scope_file, oos_file = sys.argv[1], sys.argv[2]

def load(path):
    rules = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                rx = to_regex(line)
                if rx:
                    rules.append(rx)
    except FileNotFoundError:
        pass
    return rules

scope_rules = load(scope_file)
oos_rules = load(oos_file)

for line in sys.stdin:
    host = line.strip()
    if not host:
        continue
    if oos_rules and any(r.match(host) for r in oos_rules):
        continue
    if scope_rules and not any(r.match(host) for r in scope_rules):
        continue
    print(host)
PYEOF
}

# ---- Timestamp helper -----------------------------------------------------
ts() { date +"%Y-%m-%d_%H-%M-%S"; }
