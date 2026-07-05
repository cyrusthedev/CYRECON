#!/usr/bin/env bash
# 06_screenshot.sh - screenshots every live host with gowitness so you can
# visually triage hundreds of hosts quickly instead of opening each manually.

set -euo pipefail
BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "${BASE_DIR}/lib/common.sh"
load_config "${1:-${BASE_DIR}/config.env}"

log_step "Module 06: Visual Triage (Screenshots)"

RAW_DIR="${WORKDIR}/raw"
SHOT_DIR="${WORKDIR}/screenshots"
INPUT="${RAW_DIR}/live_urls.txt"

if [[ ! -s "$INPUT" ]]; then
    log_err "No live URLs found at ${INPUT}. Run module 02 first."
    exit 1
fi

if ! command -v gowitness &>/dev/null; then
    log_warn "gowitness not installed - skipping screenshots. Install: go install github.com/sensepost/gowitness@latest"
    exit 0
fi

log_info "Running gowitness against live hosts..."
gowitness file -f "$INPUT" -P "$SHOT_DIR" --no-http 2>/dev/null || \
    gowitness scan file -f "$INPUT" --screenshot-path "$SHOT_DIR" 2>/dev/null || \
    log_warn "gowitness invocation failed - check your installed version's CLI syntax (v2 changed subcommands)."

log_info "Linking screenshots back to hosts in DB..."
python3 - "$SHOT_DIR" "$DB_FILE" <<'PYEOF'
import os, sys, sqlite3, glob

shot_dir, db_path = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db_path)
cur = conn.cursor()

for path in glob.glob(os.path.join(shot_dir, "*.png")):
    fname = os.path.basename(path)
    # gowitness typically names files after a sanitized URL; do a loose match
    cur.execute("SELECT host FROM live_hosts")
    for (host,) in cur.fetchall():
        if host and host.replace(".", "_").replace(":", "_") in fname:
            cur.execute("UPDATE live_hosts SET screenshot_path=? WHERE host=?", (path, host))
            break
conn.commit()
print("[+] Linked available screenshots to DB records")
PYEOF

log_ok "Module 06 complete. Screenshots in ${SHOT_DIR}"
