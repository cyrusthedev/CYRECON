# reconsys

A modular recon automation pipeline for bug bounty hunting, built around the
flow: **subdomain enum → resolve/probe → endpoint discovery → JS monitoring →
parameter discovery/tagging → visual triage → vuln signal scan → WAF fingerprint
→ structured SQLite storage.**

Every module writes to one SQLite DB per program, so you end up querying
"show me every host running WordPress with an auth-only endpoint" instead of
grepping scattered text files.

**What this does NOT do**: find vulnerabilities for you. Nuclei hits and
tagged parameters are leads to manually verify in Burp — that judgment layer
is yours, on purpose.

---

## 1. Setup

```bash
git clone <wherever you put this> reconsys   # or just unzip it
cd reconsys
bash install.sh                              # installs subfinder, httpx, katana, nuclei, etc.
source ~/.bashrc                             # pick up Go bin PATH

cp config.env.example config.env
nano config.env                              # set PROGRAM_NAME, ROOT_DOMAIN, etc.

nano scope/in_scope.txt                      # add the program's in-scope assets
nano scope/out_of_scope.txt                  # add explicit exclusions
```

Everything downstream reads from `config.env` and the two scope files. Never
hardcode a target inside a module — if you need to test a new program, copy
`config.env` to `config-<program>.env` and pass it with `--config`.

## 2. Running

```bash
# full passive run
./master.sh

# include active subdomain brute force (only if program scope allows it)
./master.sh --active

# run specific modules only (e.g. re-run JS monitoring on a schedule)
./master.sh --only 04

# quick recon pass without the nuclei scan
./master.sh --skip-vuln-scan
```

Module order and what each one does:

| # | Module | Purpose |
|---|--------|---------|
| 01 | `subdomain_enum.sh` | subfinder + assetfinder + amass + crt.sh, merged, scope-filtered |
| 02 | `resolve_probe.sh` | dnsx resolution, httpx liveness/tech-stack probing |
| 03 | `endpoint_discovery.sh` | katana + gau crawl; authenticated vs unauthenticated diff if `AUTH_COOKIE` is set |
| 04 | `js_monitor.sh` | downloads JS, hashes it, diffs vs last run, greps secrets/endpoints |
| 05 | `param_discovery.sh` | arjun hidden-param discovery + vuln-class tagging |
| 06 | `screenshot.sh` | gowitness screenshots of every live host |
| 07 | `vuln_scan.sh` | nuclei signal scan (medium/high/critical by default) |
| 08 | `waf_fingerprint.sh` | wafw00f per host, stored for later payload-obfuscation decisions |

## 3. Querying results

Everything lands in `targets/<program>/recon.db`. Use the helper directly:

```bash
# every live host, sorted by tech stack
python3 db/db_helper.py --db targets/<program>/recon.db query \
  --sql "select host, status_code, tech_stack from live_hosts order by tech_stack"

# parameters tagged as IDOR candidates
python3 db/db_helper.py --db targets/<program>/recon.db query \
  --sql "select param, url from parameters where vuln_class like '%idor%'"

# endpoints that only show up when authenticated (BAC/IDOR queue)
python3 db/db_helper.py --db targets/<program>/recon.db query \
  --sql "select url from endpoints where auth_only=1"

# new secrets/endpoints found in JS this run
python3 db/db_helper.py --db targets/<program>/recon.db query \
  --sql "select js_url, finding, context from js_findings order by found_at desc limit 30"

# unverified nuclei leads
python3 db/db_helper.py --db targets/<program>/recon.db query \
  --sql "select host, template_id, severity from nuclei_findings"
```

Or just open it directly: `sqlite3 targets/<program>/recon.db`

## 4. Authenticated recon (BAC/IDOR hunting)

Set `AUTH_COOKIE` or `AUTH_HEADER` in `config.env` with a valid logged-in
session. Module 03 will then run a second katana crawl with that session and
diff it against the unauthenticated crawl — any endpoint that *only* appears
authenticated goes into `endpoints_auth_only.txt` and the DB with
`auth_only=1`. This is usually your highest-signal BAC/IDOR target list.

## 5. JS monitoring as a recurring job

New/changed JS files are one of the highest-signal events for finding fresh
bugs (new feature = less tested). Run module 04 on a schedule against the
same program:

```bash
# crontab -e
0 */6 * * * cd /path/to/reconsys && ./master.sh --only 04 >> logs/js_monitor.log 2>&1
```

Anything genuinely new or changed gets re-grepped for secrets and interesting
endpoint patterns automatically, and only new/changed files trigger findings
— unchanged files are skipped so you're not re-reading noise every run.

## 6. Business logic tracking (manual, deliberately)

Vuln scanners never find business logic bugs. Log the flows you find while
browsing manually straight into the DB so they persist across sessions:

```bash
sqlite3 targets/<program>/recon.db \
  "INSERT INTO business_flows (host, flow_name, notes, priority, added_at)
   VALUES ('app.example.com', 'password reset', 'reset token appears in Referer header', 'high', datetime('now'));"
```

## 7. Building your own methodology on top of this

This pipeline is the plumbing. Your methodology is the decision logic you
layer on top of it over time:

- **Log which stage produced each real finding.** After a few engagements
  you'll see whether your hits mostly come from JS secrets, auth-diff
  endpoints, or param tagging — and you can invest more time there.
- **Edit `db/tag_params.py`'s `VULN_PATTERNS`** as you learn naming
  conventions specific to the stacks you keep seeing (e.g. Iranian
  Laravel/WordPress deployments tend to reuse certain param names).
- **Add custom nuclei templates** to `~/nuclei-templates/custom/` for
  patterns you've personally found more than once — point
  `NUCLEI_TEMPLATES_DIR` at a folder that includes them.
- **Re-run diffing weekly**, not just once. Bugs cluster on things that
  changed recently, and this pipeline is built to make diffing a first-class
  operation rather than a one-off snapshot.

## 8. Notes

- `scan_runs` table exists for you to log manual notes per run if you want —
  it's not auto-populated, add inserts wherever fits your workflow.
- All modules are designed to be re-run safely (idempotent inserts via
  `ON CONFLICT` upserts) — running the pipeline twice won't duplicate data,
  it'll just update `last_seen` / diff hashes.
- Respect program scope and rate limits. `filter_scope()` in `lib/common.sh`
  enforces your scope files on every subdomain list before anything else
  touches them — keep those files accurate and up to date.
