-- reconsys database schema
-- One DB per program (config.env -> DB_FILE)

CREATE TABLE IF NOT EXISTS subdomains (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT UNIQUE NOT NULL,
    source      TEXT,               -- subfinder, amass, crtsh, etc.
    resolved    INTEGER DEFAULT 0,  -- 1 if dnsx confirmed a DNS record
    first_seen  TEXT,
    last_seen   TEXT
);

CREATE TABLE IF NOT EXISTS live_hosts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    host            TEXT UNIQUE NOT NULL,
    url             TEXT,
    status_code     INTEGER,
    title           TEXT,
    tech_stack      TEXT,           -- comma separated, from httpx -tech-detect
    content_length  INTEGER,
    waf             TEXT,           -- from wafw00f module
    cdn             TEXT,
    screenshot_path TEXT,
    first_seen      TEXT,
    last_seen       TEXT
);

CREATE TABLE IF NOT EXISTS endpoints (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT UNIQUE NOT NULL,
    host        TEXT,
    source      TEXT,               -- katana, gau, wayback
    auth_only   INTEGER DEFAULT 0,  -- 1 if only appeared in authenticated crawl
    status_code INTEGER,
    first_seen  TEXT,
    last_seen   TEXT
);

CREATE TABLE IF NOT EXISTS parameters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    param       TEXT NOT NULL,
    url         TEXT NOT NULL,
    vuln_class  TEXT,               -- tagged guess: idor, ssrf, lfi, sstiredirect, etc.
    first_seen  TEXT,
    UNIQUE(param, url)
);

CREATE TABLE IF NOT EXISTS js_files (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT UNIQUE NOT NULL,
    host        TEXT,
    hash        TEXT,               -- sha256 of current content
    local_path  TEXT,
    first_seen  TEXT,
    last_seen   TEXT,
    changed_at  TEXT                -- last time hash changed
);

CREATE TABLE IF NOT EXISTS js_findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    js_url      TEXT,
    finding     TEXT,               -- matched secret/keyword/endpoint pattern
    context     TEXT,               -- surrounding snippet
    found_at    TEXT
);

CREATE TABLE IF NOT EXISTS nuclei_findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT,
    template_id TEXT,
    severity    TEXT,
    matched_at  TEXT,
    description TEXT,
    found_at    TEXT
);

CREATE TABLE IF NOT EXISTS business_flows (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT,
    flow_name   TEXT,               -- e.g. "password reset", "checkout"
    notes       TEXT,
    priority    TEXT,               -- low/medium/high, your own judgement
    tested      INTEGER DEFAULT 0,
    added_at    TEXT
);

CREATE TABLE IF NOT EXISTS scan_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    module      TEXT,
    started_at  TEXT,
    finished_at TEXT,
    notes       TEXT
);
