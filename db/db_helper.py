#!/usr/bin/env python3
"""
db_helper.py - single interface for reading/writing the reconsys SQLite DB.

Called from bash modules like:
    python3 db/db_helper.py init
    python3 db/db_helper.py add-subdomains --file raw/subfinder.txt --source subfinder
    python3 db/db_helper.py add-live-hosts --file raw/httpx.json
    python3 db/db_helper.py query --sql "select host from live_hosts where status_code=200"
"""
import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "schema.sql")


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_conn(db_path):
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def cmd_init(args):
    conn = get_conn(args.db)
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())
    conn.commit()
    print(f"[+] Initialized DB at {args.db}")


def cmd_add_subdomains(args):
    conn = get_conn(args.db)
    cur = conn.cursor()
    count = 0
    with open(args.file) as f:
        for line in f:
            host = line.strip()
            if not host:
                continue
            t = now()
            cur.execute(
                """INSERT INTO subdomains (host, source, first_seen, last_seen)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen""",
                (host, args.source, t, t),
            )
            count += 1
    conn.commit()
    print(f"[+] Ingested {count} subdomains from {args.file} (source={args.source})")


def cmd_mark_resolved(args):
    conn = get_conn(args.db)
    cur = conn.cursor()
    count = 0
    with open(args.file) as f:
        for line in f:
            host = line.strip()
            if not host:
                continue
            cur.execute("UPDATE subdomains SET resolved=1 WHERE host=?", (host,))
            count += 1
    conn.commit()
    print(f"[+] Marked {count} subdomains as resolved")


def cmd_add_live_hosts(args):
    """Expects httpx JSONL output (one JSON object per line, -json flag)."""
    conn = get_conn(args.db)
    cur = conn.cursor()
    count = 0
    with open(args.file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = obj.get("input") or obj.get("host") or obj.get("url")
            url = obj.get("url", "")
            status = obj.get("status_code") or obj.get("status-code")
            title = obj.get("title", "")
            tech = ",".join(obj.get("tech", []) or [])
            length = obj.get("content_length") or obj.get("content-length")
            t = now()
            cur.execute(
                """INSERT INTO live_hosts (host, url, status_code, title, tech_stack, content_length, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(host) DO UPDATE SET
                     url=excluded.url, status_code=excluded.status_code,
                     title=excluded.title, tech_stack=excluded.tech_stack,
                     content_length=excluded.content_length, last_seen=excluded.last_seen""",
                (host, url, status, title, tech, length, t, t),
            )
            count += 1
    conn.commit()
    print(f"[+] Ingested {count} live hosts from {args.file}")


def cmd_add_endpoints(args):
    conn = get_conn(args.db)
    cur = conn.cursor()
    count = 0
    with open(args.file) as f:
        for line in f:
            url = line.strip()
            if not url:
                continue
            host = url.split("/")[2] if "//" in url else url
            t = now()
            cur.execute(
                """INSERT INTO endpoints (url, host, source, auth_only, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(url) DO UPDATE SET last_seen=excluded.last_seen""",
                (url, host, args.source, 1 if args.auth_only else 0, t, t),
            )
            count += 1
    conn.commit()
    print(f"[+] Ingested {count} endpoints from {args.file} (source={args.source}, auth_only={args.auth_only})")


def cmd_update_screenshot(args):
    conn = get_conn(args.db)
    conn.execute("UPDATE live_hosts SET screenshot_path=? WHERE host=?", (args.path, args.host))
    conn.commit()


def cmd_update_waf(args):
    conn = get_conn(args.db)
    conn.execute("UPDATE live_hosts SET waf=? WHERE host=?", (args.waf, args.host))
    conn.commit()


def cmd_add_nuclei(args):
    """Expects nuclei JSONL output."""
    conn = get_conn(args.db)
    cur = conn.cursor()
    count = 0
    with open(args.file) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = obj.get("info", {})
            cur.execute(
                """INSERT INTO nuclei_findings (host, template_id, severity, matched_at, description, found_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    obj.get("host", ""),
                    obj.get("template-id", ""),
                    info.get("severity", ""),
                    obj.get("matched-at", ""),
                    info.get("name", ""),
                    now(),
                ),
            )
            count += 1
    conn.commit()
    print(f"[+] Ingested {count} nuclei findings from {args.file}")


def cmd_query(args):
    conn = get_conn(args.db)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(args.sql).fetchall()
    except sqlite3.Error as e:
        print(f"[-] SQL error: {e}", file=sys.stderr)
        sys.exit(1)
    if not rows:
        print("(no rows)")
        return
    cols = rows[0].keys()
    print("\t".join(cols))
    for r in rows:
        print("\t".join(str(r[c]) for c in cols))


def main():
    p = argparse.ArgumentParser(description="reconsys DB helper")
    p.add_argument("--db", required=True, help="path to sqlite db")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init")

    s = sub.add_parser("add-subdomains")
    s.add_argument("--file", required=True)
    s.add_argument("--source", default="unknown")

    s = sub.add_parser("mark-resolved")
    s.add_argument("--file", required=True)

    s = sub.add_parser("add-live-hosts")
    s.add_argument("--file", required=True)

    s = sub.add_parser("add-endpoints")
    s.add_argument("--file", required=True)
    s.add_argument("--source", default="unknown")
    s.add_argument("--auth-only", dest="auth_only", action="store_true")

    s = sub.add_parser("update-screenshot")
    s.add_argument("--host", required=True)
    s.add_argument("--path", required=True)

    s = sub.add_parser("update-waf")
    s.add_argument("--host", required=True)
    s.add_argument("--waf", required=True)

    s = sub.add_parser("add-nuclei")
    s.add_argument("--file", required=True)

    s = sub.add_parser("query")
    s.add_argument("--sql", required=True)

    args = p.parse_args()
    {
        "init": cmd_init,
        "add-subdomains": cmd_add_subdomains,
        "mark-resolved": cmd_mark_resolved,
        "add-live-hosts": cmd_add_live_hosts,
        "add-endpoints": cmd_add_endpoints,
        "update-screenshot": cmd_update_screenshot,
        "update-waf": cmd_update_waf,
        "add-nuclei": cmd_add_nuclei,
        "query": cmd_query,
    }[args.command](args)


if __name__ == "__main__":
    main()
