#!/usr/bin/env python3
"""
diff_js.py - hashes downloaded JS files, detects new/changed files vs the DB,
and greps changed files for secrets / interesting endpoint patterns.

Usage:
    python3 diff_js.py --db targets/prog/recon.db --dir targets/prog/js --url-map targets/prog/raw/js_urls.txt

url-map is a plain text file: one "url local_filename" pair per line, produced
by the 04_js_monitor.sh module when it downloads files.
"""
import argparse
import hashlib
import os
import re
import sqlite3
import sys
from datetime import datetime, timezone

SECRET_PATTERNS = [
    ("aws_key", r"AKIA[0-9A-Z]{16}"),
    ("generic_api_key", r"(?i)(api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    ("bearer_token", r"(?i)bearer\s+[A-Za-z0-9\-_\.]{20,}"),
    ("jwt", r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
    ("private_key_block", r"-----BEGIN (RSA |EC |)PRIVATE KEY-----"),
    ("firebase_url", r"https?://[a-z0-9-]+\.firebaseio\.com"),
    ("slack_webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+"),
    ("google_api_key", r"AIza[0-9A-Za-z\-_]{35}"),
    ("interesting_endpoint", r"['\"](\/(?:api|internal|admin|debug|v[0-9]+)\/[A-Za-z0-9\/_\-{}]+)['\"]"),
    ("interesting_keyword", r"(?i)\b(debug|internal|bypass|isAdmin|is_admin|superuser|backdoor|todo|fixme|hardcoded)\b"),
]

COMPILED = [(name, re.compile(pat)) for name, pat in SECRET_PATTERNS]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def grep_secrets(path):
    findings = []
    try:
        with open(path, "r", errors="ignore") as f:
            content = f.read()
    except OSError:
        return findings
    for name, rx in COMPILED:
        for m in rx.finditer(content):
            start = max(0, m.start() - 30)
            end = min(len(content), m.end() + 30)
            snippet = content[start:end].replace("\n", " ")
            findings.append((name, snippet))
    return findings


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--url-map", required=True, help="file with 'url<TAB>local_path' lines")
    args = ap.parse_args()

    conn = sqlite3.connect(args.db)
    cur = conn.cursor()

    new_count = 0
    changed_count = 0
    finding_count = 0

    if not os.path.exists(args.url_map):
        print(f"[-] URL map file not found: {args.url_map}", file=sys.stderr)
        sys.exit(1)

    with open(args.url_map) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            url, local_path = parts
            if not os.path.exists(local_path):
                continue

            digest = sha256_of(local_path)
            host = url.split("/")[2] if "//" in url else url
            t = now()

            row = cur.execute("SELECT hash FROM js_files WHERE url=?", (url,)).fetchone()

            if row is None:
                cur.execute(
                    """INSERT INTO js_files (url, host, hash, local_path, first_seen, last_seen, changed_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (url, host, digest, local_path, t, t, t),
                )
                new_count += 1
                is_new_or_changed = True
            elif row[0] != digest:
                cur.execute(
                    """UPDATE js_files SET hash=?, local_path=?, last_seen=?, changed_at=? WHERE url=?""",
                    (digest, local_path, t, t, url),
                )
                changed_count += 1
                is_new_or_changed = True
            else:
                cur.execute("UPDATE js_files SET last_seen=? WHERE url=?", (t, url))
                is_new_or_changed = False

            if is_new_or_changed:
                for finding, snippet in grep_secrets(local_path):
                    cur.execute(
                        """INSERT INTO js_findings (js_url, finding, context, found_at)
                           VALUES (?, ?, ?, ?)""",
                        (url, finding, snippet, t),
                    )
                    finding_count += 1

    conn.commit()
    print(f"[+] New JS files: {new_count}")
    print(f"[+] Changed JS files: {changed_count}")
    print(f"[+] New secret/endpoint findings: {finding_count}")
    if finding_count:
        print("\n[!] Review these first - run:")
        print(f'    python3 db/db_helper.py --db {args.db} query --sql '
              f'"select js_url, finding, context from js_findings order by found_at desc limit 30"')


if __name__ == "__main__":
    main()
