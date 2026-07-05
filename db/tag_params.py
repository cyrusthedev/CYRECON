#!/usr/bin/env python3
"""
tag_params.py - reads discovered params (arjun JSON or plain "url param" lines)
and tags each param with a likely vulnerability class based on naming patterns.

This is a starting heuristic, not gospel. Edit VULN_PATTERNS as you build your
own methodology - e.g. add patterns you've personally seen pay off in Iranian
programs.

Usage:
    python3 tag_params.py --db targets/prog/recon.db --file raw/arjun_output.json
    python3 tag_params.py --db targets/prog/recon.db --lines raw/params.txt
"""
import argparse
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone

VULN_PATTERNS = {
    "open_redirect_ssrf": [
        r"^(url|redirect|next|return|returnurl|return_url|dest|destination|"
        r"continue|target|link|out|to|callback|callback_url|forward|feed|"
        r"webhook|src|source|proxy)$"
    ],
    "idor": [
        r"^(id|uid|user_id|userid|account_id|order_id|invoice_id|doc_id|"
        r"document_id|file_id|record_id|profile_id|customer_id|uuid|"
        r"object_id|item_id|ref|reference)$"
    ],
    "lfi_path_traversal": [
        r"^(file|filename|path|filepath|doc|document|folder|dir|directory|"
        r"load|include|page|template|view|report|download)$"
    ],
    "ssti": [
        r"^(template|tpl|theme|layout|format|render|preview)$"
    ],
    "sqli": [
        r"^(sort|order|orderby|filter|search|query|q|category|cat|"
        r"type|status|field)$"
    ],
    "xxe_ssrf": [
        r"^(xml|data|import|feed_url|rss|wsdl)$"
    ],
    "command_injection": [
        r"^(cmd|command|exec|run|ping|host|ip|domain|dns)$"
    ],
    "xss": [
        r"^(msg|message|comment|note|desc|description|name|title|"
        r"search_term|keyword|q)$"
    ],
}

COMPILED = {
    vclass: [re.compile(p, re.IGNORECASE) for p in patterns]
    for vclass, patterns in VULN_PATTERNS.items()
}


def classify(param_name):
    matches = []
    for vclass, patterns in COMPILED.items():
        for rx in patterns:
            if rx.match(param_name.strip()):
                matches.append(vclass)
                break
    return matches or ["unclassified"]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def load_arjun_json(path):
    """arjun -oJ output: { "https://host/path": ["param1", "param2"], ... }"""
    pairs = []
    with open(path) as f:
        data = json.load(f)
    for url, params in data.items():
        for p in params:
            pairs.append((p, url))
    return pairs


def load_plain_lines(path):
    """Plain text: one 'param url' per line, whitespace separated."""
    pairs = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            param, url = parts
            pairs.append((param, url))
    return pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--file", help="arjun JSON output file")
    ap.add_argument("--lines", help="plain text 'param url' per line")
    ap.add_argument("--print-only", action="store_true", help="don't write to DB, just print tags")
    args = ap.parse_args()

    if not args.file and not args.lines:
        print("[-] Provide --file (arjun JSON) or --lines (plain text)", file=sys.stderr)
        sys.exit(1)

    pairs = load_arjun_json(args.file) if args.file else load_plain_lines(args.lines)

    if args.print_only:
        for param, url in pairs:
            print(f"{param}\t{url}\t{','.join(classify(param))}")
        return

    conn = sqlite3.connect(args.db)
    cur = conn.cursor()
    count = 0
    for param, url in pairs:
        vclasses = ",".join(classify(param))
        cur.execute(
            """INSERT INTO parameters (param, url, vuln_class, first_seen)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(param, url) DO UPDATE SET vuln_class=excluded.vuln_class""",
            (param, url, vclasses, now()),
        )
        count += 1
    conn.commit()
    print(f"[+] Tagged and stored {count} parameters")

    # quick summary
    cur.execute("SELECT vuln_class, COUNT(*) FROM parameters GROUP BY vuln_class ORDER BY 2 DESC")
    print("\n[*] Vuln-class breakdown:")
    for vclass, n in cur.fetchall():
        print(f"    {vclass}: {n}")


if __name__ == "__main__":
    main()
