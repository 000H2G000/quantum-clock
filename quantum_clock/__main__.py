"""Command line: check one site, scan a list, or build a report.

    python -m quantum_clock check example.org
    python -m quantum_clock scan sites/example.csv -o results.jsonl
    python -m quantum_clock report results.jsonl -o report.html
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone

from . import __version__
from .cert import certificate_key_type
from .report import build_html, summarize
from .tls import check_host

MIN_DELAY = 1.0


def run_one(host: str, port: int, with_cert: bool, connect_host: str | None = None) -> dict:
    res = check_host(host, port, connect_host=connect_host)
    row = asdict(res)
    row["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    row["tool_version"] = __version__
    if with_cert and res.error is None:
        row["cert_key"], row["cert_error"] = certificate_key_type(host, port, connect_host=connect_host)
    return row


def describe(row: dict) -> str:
    if row.get("error"):
        return f"{row['host']}: could not read handshake ({row['error']})"
    verdict = "post-quantum key exchange" if row["post_quantum"] else "classical key exchange only"
    parts = [f"{row['host']}: {verdict}", f"{row['tls_version']}"]
    if row.get("group"):
        parts.append(f"group {row['group']}")
    if row.get("cert_key"):
        parts.append(f"certificate key {row['cert_key']}")
    return ", ".join(parts)


def cmd_check(args: argparse.Namespace) -> int:
    row = run_one(args.host, args.port, not args.no_cert)
    print(json.dumps(row, indent=2) if args.json else describe(row))
    return 0


def read_sites(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r.get("host") and not r["host"].startswith("#")]
    seen, out = set(), []
    for r in rows:
        key = r["host"].strip().lower()
        if key not in seen:
            seen.add(key)
            r["host"] = key
            out.append(r)
    return out


def cmd_scan(args: argparse.Namespace) -> int:
    delay = max(args.delay, MIN_DELAY)
    sites = read_sites(args.sites)
    print(f"Checking {len(sites)} sites, one at a time, {delay:.0f}s apart. "
          "Each check is one ordinary TLS greeting on port 443.", file=sys.stderr)
    with open(args.output, "a", encoding="utf-8") as out:
        for i, site in enumerate(sites):
            if i:
                time.sleep(delay)
            row = run_one(site["host"], 443, not args.no_cert)
            for key in ("sector", "country", "name"):
                if site.get(key):
                    row[key] = site[key]
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            print(describe(row), file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    with open(args.results, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    summary = summarize(rows)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(build_html(summary, title=args.title, show_hosts=args.show_hosts))
        print(f"Wrote {args.output}", file=sys.stderr)
    else:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="quantum_clock", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check one public website")
    c.add_argument("host")
    c.add_argument("--port", type=int, default=443)
    c.add_argument("--no-cert", action="store_true", help="skip the certificate read")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="check every site in a CSV (host,sector,country,name)")
    s.add_argument("sites")
    s.add_argument("-o", "--output", default="results.jsonl")
    s.add_argument("--delay", type=float, default=3.0, help=f"seconds between sites (minimum {MIN_DELAY:.0f})")
    s.add_argument("--no-cert", action="store_true")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="summarize results by sector")
    r.add_argument("results")
    r.add_argument("-o", "--output", help="write an HTML report here")
    r.add_argument("--title", default="Quantum Clock readiness report")
    r.add_argument("--show-hosts", action="store_true",
                   help="list each site by name (only after institutions were told privately)")
    r.set_defaults(func=cmd_report)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
