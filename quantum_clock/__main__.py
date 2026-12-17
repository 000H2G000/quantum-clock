"""Quantum Clock: check how ready public websites are for quantum computers.

    python -m quantum_clock check example.org
    python -m quantum_clock scan sites/example.csv -o results.jsonl
    python -m quantum_clock report results.jsonl -o report.html --lang fr
    python -m quantum_clock report new.jsonl --previous old.jsonl -o report.html
    python -m quantum_clock compare old.jsonl new.jsonl
    python -m quantum_clock letters results.jsonl --lang ar -o letters/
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
from .analysis import enrich
from .cert import certificate_details
from .i18n import LANGS, SNIPPETS, t
from .letters import write_letters
from .report import build_html, compare, summarize, to_csv
from .tls import check_host

MIN_DELAY = 1.0
REPO = "https://github.com/000H2G000/quantum-clock"


def run_one(host: str, port: int, with_cert: bool, connect_host: str | None = None,
            ptr_lookup: bool = True) -> dict:
    res = check_host(host, port, connect_host=connect_host)
    row = asdict(res)
    row["checked_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    row["tool_version"] = __version__
    if with_cert and res.error is None:
        row.update(certificate_details(host, port, connect_host=connect_host))
    return enrich(row, ptr_lookup=ptr_lookup)


def describe(row: dict, lang: str = "en", detail: bool = False) -> str:
    if row.get("error"):
        return f"{row['host']}: [F] {row['error']}"
    parts = [f"{row['host']}: [{row['grade']}] {t(lang, 'grade_' + row['grade'])}",
             row.get("tls_version") or "-"]
    if row.get("group"):
        parts.append(row["group"])
    if row.get("cert_key"):
        parts.append(f"cert {row['cert_key']}{' ' + str(row['cert_key_bits']) if row.get('cert_key_bits') else ''}")
    hosting = t(lang, "host_" + row.get("hosting", "unknown"))
    if row.get("hosting_provider"):
        hosting += f" ({row['hosting_provider']})"
    parts.append(hosting)
    out = ", ".join(parts)
    if detail:
        for i in row.get("issues", []):
            out += f"\n  ! {t(lang, 'issue_' + i)}"
        for n, f in enumerate(row.get("fixes", []), 1):
            out += f"\n  {n}. {t(lang, 'fix_' + f)}"
            if f in SNIPPETS:
                out += "".join(f"\n       {s}" for s in SNIPPETS[f].splitlines())
    return out


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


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


def cmd_check(args: argparse.Namespace) -> int:
    row = run_one(args.host, args.port, not args.no_cert, ptr_lookup=not args.no_ptr)
    print(json.dumps(row, indent=2, ensure_ascii=False) if args.json else describe(row, args.lang, detail=True))
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    delay = max(args.delay, MIN_DELAY)
    sites = read_sites(args.sites)
    print(f"Checking {len(sites)} sites, one at a time, {delay:.0f}s apart. "
          "Each check is one ordinary TLS greeting on port 443.", file=sys.stderr)
    with open(args.output, "a", encoding="utf-8") as out:
        for i, site in enumerate(sites):
            if i:
                time.sleep(delay)
            row = run_one(site["host"], 443, not args.no_cert, ptr_lookup=not args.no_ptr)
            for key in ("sector", "country", "name"):
                if site.get(key):
                    row[key] = site[key]
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
            out.flush()
            print(describe(row), file=sys.stderr)
    return 0


def cmd_report(args: argparse.Namespace) -> int:
    rows = load(args.results)
    summary = summarize(rows)
    change = compare(load(args.previous), rows) if args.previous else None
    if args.csv:
        with open(args.csv, "w", encoding="utf-8", newline="") as f:
            f.write(to_csv(summary))
        print(f"Wrote {args.csv}", file=sys.stderr)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(build_html(summary, title=args.title, show_hosts=args.show_hosts,
                               lang=args.lang, change=change))
        print(f"Wrote {args.output}", file=sys.stderr)
    if not args.output and not args.csv:
        summary = {k: v for k, v in summary.items() if k != "hosts"}
        if change:
            summary["change"] = change
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


def cmd_compare(args: argparse.Namespace) -> int:
    c = compare(load(args.old), load(args.new))
    print(t(args.lang, "delta", delta=c["delta"], old=c["old_pct"], new=c["new_pct"]))
    for ch in c["changes"]:
        print(f"  {ch['host']}: {ch['from'] or '-'} -> {ch['to']} ({t(args.lang, ch['kind'])})")
    return 0


def cmd_letters(args: argparse.Namespace) -> int:
    paths = write_letters(load(args.results), args.output, args.lang, args.sender,
                          args.contact, args.repo, args.publish_after, include_a=args.all)
    print(f"Wrote {len(paths)} letters to {args.output}. Nothing was sent: review each one before you send it.",
          file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="quantum_clock", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="check one public website and show how to fix it")
    c.add_argument("host")
    c.add_argument("--port", type=int, default=443)
    c.add_argument("--no-cert", action="store_true", help="skip the certificate read")
    c.add_argument("--no-ptr", action="store_true", help="skip the reverse-DNS hosting hint")
    c.add_argument("--lang", choices=LANGS, default="en")
    c.add_argument("--json", action="store_true")
    c.set_defaults(func=cmd_check)

    s = sub.add_parser("scan", help="check every site in a CSV (host,sector,country,name)")
    s.add_argument("sites")
    s.add_argument("-o", "--output", default="results.jsonl")
    s.add_argument("--delay", type=float, default=3.0, help=f"seconds between sites (minimum {MIN_DELAY:.0f})")
    s.add_argument("--no-cert", action="store_true")
    s.add_argument("--no-ptr", action="store_true")
    s.set_defaults(func=cmd_scan)

    r = sub.add_parser("report", help="summarize results as HTML, CSV or JSON")
    r.add_argument("results")
    r.add_argument("-o", "--output", help="write an HTML report here")
    r.add_argument("--csv", help="write one row per site to this CSV file")
    r.add_argument("--lang", choices=LANGS, default="en")
    r.add_argument("--title")
    r.add_argument("--previous", help="an older results file, to show change over time")
    r.add_argument("--show-hosts", action="store_true",
                   help="list each site by name (only after institutions were told privately)")
    r.set_defaults(func=cmd_report)

    cp = sub.add_parser("compare", help="show what changed between two scans")
    cp.add_argument("old")
    cp.add_argument("new")
    cp.add_argument("--lang", choices=LANGS, default="en")
    cp.set_defaults(func=cmd_compare)

    lt = sub.add_parser("letters", help="write one private disclosure letter per site (never sends)")
    lt.add_argument("results")
    lt.add_argument("-o", "--output", default="letters")
    lt.add_argument("--lang", choices=LANGS, default="fr")
    lt.add_argument("--sender", default="[your name]")
    lt.add_argument("--contact", default="[your email]")
    lt.add_argument("--repo", default=REPO)
    lt.add_argument("--publish-after", default="[date]", help="date before which nothing site-level is published")
    lt.add_argument("--all", action="store_true", help="also write letters for grade A sites")
    lt.set_defaults(func=cmd_letters)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
