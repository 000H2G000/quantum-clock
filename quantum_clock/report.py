"""Turn scan results into a sector summary and a simple HTML page."""

from __future__ import annotations

import html
from collections import defaultdict


def _pct(n: int, d: int) -> float:
    return round(100.0 * n / d, 1) if d else 0.0


def summarize(rows: list[dict]) -> dict:
    # Keep the latest result per host.
    latest: dict[str, dict] = {}
    for r in rows:
        prev = latest.get(r["host"])
        if prev is None or r.get("checked_at", "") >= prev.get("checked_at", ""):
            latest[r["host"]] = r

    by_sector: dict[str, list[dict]] = defaultdict(list)
    for r in latest.values():
        by_sector[r.get("sector") or "unsorted"].append(r)

    def stats(items: list[dict]) -> dict:
        reached = [r for r in items if not r.get("error")]
        return {
            "sites": len(items),
            "reached": len(reached),
            "post_quantum_pct": _pct(sum(r["post_quantum"] for r in reached), len(reached)),
            "tls13_pct": _pct(sum(r.get("tls_version") == "TLS 1.3" for r in reached), len(reached)),
            "tls12_or_older_pct": _pct(sum(r.get("tls_version") != "TLS 1.3" for r in reached), len(reached)),
        }

    return {
        "overall": stats(list(latest.values())),
        "sectors": {s: stats(v) for s, v in sorted(by_sector.items())},
        "hosts": sorted(latest.values(), key=lambda r: (r.get("sector") or "", r["host"])),
        "checked_from": min((r.get("checked_at", "") for r in latest.values()), default=""),
        "checked_to": max((r.get("checked_at", "") for r in latest.values()), default=""),
    }


def build_html(summary: dict, title: str, show_hosts: bool = False) -> str:
    e = html.escape
    o = summary["overall"]
    rows = "".join(
        f"<tr><td>{e(s)}</td><td>{v['reached']}/{v['sites']}</td>"
        f"<td>{v['post_quantum_pct']}%</td><td>{v['tls13_pct']}%</td>"
        f"<td>{v['tls12_or_older_pct']}%</td></tr>"
        for s, v in summary["sectors"].items()
    )
    hosts = ""
    if show_hosts:
        hosts = "<h2>Sites</h2><table><tr><th>Site</th><th>Sector</th><th>TLS</th><th>Key exchange</th><th>Certificate key</th></tr>" + "".join(
            f"<tr><td>{e(r['host'])}</td><td>{e(r.get('sector') or '')}</td>"
            f"<td>{e(r.get('tls_version') or '-')}</td>"
            f"<td>{e(r.get('group') or r.get('error') or '-')}</td>"
            f"<td>{e(r.get('cert_key') or '-')}</td></tr>"
            for r in summary["hosts"]
        ) + "</table>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
body{{font-family:system-ui,sans-serif;max-width:860px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
.big{{font-size:3rem;font-weight:700;margin:.2rem 0}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
td,th{{border-bottom:1px solid #ddd;padding:.45rem;text-align:left}}
small{{color:#555}}
</style></head><body>
<h1>{e(title)}</h1>
<p>Share of reachable sites that already use a post-quantum key exchange:</p>
<p class="big">{o['post_quantum_pct']}%</p>
<p><small>{o['reached']} of {o['sites']} sites answered. Checked {e(summary['checked_from'])} to {e(summary['checked_to'])}.
Each site received one ordinary TLS greeting, like a browser visit; nothing else was tested.</small></p>
<h2>By sector</h2>
<table><tr><th>Sector</th><th>Answered</th><th>Post-quantum</th><th>TLS 1.3</th><th>TLS 1.2 or older</th></tr>{rows}</table>
{hosts}
<p><small>Made with Quantum Clock. Method and code are open.</small></p>
</body></html>
"""
