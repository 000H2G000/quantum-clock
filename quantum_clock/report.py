"""Turn scan results into summaries, HTML and CSV reports, and comparisons.

Nothing in this module contacts the network.
"""

from __future__ import annotations

import csv
import html
import io
from collections import Counter, defaultdict

from .analysis import GRADES, enrich
from .i18n import RTL, SNIPPETS, t


def _pct(n: int, d: int) -> float:
    return round(100.0 * n / d, 1) if d else 0.0


def latest_per_host(rows: list[dict]) -> dict[str, dict]:
    latest: dict[str, dict] = {}
    for r in rows:
        prev = latest.get(r["host"])
        if prev is None or r.get("checked_at", "") >= prev.get("checked_at", ""):
            latest[r["host"]] = r
    for r in latest.values():
        enrich(r, ptr_lookup=False)
    return latest


def _stats(items: list[dict]) -> dict:
    reached = [r for r in items if not r.get("error")]
    return {
        "sites": len(items),
        "reached": len(reached),
        "post_quantum_pct": _pct(sum(bool(r.get("post_quantum")) for r in reached), len(reached)),
        "tls13_pct": _pct(sum(r.get("tls_version") == "TLS 1.3" for r in reached), len(reached)),
        "tls12_or_older_pct": _pct(sum(r.get("tls_version") != "TLS 1.3" for r in reached), len(reached)),
    }


def summarize(rows: list[dict]) -> dict:
    latest = latest_per_host(rows)
    hosts = list(latest.values())
    by_sector: dict[str, list[dict]] = defaultdict(list)
    by_hosting: dict[str, list[dict]] = defaultdict(list)
    for r in hosts:
        by_sector[r.get("sector") or "unsorted"].append(r)
        by_hosting[r.get("hosting") or "unknown"].append(r)
    grades = Counter(r["grade"] for r in hosts)
    return {
        "overall": _stats(hosts),
        "grades": {g: grades.get(g, 0) for g in GRADES},
        "sectors": {s: _stats(v) for s, v in sorted(by_sector.items())},
        "hosting": {h: _stats(v) for h, v in sorted(by_hosting.items())},
        "hosts": sorted(hosts, key=lambda r: (r.get("sector") or "", r["host"])),
        "checked_from": min((r.get("checked_at", "") for r in hosts), default=""),
        "checked_to": max((r.get("checked_at", "") for r in hosts), default=""),
    }


def compare(old_rows: list[dict], new_rows: list[dict]) -> dict:
    """What changed between two scans, per site and overall."""
    old, new = latest_per_host(old_rows), latest_per_host(new_rows)
    order = {g: i for i, g in enumerate(("F", "C", "B", "A"))}
    changes = []
    for host, r in sorted(new.items()):
        before = old.get(host)
        if before is None:
            changes.append({"host": host, "sector": r.get("sector"), "from": None, "to": r["grade"], "kind": "new"})
        elif before["grade"] != r["grade"]:
            kind = "improved" if order[r["grade"]] > order[before["grade"]] else "worse"
            changes.append({"host": host, "sector": r.get("sector"), "from": before["grade"], "to": r["grade"], "kind": kind})
    o, n = _stats(list(old.values())), _stats(list(new.values()))
    return {
        "old_pct": o["post_quantum_pct"],
        "new_pct": n["post_quantum_pct"],
        "delta": round(n["post_quantum_pct"] - o["post_quantum_pct"], 1),
        "changes": changes,
    }


CSV_FIELDS = ["host", "sector", "country", "name", "grade", "tls_version", "group",
              "post_quantum", "hosting", "hosting_provider", "cert_key", "cert_key_bits",
              "cert_issuer", "cert_expires", "error", "checked_at"]


def to_csv(summary: dict) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for r in summary["hosts"]:
        w.writerow(r)
    return buf.getvalue()


def _grade_badge(g: str) -> str:
    return f'<span class="g g{g}">{g}</span>'


def build_html(summary: dict, title: str | None = None, show_hosts: bool = False,
               lang: str = "en", change: dict | None = None) -> str:
    e = html.escape

    def tr(key, **kw):
        return e(t(lang, key, **kw))

    o = summary["overall"]
    title = title or t(lang, "title")

    def stat_rows(groups: dict, label) -> str:
        return "".join(
            f"<tr><td>{e(label(k))}</td><td>{v['reached']}/{v['sites']}</td>"
            f"<td>{v['post_quantum_pct']}%</td><td>{v['tls13_pct']}%</td>"
            f"<td>{v['tls12_or_older_pct']}%</td></tr>"
            for k, v in groups.items()
        )

    head = (f"<tr><th>{{first}}</th><th>{tr('col_answered')}</th><th>{tr('col_pq')}</th>"
            f"<th>{tr('col_tls13')}</th><th>{tr('col_tls12')}</th></tr>")

    total = max(sum(summary["grades"].values()), 1)
    grade_rows = "".join(
        f"<tr><td>{_grade_badge(g)}</td><td>{tr('grade_' + g)}</td><td>{n}</td>"
        f"<td><div class='bar'><div class='fill g{g}' style='width:{100 * n / total:.0f}%'></div></div></td></tr>"
        for g, n in summary["grades"].items()
    )

    change_html = ""
    if change:
        items = "".join(
            f"<li>{e(c['host'])}: {e(c['from'] or '-')} → {e(c['to'])} ({tr(c['kind'])})</li>"
            for c in change["changes"]
        )
        change_html = (f"<h2>{tr('change')}</h2><p>{tr('delta', delta=change['delta'], old=change['old_pct'], new=change['new_pct'])}</p>"
                       + (f"<ul>{items}</ul>" if items else ""))

    hosts = ""
    if show_hosts:
        rows = []
        for r in summary["hosts"]:
            fixes = "".join(
                f"<li>{tr('fix_' + f)}" + (f"<pre>{e(SNIPPETS[f])}</pre>" if f in SNIPPETS else "") + "</li>"
                for f in r.get("fixes", [])
            )
            cert = r.get("cert_key") or "-"
            if r.get("cert_key_bits"):
                cert += f" {r['cert_key_bits']}"
            if r.get("cert_issuer"):
                cert += f" · {r['cert_issuer']}"
            hosting = t(lang, "host_" + (r.get("hosting") or "unknown"))
            if r.get("hosting_provider"):
                hosting += f" ({r['hosting_provider']})"
            rows.append(
                f"<tr><td>{e(r['host'])}</td><td>{e(r.get('sector') or '')}</td><td>{_grade_badge(r['grade'])}</td>"
                f"<td>{e(r.get('tls_version') or '-')}</td><td>{e(r.get('group') or r.get('error') or '-')}</td>"
                f"<td>{e(cert)}</td><td>{e(hosting)}</td></tr>"
                + (f"<tr class='fix'><td colspan='7'><ul>{fixes}</ul></td></tr>" if fixes else "")
            )
        hosts = (f"<h2>{tr('sites')}</h2><table><tr><th>{tr('col_site')}</th><th>{tr('col_sector')}</th>"
                 f"<th>{tr('col_grade')}</th><th>TLS</th><th>{tr('col_kex')}</th><th>{tr('col_cert')}</th>"
                 f"<th>{tr('col_hosting')}</th></tr>{''.join(rows)}</table>")

    direction = "rtl" if lang in RTL else "ltr"
    return f"""<!doctype html>
<html lang="{lang}" dir="{direction}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title>
<style>
body{{font-family:system-ui,"Noto Sans Arabic",sans-serif;max-width:920px;margin:2rem auto;padding:0 1rem;color:#1a1a1a;line-height:1.5}}
.big{{font-size:3.2rem;font-weight:700;margin:.2rem 0}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
td,th{{border-bottom:1px solid #ddd;padding:.45rem;text-align:start;vertical-align:top}}
small{{color:#555}}
.g{{display:inline-block;min-width:1.6em;text-align:center;border-radius:4px;font-weight:700;color:#fff}}
.gA{{background:#1b7f3b}}.gB{{background:#b58100}}.gC{{background:#c4541a}}.gF{{background:#777}}
.bar{{background:#eee;height:.8rem;border-radius:4px;min-width:120px}}.fill{{height:100%;border-radius:4px}}
tr.fix td{{border-bottom:2px solid #ccc;font-size:.92rem;color:#333}}
pre{{background:#f4f4f4;padding:.4rem .6rem;direction:ltr;text-align:left;white-space:pre-wrap;margin:.3rem 0}}
</style></head><body>
<h1>{e(title)}</h1>
<p>{tr('pq_share')}</p>
<p class="big">{o['post_quantum_pct']}%</p>
<p><small>{tr('answered', reached=o['reached'], sites=o['sites'], start=summary['checked_from'], end=summary['checked_to'])}
{tr('method')}</small></p>
{change_html}
<h2>{tr('by_grade')}</h2>
<table><tr><th>{tr('col_grade')}</th><th>{tr('col_meaning')}</th><th>{tr('col_count')}</th><th></th></tr>{grade_rows}</table>
<h2>{tr('by_sector')}</h2>
<table>{head.format(first=tr('col_sector'))}{stat_rows(summary['sectors'], lambda k: k)}</table>
<h2>{tr('by_hosting')}</h2>
<p><small>{tr('hosting_note')}</small></p>
<table>{head.format(first=tr('col_hosting'))}{stat_rows(summary['hosting'], lambda k: t(lang, 'host_' + k))}</table>
{hosts}
<p><small>{tr('footer')}</small></p>
</body></html>
"""
