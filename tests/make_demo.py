"""Build the demo files in docs/ from local test servers (not real websites).

Two runs are made: an "earlier" one and a "later" one in which two demo
sites were switched to a post-quantum server, to show change tracking.
"""

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from quantum_clock.letters import write_letters  # noqa: E402
from quantum_clock.__main__ import run_one  # noqa: E402
from quantum_clock.report import build_html, compare, summarize, to_csv  # noqa: E402
from tests.test_checker import LocalServer, build_server  # noqa: E402

# host, sector, name, mode earlier, mode later
DEMO = [
    ("demo-ministry-a.test", "government", "Demo Ministry A", "classic", "pq"),
    ("demo-ministry-b.test", "government", "Demo Ministry B", "classic", "classic"),
    ("demo-ministry-c.test", "government", "Demo Ministry C", "tls12", "tls12"),
    ("demo-bank-a.test", "bank", "Demo Bank A", "weak", "weak"),
    ("demo-bank-b.test", "bank", "Demo Bank B", "tls12", "classic"),
    ("demo-ngo-a.test", "ngo", "Demo NGO A", "classic", "pq"),
    ("demo-ngo-b.test", "ngo", "Demo NGO B", "pq", "pq"),
    ("demo-uni-a.test", "university", "Demo University A", "tls12", "tls12"),
]

binary = build_server()
servers = {m: LocalServer(binary, m) for m in ("pq", "classic", "tls12", "weak")}
runs = {"earlier": [], "later": []}
try:
    for host, sector, name, before, after in DEMO:
        for run, mode in (("earlier", before), ("later", after)):
            r = run_one(host, servers[mode].port, with_cert=True, connect_host="127.0.0.1")
            r.update(sector=sector, name=name, country="XX")
            runs[run].append(r)
finally:
    for s in servers.values():
        s.close()

docs = ROOT / "docs"
for run, rows in runs.items():
    (docs / f"demo-{run}.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
old = docs / "demo-results.jsonl"
if old.exists():
    old.unlink()

summary = summarize(runs["later"])
change = compare(runs["earlier"], runs["later"])
titles = {"en": "Demo report: local test servers, not real websites",
          "fr": "Rapport de démonstration : serveurs de test locaux, pas de vrais sites",
          "ar": "تقرير تجريبي: خوادم اختبار محلية وليست مواقع حقيقية"}
for lang, title in titles.items():
    name = "demo-report.html" if lang == "en" else f"demo-report.{lang}.html"
    (docs / name).write_text(build_html(summary, title=title, show_hosts=True, lang=lang, change=change), encoding="utf-8")
(docs / "demo-results.csv").write_text(to_csv(summary), encoding="utf-8")

letters = docs / "demo-letters"
shutil.rmtree(letters, ignore_errors=True)
for lang in ("fr", "ar", "en"):
    write_letters(runs["later"], str(letters), lang, "[your name]", "[your email]",
                  "https://github.com/000H2G000/quantum-clock", "2027-09-01")
print("wrote demo files to docs/")
