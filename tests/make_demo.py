"""Build docs/demo-report.html from local test servers (not real websites)."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from quantum_clock.__main__ import run_one  # noqa: E402
from quantum_clock.report import build_html, summarize  # noqa: E402
from tests.test_checker import LocalServer, build_server  # noqa: E402

DEMO = [
    ("pq", "demo-ministry-a.test", "government"),
    ("classic", "demo-ministry-b.test", "government"),
    ("tls12", "demo-ministry-c.test", "government"),
    ("classic", "demo-bank-a.test", "bank"),
    ("tls12", "demo-bank-b.test", "bank"),
    ("pq", "demo-ngo-a.test", "ngo"),
    ("classic", "demo-ngo-b.test", "ngo"),
]

binary = build_server()
servers = {m: LocalServer(binary, m) for m in ("pq", "classic", "tls12")}
try:
    rows = []
    for mode, host, sector in DEMO:
        row = run_one(host, servers[mode].port, with_cert=True, connect_host="127.0.0.1")
        row["sector"] = sector
        rows.append(row)
finally:
    for s in servers.values():
        s.close()

out = Path(__file__).resolve().parent.parent / "docs"
(out / "demo-results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
(out / "demo-report.html").write_text(
    build_html(summarize(rows), title="Demo report: local test servers, not real websites", show_hosts=True)
)
print("wrote docs/demo-report.html")
