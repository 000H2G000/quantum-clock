"""Vercel function: GET /api/check?host=example.tn&lang=fr"""

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from quantum_clock.web import CheckRefused, RateLimiter, check_public  # noqa: E402

LIMITER = RateLimiter(limit=10, window=60)


class handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: dict, cache: bool = False) -> None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "public, s-maxage=600" if cache else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        q = parse_qs(urlsplit(self.path).query)
        host = (q.get("host") or [""])[0][:300]
        lang = (q.get("lang") or ["en"])[0]
        client = (self.headers.get("x-forwarded-for") or self.client_address[0]).split(",")[0].strip()
        if not LIMITER.allow(client):
            return self._send(429, {"error": "rate_limited"})
        try:
            result = check_public(host, lang)
        except CheckRefused as exc:
            return self._send(400, {"error": exc.code})
        except Exception:
            return self._send(500, {"error": "internal"})
        return self._send(200, result, cache=True)

    def log_message(self, *args):  # don't log who checked what
        pass
