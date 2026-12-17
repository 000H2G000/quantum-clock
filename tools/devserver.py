"""Run the website on your own computer: python tools/devserver.py

Serves public/ and routes /api/check to the same handler Vercel runs.
"""

import os
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "api"))

from check import handler as ApiHandler  # noqa: E402


class Dev(SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path.startswith("/api/check"):
            return ApiHandler.do_GET(self)
        return super().do_GET()

    _send = ApiHandler._send


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    server = ThreadingHTTPServer(("127.0.0.1", port), partial(Dev, directory=os.path.join(ROOT, "public")))
    print(f"Open http://127.0.0.1:{port}")
    server.serve_forever()
