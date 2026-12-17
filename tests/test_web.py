"""Tests for the website's live check. They only contact 127.0.0.1."""

import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request
from functools import partial
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "api"))

from quantum_clock.web import CheckRefused, RateLimiter, check_public, normalize_host, resolve_public  # noqa: E402
from tests.test_checker import LocalServer as _Local, build_server  # noqa: E402

BINARY = build_server()


class LocalServer:
    def __init__(self, mode):
        self.srv = _Local(BINARY, mode)
        self.port = self.srv.port

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.srv.close()


class Validation(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_host("https://WWW.Example.TN/path?x=1"), "www.example.tn")
        self.assertEqual(normalize_host("example.tn."), "example.tn")
        self.assertEqual(normalize_host("example.tn:443"), "example.tn")
        self.assertEqual(normalize_host("مثال.تونس"), "xn--mgbh0fb.xn--pgbs0dh")

    def refused(self, text, code):
        with self.assertRaises(CheckRefused) as ctx:
            normalize_host(text)
        self.assertEqual(ctx.exception.code, code)

    def test_refusals(self):
        self.refused("", "empty")
        self.refused("10.0.0.1", "ip_address")
        self.refused("http://[::1]/", "ip_address")
        self.refused("localhost", "invalid")
        self.refused("printer.local", "not_public")
        self.refused("example.tn:8443", "port")
        self.refused("user:pw@example.tn", "invalid")
        self.refused("bad_name.tn", "invalid")
        self.refused("a" * 300 + ".tn", "invalid")

    def test_private_resolution_refused(self):
        for addr in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "::1", "fd00::1", "100.64.0.1"):
            with self.assertRaises(CheckRefused) as ctx:
                resolve_public("x.example", resolver=lambda h, a=addr: ["8.8.8.8", a])
            self.assertEqual(ctx.exception.code, "not_public")

    def test_public_resolution(self):
        self.assertEqual(resolve_public("x.example", resolver=lambda h: ["2606:4700::1", "41.226.0.10"]), "41.226.0.10")

    def test_dns_failure(self):
        def fail(h):
            raise OSError("nope")
        with self.assertRaises(CheckRefused) as ctx:
            resolve_public("x.example", resolver=fail)
        self.assertEqual(ctx.exception.code, "no_dns")

    def test_rate_limiter(self):
        rl = RateLimiter(limit=3, window=60)
        self.assertEqual([rl.allow("a") for _ in range(4)], [True, True, True, False])
        self.assertTrue(rl.allow("b"))


@unittest.skipUnless(BINARY, "Go is needed for the local TLS test server")
class LiveLocal(unittest.TestCase):
    def run_mode(self, mode, lang="en"):
        with LocalServer(mode) as srv:
            return check_public("test.example", lang=lang, resolver=lambda h: ["127.0.0.1"],
                                allow_private=True, port=srv.port)

    def test_pq(self):
        r = self.run_mode("pq")
        self.assertEqual(r["grade"], "A")
        self.assertTrue(r["post_quantum"])
        self.assertEqual(r["key_exchange"], "X25519MLKEM768")

    def test_classic_french(self):
        r = self.run_mode("classic", "fr")
        self.assertEqual(r["grade"], "B")
        self.assertIn("hndl_exposed", [i["code"] for i in r["issues"]])
        self.assertTrue(any(f["snippet"] for f in r["fixes"]))


class Api(unittest.TestCase):
    """The Vercel handler, served on 127.0.0.1."""

    @classmethod
    def setUpClass(cls):
        import check as api
        cls.api = api
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), api.handler)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.api.LIMITER.hits.clear()

    def get(self, query):
        try:
            with urllib.request.urlopen(self.base + "/api/check?" + query, timeout=20) as r:
                return r.status, json.loads(r.read()), r.headers
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read()), e.headers

    def test_refusals(self):
        self.assertEqual(self.get("host=10.0.0.1")[:2], (400, {"error": "ip_address"}))
        self.assertEqual(self.get("host=printer.local")[:2], (400, {"error": "not_public"}))
        self.assertEqual(self.get("host=")[:2], (400, {"error": "empty"}))

    def test_rate_limit(self):
        codes = [self.get("host=printer.local")[0] for _ in range(11)]
        self.assertEqual(codes[-1], 429)

    @unittest.skipUnless(BINARY, "Go is needed for the local TLS test server")
    def test_live_result(self):
        original = self.api.check_public
        with LocalServer("pq") as srv:
            self.api.check_public = partial(original, resolver=lambda h: ["127.0.0.1"],
                                            allow_private=True, port=srv.port)
            try:
                status, body, headers = self.get("host=test.example&lang=ar")
            finally:
                self.api.check_public = original
        self.assertEqual(status, 200)
        self.assertEqual(body["grade"], "A")
        self.assertIn("s-maxage", headers["Cache-Control"])


if __name__ == "__main__":
    unittest.main()
