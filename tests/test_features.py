"""Tests for grades, hosting hints, languages, letters and comparison.

The handshake test uses only a local server on 127.0.0.1.
"""

import shutil
import tempfile
import unittest

from quantum_clock.__main__ import run_one
from quantum_clock.analysis import enrich, grade, hosting_hint
from quantum_clock.i18n import T
from quantum_clock.letters import write_letters
from quantum_clock.report import build_html, compare, summarize, to_csv
from tests.test_checker import LocalServer, build_server


def row(host, version, pq, sector="gov", error=None, at="2027-01-01T00:00:00+00:00", **kw):
    r = {"host": host, "tls_version": version, "post_quantum": pq, "sector": sector,
         "error": error, "checked_at": at, "hosting": "self_or_local"}
    r.update(kw)
    return r


class GradeTests(unittest.TestCase):
    def test_grades(self):
        self.assertEqual(grade(row("a", "TLS 1.3", True)), "A")
        self.assertEqual(grade(row("b", "TLS 1.3", False)), "B")
        self.assertEqual(grade(row("c", "TLS 1.2", False)), "C")
        self.assertEqual(grade(row("d", None, False, error="timeout")), "F")

    def test_fixes_follow_grade(self):
        self.assertEqual(enrich(row("a", "TLS 1.3", True))["fixes"], [])
        c = enrich(row("c", "TLS 1.2", False))
        self.assertEqual(c["fixes"][0], "enable_tls13")
        self.assertIn("hndl_exposed", c["issues"])
        cdn = enrich(row("b", "TLS 1.3", False, hosting="global_cdn"))
        self.assertEqual(cdn["fixes"][0], "cdn_setting")


class HostingTests(unittest.TestCase):
    def test_cloudflare_ranges(self):
        self.assertEqual(hosting_hint("104.16.1.1", ptr_lookup=False)["hosting_provider"], "Cloudflare")
        self.assertEqual(hosting_hint("2606:4700::1", ptr_lookup=False)["hosting"], "global_cdn")

    def test_other_and_local(self):
        self.assertEqual(hosting_hint("41.226.0.10", ptr_lookup=False)["hosting"], "self_or_local")
        self.assertEqual(hosting_hint("127.0.0.1")["hosting"], "local")
        self.assertEqual(hosting_hint(None)["hosting"], "unknown")


class LanguageTests(unittest.TestCase):
    def test_every_language_has_every_key(self):
        keys = set(T["en"])
        for lang, table in T.items():
            self.assertEqual(set(table), keys, lang)

    def test_arabic_report_is_right_to_left(self):
        s = summarize([row("a", "TLS 1.3", True), row("b", "TLS 1.2", False)])
        page = build_html(s, lang="ar", show_hosts=True)
        self.assertIn('dir="rtl"', page)
        self.assertIn("حسب القطاع", page)
        self.assertIn("Rapport", build_html(s, lang="fr"))


class ReportTests(unittest.TestCase):
    def test_summary_grades_and_hosting(self):
        s = summarize([
            row("a", "TLS 1.3", True, hosting="global_cdn"),
            row("b", "TLS 1.3", False),
            row("c", "TLS 1.2", False),
            row("d", None, False, error="timeout"),
        ])
        self.assertEqual(s["grades"], {"A": 1, "B": 1, "C": 1, "F": 1})
        self.assertEqual(s["hosting"]["global_cdn"]["post_quantum_pct"], 100.0)
        self.assertEqual(s["hosting"]["self_or_local"]["post_quantum_pct"], 0.0)

    def test_compare(self):
        old = [row("a", "TLS 1.3", False), row("b", "TLS 1.2", False)]
        new = [row("a", "TLS 1.3", True), row("b", "TLS 1.2", False), row("c", "TLS 1.3", False)]
        c = compare(old, new)
        self.assertEqual(c["old_pct"], 0.0)
        self.assertAlmostEqual(c["new_pct"], 33.3)
        kinds = {x["host"]: x["kind"] for x in c["changes"]}
        self.assertEqual(kinds, {"a": "improved", "c": "new"})

    def test_csv(self):
        out = to_csv(summarize([row("a", "TLS 1.3", True)]))
        self.assertTrue(out.startswith("host,sector"))
        self.assertIn("a,gov", out)


class LetterTests(unittest.TestCase):
    def test_letters_skip_grade_a_and_include_fix(self):
        d = tempfile.mkdtemp()
        try:
            paths = write_letters([row("a", "TLS 1.3", True), row("b", "TLS 1.3", False, name="Ministry B")],
                                  d, "fr", "Test", "test@example.org", "https://example.org/repo", "2027-09-01")
            self.assertEqual(len(paths), 1)
            text = paths[0].read_text(encoding="utf-8")
            self.assertIn("Ministry B", text)
            self.assertIn("X25519MLKEM768", text)
            self.assertIn("2027-09-01", text)
        finally:
            shutil.rmtree(d)


try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


@unittest.skipUnless(shutil.which("go") and HAVE_CRYPTO, "needs Go and the cryptography package")
class WeakCertificateTests(unittest.TestCase):
    def test_weak_rsa_and_expiry_are_flagged(self):
        srv = LocalServer(build_server(), "weak")
        try:
            r = run_one("test.local", srv.port, with_cert=True, connect_host="127.0.0.1")
        finally:
            srv.close()
        self.assertEqual(r["grade"], "B")
        self.assertEqual(r["cert_key"], "RSA")
        self.assertEqual(r["cert_key_bits"], 1024)
        self.assertEqual(r["cert_issuer"], "Old Test CA")
        self.assertIn("weak_rsa", r["issues"])
        self.assertIn("cert_expiring", r["issues"])
        self.assertEqual(r["hosting"], "local")


if __name__ == "__main__":
    unittest.main()
