"""Tests run only against a TLS server started on 127.0.0.1."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from quantum_clock.__main__ import run_one
from quantum_clock.report import summarize
from quantum_clock.tls import MLKEM_Q, build_client_hello, mlkem768_dummy_encapsulation_key

HERE = Path(__file__).parent
SERVER_SRC = HERE / "testserver"


def build_server() -> str | None:
    if not shutil.which("go"):
        return None
    out = os.path.join(tempfile.mkdtemp(), "testserver")
    subprocess.run(["go", "build", "-o", out, "."], cwd=SERVER_SRC, check=True)
    return out


class LocalServer:
    def __init__(self, binary: str, mode: str):
        self.proc = subprocess.Popen([binary, "-mode", mode], stdout=subprocess.PIPE, text=True)
        self.port = int(self.proc.stdout.readline().strip().rsplit(":", 1)[1])

    def close(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        self.proc.stdout.close()


class EncodingTests(unittest.TestCase):
    def test_mlkem_key_is_well_formed(self):
        key = mlkem768_dummy_encapsulation_key()
        self.assertEqual(len(key), 1184)
        packed = key[:1152]
        for i in range(0, len(packed), 3):
            a = packed[i] | ((packed[i + 1] & 0x0F) << 8)
            b = (packed[i + 1] >> 4) | (packed[i + 2] << 4)
            self.assertLess(a, MLKEM_Q)
            self.assertLess(b, MLKEM_Q)

    def test_client_hello_lengths_are_consistent(self):
        rec = build_client_hello("test.local")
        self.assertEqual(rec[0], 0x16)
        self.assertEqual(int.from_bytes(rec[3:5], "big"), len(rec) - 5)
        self.assertEqual(int.from_bytes(rec[6:9], "big"), len(rec) - 9)


@unittest.skipUnless(shutil.which("go"), "Go is needed for the local test server")
class LocalHandshakeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.binary = build_server()

    def check(self, mode):
        srv = LocalServer(self.binary, mode)
        try:
            return run_one("test.local", srv.port, with_cert=True, connect_host="127.0.0.1")
        finally:
            srv.close()

    def test_post_quantum_server(self):
        row = self.check("pq")
        self.assertIsNone(row["error"])
        self.assertEqual(row["tls_version"], "TLS 1.3")
        self.assertEqual(row["group"], "X25519MLKEM768")
        self.assertTrue(row["post_quantum"])
        self.assertTrue(row["cert_key"].startswith("ECDSA"))

    def test_classical_server(self):
        row = self.check("classic")
        self.assertIsNone(row["error"])
        self.assertEqual(row["tls_version"], "TLS 1.3")
        self.assertEqual(row["group"], "x25519")
        self.assertFalse(row["post_quantum"])

    def test_tls12_server(self):
        row = self.check("tls12")
        self.assertIsNone(row["error"])
        self.assertEqual(row["tls_version"], "TLS 1.2")
        self.assertFalse(row["post_quantum"])

    def test_closed_port_is_reported_not_raised(self):
        row = run_one("test.local", 1, with_cert=False, connect_host="127.0.0.1")
        self.assertIsNotNone(row["error"])


class ReportTests(unittest.TestCase):
    def test_summary_by_sector(self):
        rows = [
            {"host": "a", "sector": "bank", "post_quantum": True, "tls_version": "TLS 1.3", "error": None, "checked_at": "1"},
            {"host": "b", "sector": "bank", "post_quantum": False, "tls_version": "TLS 1.2", "error": None, "checked_at": "1"},
            {"host": "c", "sector": "gov", "post_quantum": False, "tls_version": None, "error": "timeout", "checked_at": "1"},
        ]
        s = summarize(rows)
        self.assertEqual(s["sectors"]["bank"]["post_quantum_pct"], 50.0)
        self.assertEqual(s["sectors"]["gov"]["reached"], 0)
        self.assertEqual(s["overall"]["sites"], 3)


if __name__ == "__main__":
    unittest.main()
