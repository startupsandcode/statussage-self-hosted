import json
import socket
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import statussage


class StatusSageTests(unittest.TestCase):
    def test_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps({"targets": ["https://example.com/status"]}))
            self.assertEqual(statussage.read_targets(path), {
                "https://example.com/status": ("example.com", "/status")
            })
            path.write_text(json.dumps({"targets": ["http://example.com/"]}))
            with self.assertRaises(ValueError):
                statussage.read_targets(path)

    @patch("statussage.socket.getaddrinfo")
    def test_dns_gate(self, resolve):
        resolve.return_value = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                                 "", ("93.184.215.14", 443))]
        self.assertEqual(statussage.public_addresses("example.com")[0][-1][1], 443)
        resolve.return_value = []
        with self.assertRaises(ValueError):
            statussage.public_addresses("example.com")

    @patch("statussage.check", return_value=(200, 14, "up"))
    def test_persists_check(self, check):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "test.sqlite"
            statussage.run_checks(db, {"https://example.com/": ("example.com", "/")})
            with closing(sqlite3.connect(db)) as conn:
                self.assertEqual(conn.execute("SELECT status,outcome FROM checks").fetchone(),
                                 (200, "up"))
            check.assert_called_once_with("example.com", "/")


if __name__ == "__main__":
    unittest.main()
