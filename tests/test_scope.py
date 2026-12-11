from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scope_scanner.scope import Scope, ScopeError, normalize_target


class TargetTests(unittest.TestCase):
    def test_normalizes_domain_and_ip(self) -> None:
        self.assertEqual(normalize_target("ExAmple.COM."), ("domain", "example.com"))
        self.assertEqual(normalize_target("2001:0db8::1"), ("ip", "2001:db8::1"))

    def test_rejects_urls_credentials_and_paths(self) -> None:
        for value in ("https://example.com", "user@example.com", "example.com/a", "bad domain"):
            with self.subTest(value=value), self.assertRaises(ScopeError):
                normalize_target(value)


class ScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope(
            domains={"example.com"},
            suffixes={"example.org"},
            networks=[],
        )
        import ipaddress

        self.scope.networks = [ipaddress.ip_network("192.0.2.0/24"), ipaddress.ip_network("2001:db8::/32")]

    def test_exact_domain(self) -> None:
        self.assertTrue(self.scope.allows("example.com"))
        self.assertFalse(self.scope.allows("www.example.com"))
        self.assertFalse(self.scope.allows("notexample.com"))

    def test_suffix_excludes_apex_and_lookalikes(self) -> None:
        self.assertTrue(self.scope.allows("www.example.org"))
        self.assertFalse(self.scope.allows("example.org"))
        self.assertFalse(self.scope.allows("www.example.org.evil.test"))

    def test_ip_and_cidr(self) -> None:
        self.assertTrue(self.scope.allows("192.0.2.44"))
        self.assertFalse(self.scope.allows("198.51.100.1"))
        self.assertTrue(self.scope.allows("2001:db8::5"))

    def test_load_and_require(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "scope.txt"
            path.write_text("example.com\n.example.org\n192.0.2.0/24\n", encoding="utf-8")
            scope = Scope.load(path)
            self.assertEqual(scope.require("EXAMPLE.com"), ("domain", "example.com"))
            with self.assertRaises(ScopeError):
                scope.require("outside.test")


if __name__ == "__main__":
    unittest.main()
