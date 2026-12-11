from __future__ import annotations

import ipaddress
import unittest

from scope_scanner.discovery import DiscoveryStore
from scope_scanner.scope import Scope


class DiscoveryStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope(
            domains={"example.com"},
            suffixes={"example.org"},
            networks=[ipaddress.ip_network("192.0.2.0/24")],
        )
        self.store = DiscoveryStore(self.scope)

    def test_domain_deduplication_and_scope(self) -> None:
        self.assertTrue(self.store.add("domain", "Example.COM", "ct"))
        self.assertFalse(self.store.add("domain", "example.com", "dns"))
        self.assertFalse(self.store.add("domain", "outside.test", "ct"))
        self.assertTrue(self.store.add("domain", "www.example.org", "ct"))
        self.assertFalse(self.store.add("domain", "example.org", "ct"))
        self.assertEqual(self.store.values("domain"), ["example.com", "www.example.org"])

    def test_ip_and_origin_candidates_require_network_scope(self) -> None:
        self.assertTrue(self.store.add("ip", "192.0.2.10", "dns"))
        self.assertFalse(self.store.add("ip", "198.51.100.1", "dns"))
        self.assertTrue(self.store.add("origin-candidate", "192.0.2.20", "cert"))
        self.assertFalse(self.store.add("origin-candidate", "203.0.113.1", "cert"))
        decisions = {
            (record["kind"], record["value"]): record["metadata"]["in_scope"] for record in self.store.snapshot()
        }
        self.assertEqual(
            decisions,
            {
                ("ip", "192.0.2.10"): True,
                ("origin-candidate", "192.0.2.20"): True,
            },
        )

    def test_url_scope_scheme_and_port(self) -> None:
        self.assertTrue(self.store.add("url", "https://www.example.org/login", "http"))
        self.assertFalse(self.store.add("url", "https://outside.test/login", "http"))
        self.assertFalse(self.store.add("url", "file:///etc/passwd", "http"))
        self.assertFalse(self.store.add("url", "https://www.example.org:99999/", "http"))

    def test_snapshot_restore_preserves_scope(self) -> None:
        self.store.add("domain", "example.com", "ct", fingerprint="abc")
        snapshot = self.store.snapshot()
        restored = DiscoveryStore(self.scope)
        restored.restore(snapshot)
        self.assertEqual(restored.snapshot(), snapshot)
        restored.restore([{"kind": "domain", "value": "outside.test"}])
        self.assertEqual(len(restored), 1)


if __name__ == "__main__":
    unittest.main()
