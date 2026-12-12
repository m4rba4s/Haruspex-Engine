from __future__ import annotations

import ipaddress
import unittest

from scope_scanner.endpoint import require_approved_addresses, resolve_endpoint
from scope_scanner.scope import Scope, ScopeError


class EndpointPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope(networks=[ipaddress.ip_network("127.0.0.0/8")])

    def test_public_address_is_accepted(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "example.com", ["8.8.8.8"], False),
            ["8.8.8.8"],
        )

    def test_private_address_rejected_by_default(self) -> None:
        with self.assertRaises(ScopeError):
            require_approved_addresses(self.scope, "example.com", ["169.254.169.254"], False)

    def test_scoped_private_address_is_accepted(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "localhost", ["127.0.0.1"], False),
            ["127.0.0.1"],
        )

    def test_explicit_private_override(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "internal.test", ["10.0.0.5"], True),
            ["10.0.0.5"],
        )

    def test_empty_resolution_fails_closed(self) -> None:
        with self.assertRaises(ScopeError):
            require_approved_addresses(self.scope, "example.com", [], False)

    def test_ip_target_does_not_resolve_externally(self) -> None:
        self.assertEqual(resolve_endpoint("192.0.2.1", "ip", "oniux"), ["192.0.2.1"])

    def test_onion_uses_socks_without_dns_or_ip_approval(self) -> None:
        host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        self.assertEqual(resolve_endpoint(host, "domain", "oniux"), [])
        self.assertEqual(require_approved_addresses(self.scope, host, [], False), [])
        with self.assertRaises(ScopeError):
            resolve_endpoint(host, "domain", "direct")


if __name__ == "__main__":
    unittest.main()
