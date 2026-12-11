from __future__ import annotations

import ipaddress
import json
import stat
import tempfile
import unittest
from pathlib import Path

from scope_scanner.checkpoint import CheckpointStore
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.scope import Scope, ScopeError


class CheckpointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope(domains={"example.com"}, networks=[ipaddress.ip_network("192.0.2.0/24")])
        self.discoveries = DiscoveryStore(self.scope)

    def test_round_trip_and_private_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            checkpoint = CheckpointStore(path, "example.com", self.scope)
            self.discoveries.add("domain", "example.com", "test")
            checkpoint.save({"dns"}, [{"name": "dns", "status": "success"}], self.discoveries)
            loaded = checkpoint.load()
            self.assertEqual(loaded["completed_modules"], ["dns"])
            self.assertEqual(loaded["results"][0]["name"], "dns")
            self.assertEqual(loaded["discoveries"][0]["value"], "example.com")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_scope_mismatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            checkpoint = CheckpointStore(path, "example.com", self.scope)
            checkpoint.save(set(), [], self.discoveries)
            other_scope = Scope(domains={"other.test"})
            with self.assertRaises(ScopeError):
                CheckpointStore(path, "example.com", other_scope).load()

    def test_invalid_json_and_schema_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "checkpoint.json"
            path.write_text("not-json", encoding="utf-8")
            with self.assertRaises(ScopeError):
                CheckpointStore(path, "example.com", self.scope).load()
            path.write_text(json.dumps({"schema_version": 99}), encoding="utf-8")
            with self.assertRaises(ScopeError):
                CheckpointStore(path, "example.com", self.scope).load()


if __name__ == "__main__":
    unittest.main()
