from __future__ import annotations

import io
import json
import socket
import unittest
from unittest.mock import patch

from scope_scanner import dns_worker


class DnsWorkerTests(unittest.TestCase):
    def test_success_returns_sorted_unique_addresses(self) -> None:
        records = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", 0)),
        ]
        output = io.StringIO()
        with (
            patch("sys.argv", ["dns_worker.py", "example.com"]),
            patch("scope_scanner.dns_worker.socket.getaddrinfo", return_value=records),
            patch("sys.stdout", new=output),
        ):
            code = dns_worker.main()
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["addresses"], ["192.0.2.1", "192.0.2.2"])

    def test_failure_is_machine_readable(self) -> None:
        output = io.StringIO()
        with (
            patch("sys.argv", ["dns_worker.py", "invalid.test"]),
            patch("scope_scanner.dns_worker.socket.getaddrinfo", side_effect=socket.gaierror("failure")),
            patch("sys.stdout", new=output),
        ):
            code = dns_worker.main()
        self.assertEqual(code, 1)
        self.assertIn("error", json.loads(output.getvalue()))


if __name__ == "__main__":
    unittest.main()
