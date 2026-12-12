from __future__ import annotations

import http.client
import json
import unittest
from unittest.mock import Mock, patch

from scope_scanner import network_probe


class NetworkProbeTests(unittest.TestCase):
    def test_http_probe_preserves_query_and_normalizes_headers(self) -> None:
        response = Mock()
        response.status = 200
        response.getheaders.return_value = [("Content-Type", "text/plain"), ("X-Test", "yes")]
        response.read.return_value = b"ok"
        connection = Mock()
        connection.getresponse.return_value = response
        with (
            patch("sys.argv", ["network_probe", "http://example.com:8080/path?q=1"]),
            patch("scope_scanner.network_probe.http.client.HTTPConnection", return_value=connection) as factory,
            patch("builtins.print") as output,
        ):
            self.assertEqual(network_probe.main(), 0)
        factory.assert_called_once_with("example.com", 8080, timeout=20)
        connection.request.assert_called_once_with(
            "GET",
            "/path?q=1",
            headers={"User-Agent": "ScopeScan anonymity-detection-assessment"},
        )
        payload = json.loads(output.call_args.args[0])
        self.assertEqual(
            payload, {"status": 200, "headers": {"content-type": "text/plain", "x-test": "yes"}, "error": None}
        )
        connection.close.assert_called_once()

    def test_https_probe_uses_verified_context_and_default_path(self) -> None:
        response = Mock(status=204)
        response.getheaders.return_value = []
        connection = Mock()
        connection.getresponse.return_value = response
        context = Mock()
        with (
            patch("sys.argv", ["network_probe", "https://example.com"]),
            patch("scope_scanner.network_probe.http.client.HTTPSConnection", return_value=connection) as factory,
            patch("scope_scanner.network_probe.ssl.create_default_context", return_value=context),
            patch("builtins.print"),
        ):
            self.assertEqual(network_probe.main(), 0)
        factory.assert_called_once_with("example.com", 443, timeout=20, context=context)
        self.assertEqual(connection.request.call_args.args[:2], ("GET", "/"))

    def test_onion_probe_uses_socks_connection(self) -> None:
        response = Mock(status=200)
        response.getheaders.return_value = []
        connection = Mock()
        connection.getresponse.return_value = response
        host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        with (
            patch("sys.argv", ["network_probe", f"http://{host}/"]),
            patch("scope_scanner.network_probe.open_http_connection", return_value=connection) as factory,
            patch("builtins.print") as output,
        ):
            self.assertEqual(network_probe.main(), 0)
        self.assertEqual(factory.call_args.args[:4], (host, 80, False, 20))
        self.assertEqual(json.loads(output.call_args.args[0])["status"], 200)

    def test_onion_connection_failure_is_structured(self) -> None:
        host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        with (
            patch("sys.argv", ["network_probe", f"http://{host}/"]),
            patch("scope_scanner.network_probe.open_http_connection", side_effect=OSError("proxy unavailable")),
            patch("builtins.print") as output,
        ):
            self.assertEqual(network_probe.main(), 1)
        self.assertIn("proxy unavailable", json.loads(output.call_args.args[0])["error"])

    def test_connection_error_is_structured_and_nonzero(self) -> None:
        connection = Mock()
        connection.request.side_effect = http.client.HTTPException("broken")
        with (
            patch("sys.argv", ["network_probe", "http://example.com"]),
            patch("scope_scanner.network_probe.http.client.HTTPConnection", return_value=connection),
            patch("builtins.print") as output,
        ):
            self.assertEqual(network_probe.main(), 1)
        payload = json.loads(output.call_args.args[0])
        self.assertEqual(payload["status"], 0)
        self.assertIn("HTTPException", payload["error"])
        connection.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
