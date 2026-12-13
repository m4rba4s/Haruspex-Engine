"""Deep branch coverage for scope_scanner.endpoint and scope_scanner.modules.

Every network-facing operation is replaced with unittest.mock doubles; no real
DNS, HTTP, TLS, or subprocess traffic is produced by this module.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import ssl
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import MagicMock, patch

from scope_scanner.endpoint import (
    _doh_query,
    _resolve_direct,
    require_approved_addresses,
    resolve_endpoint,
)
from scope_scanner.models import ModuleResult
from scope_scanner.modules import (
    ScanContext,
    ScanModule,
    available_modules,
    execute_module,
    format_url_host,
    nikto_command,
    nmap_command,
    parse_json_lines,
    parse_nmap_xml,
    run_dns,
    run_dnsx,
    run_http,
    run_httpx,
    run_nikto,
    run_nmap,
    run_nuclei_http,
    run_subfinder,
    run_testssl,
    run_tls,
)
from scope_scanner.scope import Scope, ScopeError

# --------------------------------------------------------------------------- #
# Test doubles
# --------------------------------------------------------------------------- #


class _FakeResponse:
    def __init__(
        self,
        status: int = 200,
        reason: str = "OK",
        body: bytes = b"",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status = status
        self.reason = reason
        self._body = body
        self._headers = headers or {}

    def read(self, limit: int | None = None) -> bytes:
        if limit is None:
            return self._body
        return self._body[:limit]

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers.items())


class _FakeSocket:
    def __init__(self, peer: str = "93.184.216.34") -> None:
        self.peer = peer
        self.timeout: float | None = None
        self.closed = False

    def getpeername(self) -> tuple[str, int]:
        return (self.peer, 443)

    def settimeout(self, value: float | None) -> None:
        self.timeout = value

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeSocket:
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:  # noqa: ANN001
        return False


class _FakeConnection:
    def __init__(
        self,
        host: str = "example.com",
        port: int = 80,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
        response: _FakeResponse | None = None,
        sock: _FakeSocket | None = None,
        request_error: BaseException | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.response = response if response is not None else _FakeResponse()
        self.sock = sock if sock is not None else _FakeSocket()
        self.request_error = request_error
        self.requested: tuple[str, str] | None = None
        self.closed = False

    def request(self, method: str, url: str, headers: dict[str, str] | None = None) -> None:
        if self.request_error is not None:
            raise self.request_error
        self.requested = (method, url)

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


class _FakeTLSSocket:
    def __init__(
        self,
        certificate: bytes | None = b"fake-certificate",
        version: str = "TLSv1.3",
        cipher: tuple[str, str, int] = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
    ) -> None:
        self.certificate = certificate
        self._version = version
        self._cipher = cipher

    def getpeercert(self, binary_form: bool = False) -> bytes | None:
        return self.certificate

    def version(self) -> str:
        return self._version

    def cipher(self) -> tuple[str, str, int]:
        return self._cipher

    def __enter__(self) -> _FakeTLSSocket:
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:  # noqa: ANN001
        return False


class _FakeTLSContext:
    def __init__(self, tls_socket: _FakeTLSSocket | None = None) -> None:
        self.tls_socket = tls_socket if tls_socket is not None else _FakeTLSSocket()
        self.check_hostname = True
        self.verify_mode: ssl.VerifyMode | None = None
        self.server_hostname: str | None = None

    def wrap_socket(self, sock, server_hostname: str | None = None) -> _FakeTLSSocket:  # noqa: ANN001
        self.server_hostname = server_hostname
        return self.tls_socket


class _FakeSSLContext:
    """Minimal stand-in for ssl.create_default_context() used by HTTP probes."""

    def __init__(self) -> None:
        self.check_hostname = True
        self.verify_mode: ssl.VerifyMode | None = None


def _completed(returncode: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=["dns_worker"], returncode=returncode, stdout=stdout, stderr=stderr)


class _DeepTestCase(unittest.TestCase):
    def context(
        self,
        target: str = "example.com",
        kind: str = "domain",
        profile: str = "standard",
        transport: str = "direct",
        output_dir: Path | None = None,
        timeout: int = 60,
        **kwargs,
    ) -> ScanContext:
        return ScanContext(
            target=target,
            target_kind=kind,
            profile=profile,
            transport=transport,
            output_dir=output_dir if output_dir is not None else Path(tempfile.gettempdir()),
            timeout=timeout,
            **kwargs,
        )


# --------------------------------------------------------------------------- #
# endpoint._resolve_direct
# --------------------------------------------------------------------------- #


class DeepResolveDirectTests(_DeepTestCase):
    def test_resolve_direct_returns_addresses_on_success(self) -> None:
        completed = _completed(stdout='{"addresses": ["93.184.216.34", "2606:2800:220:1::"]}')
        clean_env = {"PATH": "/usr/bin"}
        with (
            patch("scope_scanner.endpoint._clean_environment", return_value=clean_env),
            patch("scope_scanner.endpoint.subprocess.run", return_value=completed) as run,
        ):
            addresses = _resolve_direct("example.com", 7)
        self.assertEqual(addresses, ["93.184.216.34", "2606:2800:220:1::"])
        run.assert_called_once()
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], sys.executable)
        self.assertTrue(argv[1].endswith("dns_worker.py"))
        self.assertEqual(argv[2], "example.com")
        self.assertEqual(run.call_args.kwargs["timeout"], 7)
        self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(run.call_args.kwargs["capture_output"])
        self.assertTrue(run.call_args.kwargs["text"])
        self.assertFalse(run.call_args.kwargs["check"])
        self.assertEqual(run.call_args.kwargs["env"], clean_env)

    def test_resolve_direct_reports_resolver_error_payload(self) -> None:
        completed = _completed(returncode=1, stdout='{"error": "servfail"}', stderr="servfail")
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("servfail", str(caught.exception))

    def test_resolve_direct_reports_nonzero_exit_without_error_key(self) -> None:
        completed = _completed(returncode=2, stdout='{"addresses": []}', stderr="resolver crashed")
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("resolver crashed", str(caught.exception))

    def test_resolve_direct_rejects_malformed_json(self) -> None:
        completed = _completed(stdout="not-json", stderr="traceback text")
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("DNS resolver failed", str(caught.exception))
        self.assertIn("traceback text", str(caught.exception))

    def test_resolve_direct_malformed_json_without_stderr_detail(self) -> None:
        completed = _completed(stdout="", stderr="")
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("empty resolver response", str(caught.exception))

    def test_resolve_direct_rejects_non_object_json(self) -> None:
        completed = _completed(stdout='["93.184.216.34"]')
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("non-object JSON document", str(caught.exception))

    def test_resolve_direct_rejects_invalid_addresses_field(self) -> None:
        completed = _completed(stdout='{"addresses": "93.184.216.34"}')
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("invalid addresses field", str(caught.exception))

    def test_resolve_direct_rejects_non_string_address_entries(self) -> None:
        completed = _completed(stdout='{"addresses": [1234]}')
        with patch("scope_scanner.endpoint.subprocess.run", return_value=completed):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 5)
        self.assertIn("invalid addresses field", str(caught.exception))

    def test_resolve_direct_converts_timeout_to_scope_error(self) -> None:
        timeout_error = subprocess.TimeoutExpired(cmd="dns_worker", timeout=11)
        with patch("scope_scanner.endpoint.subprocess.run", side_effect=timeout_error):
            with self.assertRaises(ScopeError) as caught:
                _resolve_direct("example.com", 11)
        self.assertIn("exceeded 11s", str(caught.exception))


# --------------------------------------------------------------------------- #
# endpoint._doh_query / resolve_endpoint
# --------------------------------------------------------------------------- #


class DeepDohQueryTests(_DeepTestCase):
    def setUp(self) -> None:
        super().setUp()
        context_patcher = patch("scope_scanner.endpoint.ssl.create_default_context", return_value=_FakeSSLContext())
        context_patcher.start()
        self.addCleanup(context_patcher.stop)

    def _connection(self, status: int = 200, payload: bytes = b"{}", request_error: BaseException | None = None):
        connection = MagicMock()
        response = MagicMock()
        response.status = status
        response.read.return_value = payload
        connection.getresponse.return_value = response
        if request_error is not None:
            connection.request.side_effect = request_error
        return connection

    def test_doh_query_returns_matching_answers_only(self) -> None:
        payload = (
            b'{"Answer": ['
            b'{"type": 1, "data": "93.184.216.34"},'
            b'{"type": 28, "data": "2606:2800:220:1::"},'
            b'{"type": 1, "data": "not-an-address"},'
            b'{"type": 1},'
            b'"not-a-dict"]}'
        )
        connection = self._connection(payload=payload)
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection) as constructor:
            addresses = _doh_query("example.com", "A", 9)
        self.assertEqual(addresses, ["93.184.216.34"])
        constructor.assert_called_once()
        self.assertEqual(constructor.call_args.args[0], "dns.google")
        self.assertEqual(constructor.call_args.args[1], 443)
        self.assertEqual(constructor.call_args.kwargs["timeout"], 9)
        connection.request.assert_called_once()
        method, url = connection.request.call_args.args
        self.assertEqual(method, "GET")
        self.assertIn("name=example.com", url)
        self.assertIn("type=A", url)
        headers = connection.request.call_args.kwargs["headers"]
        self.assertEqual(headers["Accept"], "application/dns-json")
        connection.close.assert_called_once()

    def test_doh_query_matches_aaaa_answers(self) -> None:
        payload = b'{"Answer": [{"type": 28, "data": "2606:2800:220:1::1"}]}'
        connection = self._connection(payload=payload)
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            addresses = _doh_query("example.com", "AAAA", 9)
        self.assertEqual(addresses, ["2606:2800:220:1::1"])

    def test_doh_query_without_answers_returns_empty_list(self) -> None:
        connection = self._connection(payload=b'{"Status": 0}')
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            self.assertEqual(_doh_query("example.com", "A", 9), [])

    def test_doh_query_rejects_http_error_status(self) -> None:
        connection = self._connection(status=503, payload=b"{}")
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("HTTP 503", str(caught.exception))
        connection.close.assert_called_once()

    def test_doh_query_rejects_malformed_json(self) -> None:
        connection = self._connection(payload=b"<html>not json</html>")
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("JSONDecodeError", str(caught.exception))
        connection.close.assert_called_once()

    def test_doh_query_rejects_non_object_document(self) -> None:
        connection = self._connection(payload=b'["unexpected"]')
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("invalid JSON shape", str(caught.exception))

    def test_doh_query_rejects_non_list_answers(self) -> None:
        connection = self._connection(payload=b'{"Answer": {"type": 1}}')
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("invalid JSON shape", str(caught.exception))

    def test_doh_query_wraps_oserror(self) -> None:
        connection = self._connection(request_error=OSError("network unreachable"))
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("OSError", str(caught.exception))
        self.assertIn("network unreachable", str(caught.exception))
        connection.close.assert_called_once()

    def test_doh_query_wraps_http_exception(self) -> None:
        connection = self._connection(request_error=http.client.HTTPException("bad gateway"))
        with patch("scope_scanner.endpoint.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _doh_query("example.com", "A", 9)
        self.assertIn("HTTPException", str(caught.exception))
        connection.close.assert_called_once()


class DeepResolveEndpointTests(_DeepTestCase):
    def test_resolve_endpoint_returns_ip_unchanged(self) -> None:
        with (
            patch("scope_scanner.endpoint._doh_query") as doh,
            patch("scope_scanner.endpoint._resolve_direct") as direct,
        ):
            self.assertEqual(resolve_endpoint("2001:db8::1", "ip", "direct"), ["2001:db8::1"])
        doh.assert_not_called()
        direct.assert_not_called()

    def test_resolve_endpoint_uses_direct_resolver(self) -> None:
        with patch("scope_scanner.endpoint._resolve_direct", return_value=["93.184.216.34"]) as direct:
            self.assertEqual(resolve_endpoint("example.com", "domain", "direct", 3), ["93.184.216.34"])
        direct.assert_called_once_with("example.com", 3)

    def test_resolve_endpoint_merges_doh_a_and_aaaa(self) -> None:
        def fake_doh(target: str, query_type: str, timeout: int) -> list[str]:
            self.assertEqual(target, "example.com")
            self.assertEqual(timeout, 4)
            return {"A": ["93.184.216.34"], "AAAA": ["2606:2800:220:1::"]}[query_type]

        with patch("scope_scanner.endpoint._doh_query", side_effect=fake_doh) as doh:
            addresses = resolve_endpoint("example.com", "domain", "oniux", 4)
        self.assertEqual(addresses, ["2606:2800:220:1::", "93.184.216.34"])
        self.assertEqual([call.args[1] for call in doh.call_args_list], ["A", "AAAA"])


# --------------------------------------------------------------------------- #
# endpoint.require_approved_addresses
# --------------------------------------------------------------------------- #


class DeepApprovedAddressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope(
            domains={"example.com"},
            networks=[ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("2001:db8::/32")],
        )

    def test_empty_address_list_is_rejected(self) -> None:
        with self.assertRaises(ScopeError) as caught:
            require_approved_addresses(self.scope, "example.com", [], False)
        self.assertIn("resolved to no A/AAAA addresses", str(caught.exception))

    def test_invalid_address_is_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "does not appear to be an IPv4 or IPv6 address"):
            require_approved_addresses(self.scope, "example.com", ["not-an-ip"], False)

    def test_results_are_deduplicated_and_sorted(self) -> None:
        approved = require_approved_addresses(
            self.scope,
            "example.com",
            ["9.9.9.9", "8.8.8.8", "9.9.9.9"],
            False,
        )
        self.assertEqual(approved, ["8.8.8.8", "9.9.9.9"])

    def test_global_address_outside_scope_is_accepted(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "elsewhere.test", ["1.1.1.1"], False),
            ["1.1.1.1"],
        )

    def test_private_address_outside_scope_is_rejected(self) -> None:
        with self.assertRaises(ScopeError) as caught:
            require_approved_addresses(self.scope, "internal.test", ["10.0.0.5"], False)
        message = str(caught.exception)
        self.assertIn("non-public address 10.0.0.5", message)
        self.assertIn("--allow-private", message)

    def test_private_address_allowed_with_explicit_override(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "internal.test", ["10.0.0.5"], True),
            ["10.0.0.5"],
        )

    def test_private_address_covered_by_scope_is_accepted(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "localhost", ["127.0.0.1"], False),
            ["127.0.0.1"],
        )

    def test_ipv6_private_address_is_rejected_without_override(self) -> None:
        with self.assertRaises(ScopeError) as caught:
            require_approved_addresses(self.scope, "internal.test", ["fd00::1"], False)
        self.assertIn("fd00::1", str(caught.exception))

    def test_ipv6_scoped_address_is_accepted(self) -> None:
        self.assertEqual(
            require_approved_addresses(self.scope, "internal.test", ["2001:db8::1"], False),
            ["2001:db8::1"],
        )


# --------------------------------------------------------------------------- #
# modules.run_dns
# --------------------------------------------------------------------------- #


class DeepRunDnsTests(_DeepTestCase):
    def test_run_dns_success_reports_addresses(self) -> None:
        context = self.context()
        with patch("scope_scanner.modules._resolve_direct", return_value=["93.184.216.34"]) as resolver:
            result = run_dns(context)
        resolver.assert_called_once_with("example.com", 30)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["addresses"], ["93.184.216.34"])
        self.assertFalse(result.data["synthetic_oniux_addresses"])
        self.assertIsNone(result.data["note"])
        self.assertIn("Resolved 1 unique address(es)", result.summary)

    def test_run_dns_passes_short_timeout_through(self) -> None:
        context = self.context(timeout=5)
        with patch("scope_scanner.modules._resolve_direct", return_value=[]) as resolver:
            run_dns(context)
        resolver.assert_called_once_with("example.com", 5)

    def test_run_dns_failure_is_reported_as_error_result(self) -> None:
        context = self.context()
        with patch(
            "scope_scanner.modules._resolve_direct",
            side_effect=ScopeError("Direct DNS resolution exceeded 30s"),
        ):
            result = run_dns(context)
        self.assertEqual(result.status, "error")
        self.assertIn("DNS resolution failed", result.error)
        self.assertIn("exceeded 30s", result.error)

    def test_run_dns_marks_oniux_addresses_as_synthetic(self) -> None:
        context = self.context(transport="oniux")
        with patch("scope_scanner.modules._resolve_direct", return_value=["10.1.2.3"]):
            result = run_dns(context)
        self.assertEqual(result.status, "success")
        self.assertTrue(result.data["synthetic_oniux_addresses"])
        self.assertIn("synthetic A/AAAA addresses", result.data["note"])
        self.assertIn("(synthetic onionmasq addresses)", result.summary)


# --------------------------------------------------------------------------- #
# modules.run_http
# --------------------------------------------------------------------------- #


class DeepRunHttpTests(_DeepTestCase):
    def _patches(self, http_connection: _FakeConnection, https_connection: _FakeConnection):
        return (
            patch("scope_scanner.modules.http.client.HTTPConnection", return_value=http_connection),
            patch("scope_scanner.modules.http.client.HTTPSConnection", return_value=https_connection),
            patch("scope_scanner.modules.ssl.create_default_context", return_value=_FakeSSLContext()),
        )

    def test_run_http_success_for_both_schemes(self) -> None:
        context = self.context()
        http_body = b"<html><title>Example Domain</title></html>"
        http_connection = _FakeConnection(
            response=_FakeResponse(body=http_body, headers={"Content-Type": "text/html"}),
        )
        https_connection = _FakeConnection(
            response=_FakeResponse(body=b"<title>Secure</title>", headers={"Server": "nginx"}),
            sock=_FakeSocket(peer="93.184.216.35"),
        )
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "success")
        self.assertFalse(result.data["redirects_followed"])
        probes = result.data["probes"]
        self.assertEqual(len(probes), 2)
        self.assertEqual(probes[0]["status"], 200)
        self.assertEqual(probes[0]["reason"], "OK")
        self.assertEqual(probes[0]["title"], "Example Domain")
        self.assertEqual(probes[0]["headers"], {"content-type": "text/html"})
        self.assertEqual(probes[0]["body_bytes_read"], len(http_body))
        self.assertEqual(probes[0]["peer_address"], "93.184.216.34")
        self.assertTrue(probes[0]["peer_validated"])
        self.assertEqual(probes[1]["peer_address"], "93.184.216.35")
        self.assertEqual(probes[1]["title"], "Secure")
        self.assertIn("2/2 returned a response", result.summary)
        self.assertTrue(http_connection.closed)
        self.assertTrue(https_connection.closed)

    def test_run_http_records_failure_when_no_probe_responds(self) -> None:
        context = self.context()
        http_connection = _FakeConnection(request_error=OSError("connection refused"))
        https_connection = _FakeConnection(request_error=OSError("connection refused"))
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "Neither HTTP nor HTTPS returned a response")
        for probe in result.data["probes"]:
            self.assertIn("OSError", probe["error"])
            self.assertNotIn("status", probe)

    def test_run_http_partial_success_is_still_successful(self) -> None:
        context = self.context()
        http_connection = _FakeConnection(request_error=OSError("connection refused"))
        https_connection = _FakeConnection(response=_FakeResponse(body=b"ok"))
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "success")
        self.assertIn("1/2 returned a response", result.summary)

    def test_run_http_rejects_peer_outside_approved_addresses(self) -> None:
        context = self.context(approved_addresses=["8.8.8.8"])
        http_connection = _FakeConnection(sock=_FakeSocket(peer="203.0.113.9"))
        https_connection = _FakeConnection(sock=_FakeSocket(peer="203.0.113.9"))
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "error")
        for probe in result.data["probes"]:
            self.assertIn("outside the preflight-approved address set", probe["error"])
            self.assertNotIn("peer_address", probe)

    def test_run_http_requires_a_connected_socket_for_peer_validation(self) -> None:
        context = self.context()
        http_connection = _FakeConnection()
        http_connection.sock = None
        https_connection = _FakeConnection()
        https_connection.sock = None
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "error")
        for probe in result.data["probes"]:
            self.assertIn("no connected socket", probe["error"])

    def test_run_http_oniux_transport_skips_peer_validation(self) -> None:
        context = self.context(transport="oniux")
        http_connection = _FakeConnection()
        https_connection = _FakeConnection()
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "success")
        for probe in result.data["probes"]:
            self.assertIsNone(probe["peer_address"])
            self.assertFalse(probe["peer_validated"])

    def test_run_http_deadline_exceeded_is_reported_per_probe(self) -> None:
        context = self.context(timeout=0)
        http_connection = _FakeConnection()
        https_connection = _FakeConnection()
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertEqual(result.status, "error")
        for probe in result.data["probes"]:
            self.assertEqual(probe["error"], "HTTP module deadline exceeded")

    def test_run_http_marks_https_probe_as_unverified_tls(self) -> None:
        context = self.context()
        http_connection = _FakeConnection()
        https_connection = _FakeConnection()
        http_patch, https_patch, ssl_patch = self._patches(http_connection, https_connection)
        with http_patch, https_patch, ssl_patch:
            result = run_http(context)
        self.assertNotIn("tls_verification", result.data["probes"][0])
        self.assertIn("not performed", result.data["probes"][1]["tls_verification"])


# --------------------------------------------------------------------------- #
# modules.run_tls
# --------------------------------------------------------------------------- #


class DeepRunTlsTests(_DeepTestCase):
    def _patches(self, raw_socket: _FakeSocket, tls_context: _FakeTLSContext | None = None):
        return (
            patch("scope_scanner.modules.socket.create_connection", return_value=raw_socket),
            patch(
                "scope_scanner.modules.ssl.create_default_context",
                return_value=tls_context if tls_context is not None else _FakeTLSContext(),
            ),
        )

    def test_run_tls_success_records_session_metadata(self) -> None:
        context = self.context()
        raw_socket = _FakeSocket(peer="93.184.216.34")
        tls_context = _FakeTLSContext(_FakeTLSSocket(certificate=b"der-bytes"))
        connection_patch, context_patch = self._patches(raw_socket, tls_context)
        with connection_patch, context_patch:
            result = run_tls(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["peer_address"], "93.184.216.34")
        self.assertTrue(result.data["peer_validated"])
        self.assertEqual(result.data["protocol"], "TLSv1.3")
        self.assertEqual(result.data["cipher"][0], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(result.data["certificate_sha256"], hashlib.sha256(b"der-bytes").hexdigest())
        self.assertEqual(tls_context.server_hostname, "example.com")
        self.assertFalse(tls_context.check_hostname)
        self.assertIn("Retrieved TLS session", result.summary)

    def test_run_tls_without_certificate_reports_null_fingerprint(self) -> None:
        context = self.context()
        raw_socket = _FakeSocket()
        tls_context = _FakeTLSContext(_FakeTLSSocket(certificate=None))
        connection_patch, context_patch = self._patches(raw_socket, tls_context)
        with connection_patch, context_patch:
            result = run_tls(context)
        self.assertEqual(result.status, "success")
        self.assertIsNone(result.data["certificate_sha256"])

    def test_run_tls_connection_refused_is_skipped(self) -> None:
        context = self.context()
        with patch("scope_scanner.modules.socket.create_connection", side_effect=ConnectionRefusedError("refused")):
            result = run_tls(context)
        self.assertEqual(result.status, "skipped")
        self.assertIn("not listening on TCP 443", result.summary)

    def test_run_tls_peer_outside_approved_addresses_fails(self) -> None:
        context = self.context(approved_addresses=["8.8.8.8"])
        raw_socket = _FakeSocket(peer="203.0.113.9")
        connection_patch, context_patch = self._patches(raw_socket)
        with connection_patch, context_patch:
            result = run_tls(context)
        self.assertEqual(result.status, "error")
        self.assertIn("TLS probe failed", result.error)
        self.assertIn("outside the preflight-approved address set", result.error)

    def test_run_tls_socket_error_is_reported(self) -> None:
        context = self.context()
        with patch("scope_scanner.modules.socket.create_connection", side_effect=OSError("network unreachable")):
            result = run_tls(context)
        self.assertEqual(result.status, "error")
        self.assertIn("OSError", result.error)
        self.assertIn("network unreachable", result.error)

    def test_run_tls_ssl_error_is_reported(self) -> None:
        context = self.context()
        with patch("scope_scanner.modules.socket.create_connection", side_effect=ssl.SSLError("handshake failed")):
            result = run_tls(context)
        self.assertEqual(result.status, "error")
        self.assertIn("handshake failed", result.error)

    def test_run_tls_oniux_transport_skips_peer_validation(self) -> None:
        context = self.context(transport="oniux")
        raw_socket = _FakeSocket(peer="203.0.113.9")
        connection_patch, context_patch = self._patches(raw_socket)
        with connection_patch, context_patch:
            result = run_tls(context)
        self.assertEqual(result.status, "success")
        self.assertIsNone(result.data["peer_address"])
        self.assertFalse(result.data["peer_validated"])


# --------------------------------------------------------------------------- #
# modules.parse_nmap_xml / run_nmap
# --------------------------------------------------------------------------- #


class DeepNmapTests(_DeepTestCase):
    def test_parse_nmap_xml_accepts_standard_doctype(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                "<!DOCTYPE nmaprun>\n"
                '<nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/></host></nmaprun>',
                encoding="utf-8",
            )
            parsed = parse_nmap_xml(path)
        self.assertEqual(len(parsed["hosts"]), 1)
        self.assertEqual(parsed["hosts"][0]["addresses"], [{"addr": "192.0.2.1", "addrtype": "ipv4"}])

    def test_parse_nmap_xml_rejects_custom_doctype(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_bytes(b'<!DOCTYPE foo SYSTEM "file:///etc/passwd"><nmaprun></nmaprun>')
            with self.assertRaises(ET.ParseError) as caught:
                parse_nmap_xml(path)
        self.assertIn("Only the standard Nmap doctype is accepted", str(caught.exception))

    def test_parse_nmap_xml_rejects_entity_declarations(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_bytes(b'<nmaprun><!ENTITY payload "boom"></nmaprun>')
            with self.assertRaises(ET.ParseError):
                parse_nmap_xml(path)

    def test_parse_nmap_xml_rejects_oversized_documents(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            with path.open("wb") as handle:
                handle.truncate(64 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError) as caught:
                parse_nmap_xml(path)
        self.assertIn("64 MiB parser limit", str(caught.exception))

    def test_parse_nmap_xml_skips_closed_ports_and_missing_service(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_text(
                """<?xml version="1.0"?><nmaprun><host>
                <address addr="192.0.2.1" addrtype="ipv4"/>
                <ports>
                <port protocol="tcp" portid="443"><state state="open"/></port>
                <port protocol="tcp" portid="22"><state state="closed"/></port>
                <port protocol="tcp" portid="8080"><state state="filtered"/></port>
                <port protocol="tcp" portid="9000"><state state="open"/><script id="s" output="o"/></port>
                </ports></host></nmaprun>""",
                encoding="utf-8",
            )
            parsed = parse_nmap_xml(path)
        ports = parsed["hosts"][0]["open_ports"]
        self.assertEqual([entry["port"] for entry in ports], [443, 9000])
        self.assertEqual(ports[0]["service"], {})
        self.assertEqual(ports[1]["scripts"], [{"id": "s", "output": "o"}])

    def test_run_nmap_success_without_artifact_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            completed = ModuleResult(name="nmap")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertEqual(result.status, "error")
        self.assertIn("did not produce the required nmap.xml artifact", result.error)

    def test_run_nmap_malformed_xml_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            (Path(directory) / "nmap.xml").write_text("this is not xml", encoding="utf-8")
            completed = ModuleResult(name="nmap")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertEqual(result.status, "error")
        self.assertIn("xml_parse_error", result.data)
        self.assertIn("Nmap XML parsing failed", result.error)

    def test_run_nmap_parses_valid_artifact(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            (Path(directory) / "nmap.xml").write_text(
                """<?xml version="1.0"?><nmaprun><host>
                <address addr="192.0.2.1" addrtype="ipv4"/>
                <ports><port protocol="tcp" portid="443"><state state="open"/></port></ports>
                </host></nmaprun>""",
                encoding="utf-8",
            )
            completed = ModuleResult(name="nmap")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.data["hosts"]), 1)
        self.assertIn("1 open TCP port(s) parsed", result.summary)

    def test_run_nmap_oniux_adds_synthetic_address_note(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory), transport="oniux")
            (Path(directory) / "nmap.xml").write_text(
                """<?xml version="1.0"?><nmaprun><host>
                <address addr="192.0.2.1" addrtype="ipv4"/>
                </host></nmaprun>""",
                encoding="utf-8",
            )
            completed = ModuleResult(name="nmap")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertIn("address_note", result.data)
        self.assertIn("synthetic onionmasq mappings", result.data["address_note"])

    def test_run_nmap_keeps_error_status_when_tool_failed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            (Path(directory) / "nmap.xml").write_text(
                """<?xml version="1.0"?><nmaprun><host/></nmaprun>""",
                encoding="utf-8",
            )
            completed = ModuleResult(name="nmap")
            completed.finish("error", error="nmap exited with status 1")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "nmap exited with status 1")
        self.assertEqual(len(result.data["hosts"]), 1)
        self.assertEqual(result.data["hosts"][0]["open_ports"], [])

    def test_run_nmap_failed_tool_with_malformed_xml_keeps_original_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            (Path(directory) / "nmap.xml").write_text("<nmaprun><host>", encoding="utf-8")
            completed = ModuleResult(name="nmap")
            completed.finish("error", error="nmap exited with status 1")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nmap(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "nmap exited with status 1")
        self.assertIn("xml_parse_error", result.data)


# --------------------------------------------------------------------------- #
# modules.parse_json_lines and discovery filtering
# --------------------------------------------------------------------------- #


class DeepJsonLinesTests(unittest.TestCase):
    def test_missing_file_returns_empty_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            findings, errors, truncated = parse_json_lines(Path(directory) / "absent.jsonl")
        self.assertEqual(findings, [])
        self.assertEqual(errors, 0)
        self.assertFalse(truncated)

    def test_blank_lines_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.jsonl"
            path.write_text('\n   \n{"id":"one"}\n', encoding="utf-8")
            findings, errors, truncated = parse_json_lines(path)
        self.assertEqual([entry["id"] for entry in findings], ["one"])
        self.assertEqual(errors, 0)
        self.assertFalse(truncated)

    def test_non_object_json_counts_as_parse_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.jsonl"
            path.write_text('[1, 2, 3]\n"text"\n', encoding="utf-8")
            findings, errors, truncated = parse_json_lines(path)
        self.assertEqual(findings, [])
        self.assertEqual(errors, 2)
        self.assertFalse(truncated)

    def test_max_findings_limit_sets_truncated_flag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.jsonl"
            path.write_text('{"id":"one"}\n{"id":"two"}\n', encoding="utf-8")
            findings, errors, truncated = parse_json_lines(path, max_findings=1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(errors, 0)
        self.assertTrue(truncated)

    def test_max_bytes_limit_truncates_payload(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.jsonl"
            path.write_text('{"id":"one"}\n{"id":"two"}\n', encoding="utf-8")
            findings, errors, truncated = parse_json_lines(path, max_bytes=12)
        self.assertTrue(truncated)
        self.assertEqual([entry["id"] for entry in findings], ["one"])
        self.assertEqual(errors, 0)

    def test_missing_directory_target_does_not_raise(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nested" / "findings.jsonl"
            findings, errors, truncated = parse_json_lines(path)
        self.assertEqual((findings, errors, truncated), ([], 0, False))


class DeepDiscoveryFilteringTests(_DeepTestCase):
    def _successful_result(self, name: str) -> ModuleResult:
        completed = ModuleResult(name=name)
        completed.finish("success")
        return completed

    def test_subfinder_filters_out_of_scope_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, scope=Scope(domains={"example.com"}))
            (root / "subfinder.json").write_text(
                '{"host": "example.com"}\n'
                '{"host": "out.test"}\n'
                '{"domain": "example.com"}\n'
                '{"name": "example.com"}\n'
                '{"host": 12345}\n'
                "not-json\n",
                encoding="utf-8",
            )
            with patch("scope_scanner.modules.run_command", return_value=self._successful_result("subfinder")):
                result = run_subfinder(context)
        self.assertEqual(result.data["out_of_scope_dropped"], 1)
        self.assertEqual(result.data["parse_errors"], 1)
        self.assertEqual(len(result.data["records"]), 4)
        self.assertIn("4 in-scope record(s), 1 dropped", result.summary)

    def test_subfinder_drops_records_with_unparsable_host(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, scope=Scope(domains={"example.com"}))
            (root / "subfinder.json").write_text('{"host": "bad host!"}\n', encoding="utf-8")
            with patch("scope_scanner.modules.run_command", return_value=self._successful_result("subfinder")):
                result = run_subfinder(context)
        self.assertEqual(result.data["out_of_scope_dropped"], 1)
        self.assertEqual(result.data["records"], [])

    def test_subfinder_keeps_all_records_without_scope(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root)
            (root / "subfinder.json").write_text('{"host": "anything.test"}\n', encoding="utf-8")
            with patch("scope_scanner.modules.run_command", return_value=self._successful_result("subfinder")):
                result = run_subfinder(context)
        self.assertEqual(result.data["out_of_scope_dropped"], 0)
        self.assertEqual(len(result.data["records"]), 1)

    def test_subfinder_without_artifact_reports_empty_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory))
            with patch("scope_scanner.modules.run_command", return_value=self._successful_result("subfinder")):
                result = run_subfinder(context)
        self.assertEqual(result.data["records"], [])
        self.assertFalse(result.data["truncated"])
        self.assertIn("0 in-scope record(s), 0 dropped", result.summary)

    def test_dnsx_filters_out_of_scope_records(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, scope=Scope(domains={"example.com"}))
            (root / "dnsx.json").write_text(
                '{"host": "example.com", "a": ["93.184.216.34"]}\n{"host": "evil.test"}\n',
                encoding="utf-8",
            )
            with patch("scope_scanner.modules.run_command", return_value=self._successful_result("dnsx")):
                result = run_dnsx(context)
        self.assertEqual(result.data["out_of_scope_dropped"], 1)
        self.assertEqual(len(result.data["records"]), 1)

    def test_discovery_summary_is_not_overwritten_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root)
            (root / "subfinder.json").write_text('{"host": "example.com"}\n', encoding="utf-8")
            failed = ModuleResult(name="subfinder")
            failed.finish("error", error="tool failed")
            with patch("scope_scanner.modules.run_command", return_value=failed):
                result = run_subfinder(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.summary, "")
        self.assertEqual(len(result.data["records"]), 1)


# --------------------------------------------------------------------------- #
# modules.run_nikto
# --------------------------------------------------------------------------- #


class DeepNiktoTests(_DeepTestCase):
    def test_nikto_missing_artifact_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = self.context(output_dir=Path(directory), profile="deep")
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.status, "error")
        self.assertIn("did not produce the required nikto.json artifact", result.error)

    def test_nikto_malformed_json_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            (root / "nikto.json").write_text("{not json", encoding="utf-8")
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.status, "error")
        self.assertIn("json_parse_error", result.data)
        self.assertIn("Nikto JSON parsing failed", result.error)

    def test_nikto_wrong_json_shape_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            (root / "nikto.json").write_text('{"scans": []}', encoding="utf-8")
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.status, "error")
        self.assertIn("json_parse_error", result.data)

    def test_nikto_oversized_artifact_becomes_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            with (root / "nikto.json").open("wb") as handle:
                handle.truncate(32 * 1024 * 1024 + 1)
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.status, "error")
        self.assertIn("32 MiB parser limit", result.data["json_parse_error"])

    def test_nikto_success_without_vulnerabilities(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            (root / "nikto.json").write_text('[{"vulnerabilities": []}]', encoding="utf-8")
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["finding_count"], 0)
        self.assertIn("0 finding(s)", result.summary)

    def test_nikto_failed_tool_keeps_error_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            (root / "nikto.json").write_text('[{"vulnerabilities": [{"id": "x"}]}]', encoding="utf-8")
            failed = ModuleResult(name="nikto")
            failed.finish("error", error="nikto crashed")
            with patch("scope_scanner.modules.run_command", return_value=failed):
                result = run_nikto(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "nikto crashed")
        self.assertEqual(result.data["finding_count"], 1)


# --------------------------------------------------------------------------- #
# Active opt-in and command builders
# --------------------------------------------------------------------------- #


class DeepActiveOptInTests(_DeepTestCase):
    def test_active_modules_are_skipped_without_opt_in(self) -> None:
        for name in ("nuclei-http", "nuclei-https", "nikto"):
            with self.subTest(module=name):
                module = next(item for item in available_modules(self.context(profile="deep")) if item.name == name)
                result = execute_module(module, self.context(profile="deep"))
                self.assertEqual(result.status, "skipped")
                self.assertIn("--active", result.error)

    def test_active_modules_run_when_opted_in(self) -> None:
        calls: list[ScanContext] = []

        def fake_execute(context: ScanContext) -> ModuleResult:
            calls.append(context)
            result = ModuleResult(name="nikto")
            result.finish("success", summary="ran")
            return result

        module = ScanModule("nikto", "deep", "nikto", False, fake_execute)
        context = self.context(profile="deep", active=True, binary_paths={"nikto": "/usr/bin/nikto"})
        result = execute_module(module, context)
        self.assertEqual(result.status, "success")
        self.assertEqual(len(calls), 1)

    def test_available_modules_respect_profile_ranking(self) -> None:
        quick_names = {module.name for module in available_modules(self.context(profile="quick"))}
        self.assertIn("nmap", quick_names)
        self.assertNotIn("httpx", quick_names)
        self.assertNotIn("nikto", quick_names)
        standard_names = {module.name for module in available_modules(self.context(profile="standard"))}
        self.assertIn("httpx", standard_names)
        self.assertNotIn("nuclei-http", standard_names)


class DeepCommandBuilderTests(_DeepTestCase):
    def test_nmap_command_uses_configured_binary(self) -> None:
        context = self.context(binary_paths={"nmap": "/opt/nmap/bin/nmap"})
        self.assertEqual(nmap_command(context)[0], "/opt/nmap/bin/nmap")

    def test_nmap_command_replaces_domain_with_approved_addresses(self) -> None:
        context = self.context(approved_addresses=["93.184.216.34", "8.8.8.8"])
        command = nmap_command(context)
        self.assertIn("-n", command)
        self.assertIn("8.8.8.8", command)
        self.assertIn("93.184.216.34", command)
        self.assertNotIn("example.com", command)

    def test_nmap_command_keeps_domain_without_approved_addresses(self) -> None:
        command = nmap_command(self.context())
        self.assertNotIn("-n", command)
        self.assertIn("example.com", command)

    def test_nmap_command_oniux_disables_reverse_dns(self) -> None:
        command = nmap_command(self.context(transport="oniux"))
        self.assertIn("-n", command)

    def test_nmap_command_ipv6_target_adds_v6_flag(self) -> None:
        command = nmap_command(self.context(target="2001:db8::1", kind="ip"))
        self.assertIn("-6", command)

    def test_nmap_command_quick_profile_options(self) -> None:
        command = nmap_command(self.context(profile="quick"))
        self.assertEqual(command[command.index("--top-ports") + 1], "100")
        self.assertIn("-sV", command)
        self.assertNotIn("-p-", command)
        self.assertNotIn("--script", command)

    def test_nmap_command_standard_profile_options(self) -> None:
        command = nmap_command(self.context(profile="standard"))
        self.assertEqual(command[command.index("--top-ports") + 1], "1000")
        self.assertIn("-sV", command)
        self.assertNotIn("-p-", command)
        self.assertEqual(
            command[command.index("--script") + 1],
            "default and not external and not broadcast",
        )

    def test_nmap_command_deep_profile_options(self) -> None:
        command = nmap_command(self.context(profile="deep"))
        self.assertIn("-p-", command)
        self.assertIn("-sV", command)
        self.assertNotIn("--top-ports", command)
        self.assertEqual(
            command[command.index("--script") + 1],
            "default and not external and not broadcast",
        )

    def test_nmap_command_output_and_timeouts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = nmap_command(self.context(output_dir=root, timeout=60))
            self.assertEqual(command[command.index("-oX") + 1], str(root / "nmap.xml"))
            self.assertEqual(command[command.index("--host-timeout") + 1], "50s")
            self.assertEqual(command[command.index("--script-timeout") + 1], "45s")

    def test_nmap_command_host_timeout_has_lower_bound(self) -> None:
        command = nmap_command(self.context(timeout=5))
        self.assertEqual(command[command.index("--host-timeout") + 1], "1s")

    def test_nikto_command_builder(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(
                output_dir=root,
                profile="deep",
                timeout=60,
                binary_paths={"nikto": "/usr/bin/nikto"},
            )
            command = nikto_command(context)
            self.assertEqual(command[0], "/usr/bin/nikto")
            self.assertEqual(command[command.index("-h") + 1], "example.com")
            self.assertEqual(command[command.index("-maxtime") + 1], "50s")
            self.assertEqual(command[command.index("-output") + 1], str(root / "nikto.json"))
            self.assertEqual(command[command.index("-Format") + 1], "json")
            self.assertIn("-nointeractive", command)
            self.assertIn("-nocheck", command)

    def test_nikto_command_maxtime_lower_bound(self) -> None:
        command = nikto_command(self.context(profile="deep", timeout=2))
        self.assertEqual(command[command.index("-maxtime") + 1], "1s")

    def test_httpx_command_builder(self) -> None:
        captured: list[list[str]] = []

        def fake_run_command(name, command, output_dir, timeout, max_output_bytes):  # noqa: ANN001
            captured.append(command)
            result = ModuleResult(name=name)
            result.finish("success")
            return result

        context = self.context(timeout=60)
        with patch("scope_scanner.modules.run_command", side_effect=fake_run_command):
            run_httpx(context)
        command = captured[0]
        self.assertEqual(command[command.index("-u") + 1], "example.com")
        self.assertEqual(command[command.index("-timeout") + 1], "20")
        self.assertIn("-json", command)
        self.assertIn("-silent", command)

    def test_dnsx_command_builder(self) -> None:
        captured: list[list[str]] = []

        def fake_run_command(name, command, output_dir, timeout, max_output_bytes):  # noqa: ANN001
            captured.append(command)
            result = ModuleResult(name=name)
            result.finish("success")
            return result

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root)
            with patch("scope_scanner.modules.run_command", side_effect=fake_run_command):
                run_dnsx(context)
        command = captured[0]
        self.assertEqual(command[command.index("-l") + 1], "example.com")
        self.assertNotIn("-d", command)
        self.assertEqual(command[command.index("-o") + 1], str(root / "dnsx.json"))
        for flag in ("-a", "-aaaa", "-cname", "-mx", "-txt", "-json"):
            self.assertIn(flag, command)

    def test_testssl_command_builder_and_unreachable_stderr(self) -> None:
        captured: list[list[str]] = []

        def fake_run_command(name, command, output_dir, timeout, max_output_bytes):  # noqa: ANN001
            captured.append(command)
            result = ModuleResult(name=name)
            result.finish("error", error="testssl failed")
            return result

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root)
            (root / "testssl.stderr.txt").write_text("Can't connect to 93.184.216.34:443", encoding="utf-8")
            with patch("scope_scanner.modules.run_command", side_effect=fake_run_command):
                result = run_testssl(context)
        command = captured[0]
        self.assertEqual(command[command.index("--jsonfile") + 1], str(root / "testssl.json"))
        self.assertEqual(result.status, "skipped")
        self.assertIn("not reachable on TCP 443", result.summary)

    def test_testssl_error_without_special_stderr_stays_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root)
            (root / "testssl.stderr.txt").write_text("unexpected failure", encoding="utf-8")
            failed = ModuleResult(name="testssl")
            failed.finish("error", error="testssl failed")
            with patch("scope_scanner.modules.run_command", return_value=failed):
                result = run_testssl(context)
        self.assertEqual(result.status, "error")

    def test_nuclei_command_builder_and_truncation_note(self) -> None:
        captured: list[list[str]] = []

        def fake_run_command(name, command, output_dir, timeout, max_output_bytes):  # noqa: ANN001
            captured.append(command)
            result = ModuleResult(name=name)
            result.finish("success")
            return result

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep", nuclei_rate=10)
            with (
                patch("scope_scanner.modules.run_command", side_effect=fake_run_command),
                patch(
                    "scope_scanner.modules.parse_json_lines",
                    return_value=([{"id": "finding"}], 1, True),
                ),
            ):
                result = run_nuclei_http(context)
            command = captured[0]
            self.assertEqual(command[command.index("-u") + 1], "http://example.com")
            self.assertEqual(command[command.index("-rate-limit") + 1], "10")
            self.assertEqual(command[command.index("-o") + 1], str(root / "nuclei-http.jsonl"))
        self.assertTrue(result.data["truncated"])
        self.assertIn("Full findings remain", result.data["note"])
        self.assertEqual(result.data["parse_errors"], 1)

    def test_nuclei_partial_findings_summary_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            context = self.context(output_dir=root, profile="deep")
            failed = ModuleResult(name="nuclei-http")
            failed.finish("error", error="nuclei crashed")
            with (
                patch("scope_scanner.modules.run_command", return_value=failed),
                patch(
                    "scope_scanner.modules.parse_json_lines",
                    return_value=([{"id": "finding"}], 0, False),
                ),
            ):
                result = run_nuclei_http(context)
        self.assertEqual(result.status, "error")
        self.assertIn("Partial Nuclei artifacts retained", result.summary)

    def test_format_url_host_variants(self) -> None:
        self.assertEqual(format_url_host("192.0.2.1"), "192.0.2.1")
        self.assertEqual(format_url_host("2001:db8::1"), "[2001:db8::1]")
        self.assertEqual(format_url_host("example.com"), "example.com")


if __name__ == "__main__":
    unittest.main()
