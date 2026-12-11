"""Comprehensive, network-free coverage for the deep DNS and TLS auditors.

Every HTTPS, DNS, socket, subprocess, and discovery-store interaction is
replaced with deterministic test doubles.  The tests never contact a resolver,
certificate-transparency service, TLS endpoint, or subprocess.
"""

from __future__ import annotations

import http.client
import json
import ssl
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from scope_scanner.discovery import DiscoveryStore
from scope_scanner.dns_audit import (
    _RECORD_TYPES,
    _confirm_dangling,
    _dangling_candidates,
    _query,
    run_dns_audit,
)
from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope, ScopeError
from scope_scanner.tls_audit import (
    _certificate_metadata,
    _fetch_ct_names,
    _legacy_protocol_accepted,
    _tls_probe,
    run_tls_audit,
)


class _FakeResponse:
    def __init__(self, status: int = 200, body: bytes = b"") -> None:
        self.status = status
        self._body = body

    def read(self, limit: int | None = None) -> bytes:
        if limit is None:
            return self._body
        return self._body[:limit]


class _FakeConnection:
    def __init__(
        self,
        response: _FakeResponse | None = None,
        request_error: BaseException | None = None,
    ) -> None:
        self.response = response if response is not None else _FakeResponse()
        self.request_error = request_error
        self.requested: tuple[str, str, dict[str, str] | None] | None = None
        self.closed = False

    def request(self, method: str, url: str, headers: dict[str, str] | None = None) -> None:
        if self.request_error is not None:
            raise self.request_error
        self.requested = (method, url, headers)

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


class _FakeRawSocket:
    def __init__(self) -> None:
        self.timeout: float | None = None
        self.closed = False

    def settimeout(self, value: float | None) -> None:
        self.timeout = value

    def __enter__(self) -> _FakeRawSocket:
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:  # noqa: ANN001
        self.closed = True
        return False


class _FakeTLSSocket:
    def __init__(
        self,
        certificate: bytes | None,
        version: str = "TLSv1.3",
        cipher: tuple[str, str, int] = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
    ) -> None:
        self.certificate = certificate
        self._version = version
        self._cipher = cipher
        self.closed = False

    def getpeercert(self, binary_form: bool = False) -> bytes | None:
        return self.certificate

    def version(self) -> str:
        return self._version

    def cipher(self) -> tuple[str, str, int]:
        return self._cipher

    def __enter__(self) -> _FakeTLSSocket:
        return self

    def __exit__(self, exc_type, exc, traceback) -> bool:  # noqa: ANN001
        self.closed = True
        return False


class _FakeTLSContext:
    def __init__(self, tls_socket: _FakeTLSSocket) -> None:
        self.tls_socket = tls_socket
        self.check_hostname = True
        self.verify_mode: ssl.VerifyMode | None = None
        self.server_hostname: str | None = None

    def wrap_socket(self, sock, server_hostname: str | None = None) -> _FakeTLSSocket:  # noqa: ANN001
        self.server_hostname = server_hostname
        return self.tls_socket


class _FakeLegacyTLSContext:
    def __init__(self, protocol: int) -> None:
        self.protocol = protocol
        self.check_hostname = True
        self.verify_mode: ssl.VerifyMode | None = None
        self.minimum_version: ssl.TLSVersion | None = None
        self.maximum_version: ssl.TLSVersion | None = None
        self.server_hostname: str | None = None
        self.wrap_error: BaseException | None = None

    def wrap_socket(self, sock, server_hostname: str | None = None) -> _FakeTLSSocket:  # noqa: ANN001
        self.server_hostname = server_hostname
        if self.wrap_error is not None:
            raise self.wrap_error
        return _FakeTLSSocket(b"peer-certificate")


class _AuditTestCase(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self._temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary_directory.cleanup)
        self.output_dir = Path(self._temporary_directory.name)

    def context(
        self,
        target: str = "example.com",
        *,
        target_kind: str = "domain",
        profile: str = "standard",
        timeout: int = 60,
        binary_paths: dict[str, str] | None = None,
        approved_addresses: list[str] | None = None,
        discoveries: DiscoveryStore | None = None,
    ) -> ScanContext:
        return ScanContext(
            target=target,
            target_kind=target_kind,
            profile=profile,
            transport="direct",
            output_dir=self.output_dir,
            timeout=timeout,
            binary_paths=binary_paths if binary_paths is not None else {},
            approved_addresses=approved_addresses if approved_addresses is not None else [],
            discoveries=discoveries,
        )


def _certificate_der(
    *,
    subject_cn: str = "example.com",
    issuer_cn: str = "Example CA",
    self_signed: bool = False,
    expired: bool = False,
    include_san: bool = True,
) -> bytes:
    """Build a deterministic Ed25519 certificate for metadata tests."""

    issuer_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    subject_key = issuer_key if self_signed else Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=10))
        .not_valid_after(now - timedelta(days=2) if expired else now + timedelta(days=365))
    )
    if include_san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName("www.example.com"), x509.DNSName("example.com")]),
            critical=False,
        )
    certificate = builder.sign(issuer_key, None)
    return certificate.public_bytes(serialization.Encoding.DER)


class DnsQueryTests(_AuditTestCase):
    def _connection(
        self,
        status: int = 200,
        payload: bytes = b"{}",
        request_error: BaseException | None = None,
    ) -> _FakeConnection:
        return _FakeConnection(
            response=_FakeResponse(status=status, body=payload),
            request_error=request_error,
        )

    def test_query_supports_every_record_type_and_filters_by_dns_type(self) -> None:
        expected_types = {
            "A": 1,
            "AAAA": 28,
            "CNAME": 5,
            "MX": 15,
            "NS": 2,
            "TXT": 16,
        }
        self.assertEqual(_RECORD_TYPES, expected_types)

        for record_type, dns_type in expected_types.items():
            with self.subTest(record_type=record_type):
                payload = json.dumps(
                    {
                        "Answer": [
                            {"type": dns_type, "name": "example.com.", "data": f"answer-{record_type}"},
                            {"type": 99, "name": "example.com.", "data": "wrong-type"},
                            "not-an-answer",
                        ]
                    }
                ).encode()
                connection = self._connection(payload=payload)
                with patch(
                    "scope_scanner.dns_audit.http.client.HTTPSConnection",
                    return_value=connection,
                ) as constructor:
                    answers = _query("example.com", record_type, 7)

                self.assertEqual(
                    answers,
                    [{"type": dns_type, "name": "example.com.", "data": f"answer-{record_type}"}],
                )
                constructor.assert_called_once()
                self.assertEqual(constructor.call_args.args[0], "dns.google")
                self.assertEqual(constructor.call_args.args[1], 443)
                self.assertEqual(constructor.call_args.kwargs["timeout"], 7)
                method, path, headers = connection.requested or ("", "", None)
                self.assertEqual(method, "GET")
                self.assertIn("name=example.com", path)
                self.assertIn(f"type={record_type}", path)
                self.assertEqual(headers["Accept"], "application/dns-json")
                self.assertTrue(connection.closed)

    def test_query_rejects_non_200_http_response(self) -> None:
        connection = self._connection(status=429, payload=b"{}")
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "A", 3)
        self.assertIn("DoH A returned HTTP 429", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_query_rejects_non_object_json_document(self) -> None:
        connection = self._connection(payload=b'["unexpected"]')
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "AAAA", 3)
        self.assertIn("Invalid DoH AAAA response", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_query_rejects_non_list_answers_field(self) -> None:
        connection = self._connection(payload=b'{"Answer": {"type": 1}}')
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "TXT", 3)
        self.assertIn("Invalid DoH TXT response", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_query_wraps_malformed_json(self) -> None:
        connection = self._connection(payload=b"<html>not json</html>")
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "MX", 3)
        self.assertIn("DoH MX failed: JSONDecodeError", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_query_wraps_network_errors(self) -> None:
        connection = self._connection(request_error=OSError("network unreachable"))
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "NS", 3)
        self.assertIn("DoH NS failed: OSError: network unreachable", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_query_wraps_http_protocol_errors(self) -> None:
        connection = self._connection(request_error=http.client.HTTPException("bad gateway"))
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _query("example.com", "CNAME", 3)
        self.assertIn("DoH CNAME failed: HTTPException: bad gateway", str(caught.exception))
        self.assertTrue(connection.closed)


class DanglingConfirmationTests(_AuditTestCase):
    def test_provider_marker_confirms_dangling_cname(self) -> None:
        connection = _FakeConnection(
            response=_FakeResponse(
                status=404,
                body=b"<html>There isn't a GitHub Pages site here.</html>",
            )
        )
        candidate = {
            "source": "blog.example.com",
            "destination": "user.github.io",
            "provider": "GitHub Pages",
        }
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection) as constructor:
            result = _confirm_dangling(candidate, 5)

        self.assertEqual(result["confirmation"], "provider-confirmed-candidate")
        self.assertEqual(result["http_status"], 404)
        self.assertNotIn("error", result)
        self.assertEqual(constructor.call_args.args[0], "blog.example.com")
        method, path, headers = connection.requested or ("", "", None)
        self.assertEqual(method, "GET")
        self.assertEqual(path, "/")
        self.assertEqual(headers["Host"], "blog.example.com")
        self.assertTrue(connection.closed)

    def test_not_found_marker_on_410_confirms_dangling_cname(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(status=410, body=b"<h1>Not Found</h1>"))
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            result = _confirm_dangling(
                {"source": "app.example.com", "destination": "gone.herokuapp.com", "provider": "Heroku"},
                5,
            )
        self.assertEqual(result["confirmation"], "provider-confirmed-candidate")
        self.assertEqual(result["http_status"], 410)
        self.assertTrue(connection.closed)

    def test_bare_404_is_only_an_http_candidate(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(status=404, body=b"empty"))
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            result = _confirm_dangling(
                {"source": "app.example.com", "destination": "gone.herokuapp.com", "provider": "Heroku"},
                5,
            )
        self.assertEqual(result["confirmation"], "http-404-candidate")
        self.assertEqual(result["http_status"], 404)
        self.assertTrue(connection.closed)

    def test_non_404_response_remains_unverified(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(status=200, body=b"Not Found"))
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            result = _confirm_dangling(
                {"source": "app.example.com", "destination": "gone.herokuapp.com", "provider": "Heroku"},
                5,
            )
        self.assertEqual(result["confirmation"], "unverified")
        self.assertEqual(result["http_status"], 200)
        self.assertTrue(connection.closed)

    def test_confirmation_error_is_recorded_without_masking_candidate(self) -> None:
        connection = _FakeConnection(request_error=OSError("connection refused"))
        candidate = {
            "source": "app.example.com",
            "destination": "gone.herokuapp.com",
            "provider": "Heroku",
        }
        with patch("scope_scanner.dns_audit.http.client.HTTPSConnection", return_value=connection):
            result = _confirm_dangling(candidate, 5)
        self.assertEqual(result["confirmation"], "unverified")
        self.assertIn("OSError: connection refused", result["error"])
        self.assertEqual(result["source"], candidate["source"])
        self.assertTrue(connection.closed)


class DanglingCandidateTests(unittest.TestCase):
    def test_provider_fingerprints_are_detected_and_names_are_normalized(self) -> None:
        records = {
            "CNAME": [
                {"name": "blog.example.com.", "data": "user.github.io."},
                {"name": "api.example.com.", "data": "service.herokuapp.com."},
                {"name": "files.example.com.", "data": "bucket.s3.amazonaws.com."},
                {"name": "web.example.com.", "data": "site.azurewebsites.net."},
                {"name": "legacy.example.com.", "data": "app.cloudapp.net."},
                {"name": "shop.example.com.", "data": "store.myshopify.com."},
                {"name": "other.example.com.", "data": "provider.example.net."},
            ]
        }
        candidates = _dangling_candidates(records)
        self.assertEqual(
            [(entry["provider"], entry["source"], entry["destination"]) for entry in candidates],
            [
                ("GitHub Pages", "blog.example.com", "user.github.io"),
                ("Heroku", "api.example.com", "service.herokuapp.com"),
                ("AWS/S3", "files.example.com", "bucket.s3.amazonaws.com"),
                ("Azure Web Apps", "web.example.com", "site.azurewebsites.net"),
                ("Azure Cloud Service", "legacy.example.com", "app.cloudapp.net"),
                ("Shopify", "shop.example.com", "store.myshopify.com"),
            ],
        )


class RunDnsAuditTests(_AuditTestCase):
    @staticmethod
    def _query_success(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
        del timeout
        answers = {
            "A": [{"type": 1, "name": "example.com.", "data": "192.0.2.10"}],
            "AAAA": [{"type": 28, "name": "example.com.", "data": "2001:db8::10"}],
            "CNAME": [{"type": 5, "name": "blog.example.com.", "data": "alias.example.net."}],
            "MX": [{"type": 15, "name": "example.com.", "data": "mail.example.com."}],
            "NS": [{"type": 2, "name": "example.com.", "data": "ns1.example.com."}],
            "TXT": [
                {"type": 16, "name": "example.com.", "data": "v=spf1 include:_spf.example.com ~all"},
                {"type": 16, "name": "example.com.", "data": "unrelated text"},
            ],
        }
        if target == "_dmarc.example.com":
            return [
                {"type": 16, "name": "_dmarc.example.com.", "data": "v=DMARC1; p=reject"},
                {"type": 16, "name": "_dmarc.example.com.", "data": "not-dmarc"},
            ]
        return answers.get(record_type, [])

    def test_success_extracts_records_spf_dmarc_axfr_and_discoveries(self) -> None:
        context = self.context(binary_paths={"dig": "/usr/bin/dig"})
        command_result = ModuleResult(name="dns-axfr-ns1.example.com")
        command_result.stdout_file = "dns-axfr-ns1.example.com.stdout.txt"
        command_result.finish("success")

        with (
            patch("scope_scanner.dns_audit._query", side_effect=self._query_success) as query,
            patch("scope_scanner.dns_audit._confirm_dangling") as confirm,
            patch("scope_scanner.dns_audit.run_command", return_value=command_result) as command,
        ):
            result = run_dns_audit(context)

        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["resolver"], "dns.google/resolve")
        self.assertEqual(result.data["spf"], ["v=spf1 include:_spf.example.com ~all"])
        self.assertEqual(result.data["dmarc"], ["v=DMARC1; p=reject"])
        self.assertEqual(result.data["errors"], [])
        self.assertEqual(result.data["dangling_cname_candidates"], [])
        self.assertEqual(
            result.data["axfr"],
            [
                {
                    "server": "ns1.example.com",
                    "status": "success",
                    "output_file": "dns-axfr-ns1.example.com.stdout.txt",
                }
            ],
        )
        self.assertIn("7 records", result.summary)
        self.assertIn("0 dangling candidate(s)", result.summary)

        self.assertEqual(
            [entry.args[1] for entry in query.call_args_list],
            ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "TXT"],
        )
        self.assertEqual(query.call_args_list[-1].args[0], "_dmarc.example.com")
        self.assertEqual(query.call_args_list[-1].args[1], "TXT")
        confirm.assert_not_called()
        command.assert_called_once()
        self.assertEqual(
            command.call_args.args[1],
            [
                "/usr/bin/dig",
                "@ns1.example.com",
                "example.com",
                "AXFR",
                "+time=10",
                "+tries=1",
            ],
        )

        discoveries_by_kind: dict[str, list[dict[str, Any]]] = {}
        for discovery in result.discoveries:
            discoveries_by_kind.setdefault(discovery["kind"], []).append(discovery)
        self.assertEqual(
            [(entry["value"], entry["metadata"]["record_type"]) for entry in discoveries_by_kind["ip"]],
            [("192.0.2.10", "A"), ("2001:db8::10", "AAAA")],
        )
        self.assertEqual(
            [(entry["value"], entry["metadata"]["record_type"]) for entry in discoveries_by_kind["domain"]],
            [
                ("alias.example.net", "CNAME"),
                ("mail.example.com", "MX"),
                ("ns1.example.com", "NS"),
            ],
        )
        self.assertNotIn("waf-signal", discoveries_by_kind)

    def test_partial_query_errors_are_reported_but_audit_succeeds(self) -> None:
        def query(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
            del timeout
            if record_type == "AAAA":
                raise ScopeError("DoH AAAA failed: OSError: temporary failure")
            if target.startswith("_dmarc."):
                return []
            if record_type == "A":
                return [{"type": 1, "data": "192.0.2.20"}]
            return []

        with (
            patch("scope_scanner.dns_audit._query", side_effect=query),
            patch("scope_scanner.dns_audit.shutil.which", return_value=None),
        ):
            result = run_dns_audit(self.context())

        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["errors"], ["DoH AAAA failed: OSError: temporary failure"])
        self.assertEqual(result.data["records"]["AAAA"], [])
        self.assertEqual(result.data["records"]["A"], [{"type": 1, "data": "192.0.2.20"}])

    def test_all_query_failures_produce_error_result(self) -> None:
        def query(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
            del target, record_type, timeout
            raise ScopeError("resolver unavailable")

        with (
            patch("scope_scanner.dns_audit._query", side_effect=query),
            patch("scope_scanner.dns_audit.shutil.which", return_value=None),
        ):
            result = run_dns_audit(self.context())

        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "; ".join(["resolver unavailable"] * 7))
        self.assertEqual(len(result.data["errors"]), 7)
        self.assertFalse(any(result.data["records"].values()))
        self.assertIn("0 records", result.summary)

    def test_axfr_uses_at_most_three_nameservers(self) -> None:
        def query(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
            del target, timeout
            if record_type == "NS":
                return [
                    {"type": 2, "data": "ns1.example.com."},
                    {"type": 2, "data": "ns2.example.com."},
                    {"type": 2, "data": "ns3.example.com."},
                    {"type": 2, "data": "ns4.example.com."},
                ]
            return []

        completed = ModuleResult(name="dns-axfr")
        completed.stdout_file = "dns-axfr.stdout.txt"
        completed.finish("success")
        with (
            patch("scope_scanner.dns_audit._query", side_effect=query),
            patch("scope_scanner.dns_audit.run_command", return_value=completed) as command,
        ):
            result = run_dns_audit(self.context(binary_paths={"dig": "/opt/dig"}))

        self.assertEqual(result.status, "success")
        self.assertEqual(command.call_count, 3)
        self.assertEqual(
            [entry.args[1][1] for entry in command.call_args_list],
            ["@ns1.example.com", "@ns2.example.com", "@ns3.example.com"],
        )
        self.assertEqual(len(result.data["axfr"]), 3)

    def test_axfr_is_omitted_when_dig_is_missing(self) -> None:
        def query(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
            del target, timeout
            if record_type == "NS":
                return [{"type": 2, "data": "ns1.example.com."}]
            return []

        with (
            patch("scope_scanner.dns_audit._query", side_effect=query),
            patch("scope_scanner.dns_audit.shutil.which", return_value=None) as which,
            patch("scope_scanner.dns_audit.run_command") as command,
        ):
            result = run_dns_audit(self.context())

        self.assertEqual(result.status, "success")
        which.assert_called_once_with("dig")
        command.assert_not_called()
        self.assertEqual(result.data["axfr"], [])

    def test_ip_target_is_skipped(self) -> None:
        with patch("scope_scanner.dns_audit._query") as query:
            result = run_dns_audit(self.context("192.0.2.30", target_kind="ip"))
        query.assert_not_called()
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.summary, "Deep DNS audit requires a domain target")
        self.assertIsNone(result.error)

    def test_expired_deadline_returns_timeout_before_queries(self) -> None:
        with patch("scope_scanner.dns_audit._query") as query:
            result = run_dns_audit(self.context(timeout=0))
        query.assert_not_called()
        self.assertEqual(result.status, "timeout")
        self.assertEqual(result.error, "DNS audit deadline exceeded")
        self.assertIsNone(result.data)


class CertificateMetadataTests(unittest.TestCase):
    def test_metadata_extracts_expired_self_signed_certificate_details(self) -> None:
        der = _certificate_der(
            subject_cn="example.com",
            issuer_cn="example.com",
            self_signed=True,
            expired=True,
        )
        metadata = _certificate_metadata(
            der,
            "TLSv1.2",
            ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2", 128),
            "not-verified",
        )

        self.assertEqual(len(metadata["sha256"]), 64)
        self.assertIn("CN=example.com", metadata["subject"])
        self.assertEqual(metadata["subject"], metadata["issuer"])
        self.assertEqual(metadata["san"], ["example.com", "www.example.com"])
        self.assertEqual(metadata["cn"], ["example.com"])
        self.assertTrue(metadata["expired"])
        self.assertTrue(metadata["self_signed_candidate"])
        self.assertEqual(metadata["protocol"], "TLSv1.2")
        self.assertEqual(metadata["cipher"][0], "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        self.assertEqual(metadata["chain_verification"], "not-verified")
        self.assertEqual(metadata["signature_hash"], None)
        self.assertTrue(metadata["not_before"].endswith("+00:00"))
        self.assertTrue(metadata["not_after"].endswith("+00:00"))

    def test_metadata_handles_valid_ca_signed_certificate_without_san(self) -> None:
        der = _certificate_der(
            subject_cn="leaf.example.com",
            issuer_cn="Example CA",
            self_signed=False,
            expired=False,
            include_san=False,
        )
        metadata = _certificate_metadata(der, None, None, "verified")

        self.assertEqual(metadata["san"], [])
        self.assertEqual(metadata["cn"], ["leaf.example.com"])
        self.assertFalse(metadata["expired"])
        self.assertFalse(metadata["self_signed_candidate"])
        self.assertIsNone(metadata["protocol"])
        self.assertIsNone(metadata["cipher"])
        self.assertEqual(metadata["chain_verification"], "verified")


class CertificateTransparencyTests(_AuditTestCase):
    def test_fetch_ct_names_normalizes_deduplicates_and_sorts(self) -> None:
        payload = json.dumps(
            [
                {"name_value": "*.WWW.Example.com.\napi.example.com"},
                {"name_value": "api.example.com"},
                {"name_value": "invalid domain"},
                {"name_value": ""},
                "not-an-object",
                {"other": "ignored"},
            ]
        ).encode()
        connection = _FakeConnection(response=_FakeResponse(body=payload))
        with patch(
            "scope_scanner.tls_audit.http.client.HTTPSConnection",
            return_value=connection,
        ) as constructor:
            names = _fetch_ct_names("example.com", 11)

        self.assertEqual(names, ["api.example.com", "www.example.com"])
        constructor.assert_called_once()
        self.assertEqual(constructor.call_args.args[0], "crt.sh")
        self.assertEqual(constructor.call_args.kwargs["timeout"], 11)
        method, path, headers = connection.requested or ("", "", None)
        self.assertEqual(method, "GET")
        self.assertIn("q=%25.example.com", path)
        self.assertTrue(path.endswith("&output=json"))
        self.assertEqual(headers["Accept"], "application/json")
        self.assertTrue(connection.closed)

    def test_fetch_ct_names_rejects_oversized_response(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(body=b"123456"))
        with patch("scope_scanner.tls_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _fetch_ct_names("example.com", 5, maximum_bytes=5)
        self.assertIn("CT response exceeds the 8 MiB parser limit", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_fetch_ct_names_rejects_non_200_status(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(status=503, body=b"{}"))
        with patch("scope_scanner.tls_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _fetch_ct_names("example.com", 5)
        self.assertIn("crt.sh returned HTTP 503", str(caught.exception))
        self.assertTrue(connection.closed)

    def test_fetch_ct_names_rejects_non_array_json(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(body=b'{"name": "example.com"}'))
        with patch("scope_scanner.tls_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _fetch_ct_names("example.com", 5)
        self.assertIn("CT response is not a JSON array", str(caught.exception))

    def test_fetch_ct_names_wraps_malformed_json(self) -> None:
        connection = _FakeConnection(response=_FakeResponse(body=b"not-json"))
        with patch("scope_scanner.tls_audit.http.client.HTTPSConnection", return_value=connection):
            with self.assertRaises(ScopeError) as caught:
                _fetch_ct_names("example.com", 5)
        self.assertIn("CT lookup failed: JSONDecodeError", str(caught.exception))

    def test_fetch_ct_names_wraps_network_and_http_errors(self) -> None:
        errors = [OSError("network unreachable"), http.client.HTTPException("bad gateway")]
        for error in errors:
            with self.subTest(error=type(error).__name__):
                connection = _FakeConnection(request_error=error)
                with patch("scope_scanner.tls_audit.http.client.HTTPSConnection", return_value=connection):
                    with self.assertRaises(ScopeError) as caught:
                        _fetch_ct_names("example.com", 5)
                self.assertIn(type(error).__name__, str(caught.exception))
                self.assertTrue(connection.closed)


class TlsProbeTests(_AuditTestCase):
    def test_probe_returns_verified_certificate_metadata(self) -> None:
        der = _certificate_der()
        raw_socket = _FakeRawSocket()
        tls_socket = _FakeTLSSocket(der)
        tls_context = _FakeTLSContext(tls_socket)
        with (
            patch("scope_scanner.tls_audit.socket.create_connection", return_value=raw_socket) as create,
            patch("scope_scanner.tls_audit.ssl.create_default_context", return_value=tls_context),
        ):
            metadata = _tls_probe("example.com", 9, verify=True)

        create.assert_called_once_with(("example.com", 443), timeout=9)
        self.assertEqual(raw_socket.timeout, 9)
        self.assertEqual(tls_context.server_hostname, "example.com")
        self.assertTrue(tls_context.check_hostname)
        self.assertEqual(metadata["protocol"], "TLSv1.3")
        self.assertEqual(metadata["cipher"][0], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(metadata["chain_verification"], "verified")
        self.assertEqual(len(metadata["sha256"]), 64)
        self.assertTrue(raw_socket.closed)
        self.assertTrue(tls_socket.closed)

    def test_probe_disables_hostname_and_certificate_verification_when_requested(self) -> None:
        der = _certificate_der()
        tls_context = _FakeTLSContext(_FakeTLSSocket(der))
        with (
            patch("scope_scanner.tls_audit.socket.create_connection", return_value=_FakeRawSocket()),
            patch("scope_scanner.tls_audit.ssl.create_default_context", return_value=tls_context),
        ):
            metadata = _tls_probe("example.com", 4, verify=False)
        self.assertFalse(tls_context.check_hostname)
        self.assertEqual(tls_context.verify_mode, ssl.CERT_NONE)
        self.assertEqual(metadata["chain_verification"], "not-verified")

    def test_probe_rejects_peer_without_certificate(self) -> None:
        tls_socket = _FakeTLSSocket(None)
        tls_context = _FakeTLSContext(tls_socket)
        with (
            patch("scope_scanner.tls_audit.socket.create_connection", return_value=_FakeRawSocket()),
            patch("scope_scanner.tls_audit.ssl.create_default_context", return_value=tls_context),
        ):
            with self.assertRaises(ScopeError) as caught:
                _tls_probe("example.com", 4, verify=False)
        self.assertIn("TLS peer supplied no certificate", str(caught.exception))
        self.assertTrue(tls_socket.closed)

    def test_probe_propagates_connection_failure(self) -> None:
        with (
            patch(
                "scope_scanner.tls_audit.socket.create_connection",
                side_effect=ConnectionRefusedError("connection refused"),
            ),
            patch("scope_scanner.tls_audit.ssl.create_default_context", return_value=MagicMock()),
        ):
            with self.assertRaises(ConnectionRefusedError):
                _tls_probe("example.com", 4, verify=False)


class LegacyProtocolTests(unittest.TestCase):
    def test_legacy_protocol_is_accepted_when_handshake_succeeds(self) -> None:
        legacy_context = _FakeLegacyTLSContext(ssl.PROTOCOL_TLS_CLIENT)
        raw_socket = _FakeRawSocket()
        with (
            patch("scope_scanner.tls_audit.ssl.SSLContext", return_value=legacy_context),
            patch("scope_scanner.tls_audit.socket.create_connection", return_value=raw_socket) as create,
        ):
            accepted = _legacy_protocol_accepted("example.com", ssl.TLSVersion.TLSv1, 8)

        self.assertTrue(accepted)
        create.assert_called_once_with(("example.com", 443), timeout=8)
        self.assertEqual(raw_socket.timeout, 8)
        self.assertFalse(legacy_context.check_hostname)
        self.assertEqual(legacy_context.verify_mode, ssl.CERT_NONE)
        self.assertEqual(legacy_context.minimum_version, ssl.TLSVersion.TLSv1)
        self.assertEqual(legacy_context.maximum_version, ssl.TLSVersion.TLSv1)
        self.assertEqual(legacy_context.server_hostname, "example.com")

    def test_legacy_protocol_rejects_connection_error(self) -> None:
        legacy_context = _FakeLegacyTLSContext(ssl.PROTOCOL_TLS_CLIENT)
        with (
            patch("scope_scanner.tls_audit.ssl.SSLContext", return_value=legacy_context),
            patch(
                "scope_scanner.tls_audit.socket.create_connection",
                side_effect=OSError("connection refused"),
            ),
        ):
            accepted = _legacy_protocol_accepted("example.com", ssl.TLSVersion.TLSv1_1, 8)
        self.assertFalse(accepted)

    def test_legacy_protocol_rejects_ssl_handshake_error(self) -> None:
        legacy_context = _FakeLegacyTLSContext(ssl.PROTOCOL_TLS_CLIENT)
        legacy_context.wrap_error = ssl.SSLError("protocol version not supported")
        with (
            patch("scope_scanner.tls_audit.ssl.SSLContext", return_value=legacy_context),
            patch("scope_scanner.tls_audit.socket.create_connection", return_value=_FakeRawSocket()),
        ):
            accepted = _legacy_protocol_accepted("example.com", ssl.TLSVersion.TLSv1, 8)
        self.assertFalse(accepted)


class RunTlsAuditTests(_AuditTestCase):
    @staticmethod
    def _metadata(
        host: str = "example.com",
        *,
        sha256: str = "a" * 64,
        expired: bool = False,
        self_signed: bool = False,
        chain_verification: str = "not-verified",
    ) -> dict[str, Any]:
        return {
            "sha256": sha256,
            "subject": "CN=example.com",
            "issuer": "CN=Example CA",
            "san": ["www.example.com"],
            "cn": ["example.com"],
            "not_before": "2025-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "expired": expired,
            "self_signed_candidate": self_signed,
            "signature_hash": None,
            "protocol": "TLSv1.3",
            "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            "chain_verification": chain_verification,
            "host": host,
        }

    def test_ct_and_handshakes_produce_success_and_discoveries(self) -> None:
        scope = Scope(domains={"example.com", "www.example.com", "api.example.com"})
        discoveries = DiscoveryStore(scope)
        self.assertTrue(discoveries.add("domain", "api.example.com", "seed"))

        def probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
            del timeout
            return self._metadata(
                host,
                chain_verification="verified" if verify else "not-verified",
            )

        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=["www.example.com"]) as ct,
            patch("scope_scanner.tls_audit._tls_probe", side_effect=probe) as tls_probe,
            patch("scope_scanner.tls_audit._legacy_protocol_accepted", return_value=False),
        ):
            result = run_tls_audit(self.context(discoveries=discoveries))

        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["ct_names"], ["www.example.com"])
        self.assertEqual(len(result.data["certificates"]), 3)
        self.assertEqual(result.data["errors"], [])
        self.assertIn("1 CT names", result.summary)
        ct.assert_called_once_with("example.com", 20)
        self.assertEqual(tls_probe.call_count, 6)

        ct_discoveries = [entry for entry in result.discoveries if entry["source"] == "certificate-transparency"]
        certificate_discoveries = [entry for entry in result.discoveries if entry["source"] == "tls-certificate"]
        self.assertEqual([entry["value"] for entry in ct_discoveries], ["www.example.com"])
        self.assertEqual(len(certificate_discoveries), 6)
        self.assertTrue(all(entry["metadata"]["sha256"] == "a" * 64 for entry in certificate_discoveries))

    def test_verified_chain_failure_is_recorded_and_becomes_finding(self) -> None:
        def probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
            del host, timeout
            if verify:
                raise ssl.SSLError("certificate verify failed")
            return self._metadata(chain_verification="not-verified")

        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=[]),
            patch("scope_scanner.tls_audit._tls_probe", side_effect=probe),
            patch("scope_scanner.tls_audit._legacy_protocol_accepted", return_value=False),
        ):
            result = run_tls_audit(self.context())

        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.data["certificates"]), 1)
        chain_verification = result.data["certificates"][0]["chain_verification"]
        self.assertTrue(chain_verification.startswith("failed: SSLError:"))
        self.assertIn("certificate verify failed", chain_verification)
        self.assertIn(
            {
                "severity": "medium",
                "type": "chain-verification-failed",
                "host": "example.com",
            },
            result.data["findings"],
        )

    def test_expired_self_signed_and_legacy_protocol_findings_are_reported(self) -> None:
        def probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
            del timeout
            return self._metadata(
                host,
                expired=True,
                self_signed=True,
                chain_verification="verified" if verify else "not-verified",
            )

        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=[]),
            patch("scope_scanner.tls_audit._tls_probe", side_effect=probe),
            patch("scope_scanner.tls_audit._legacy_protocol_accepted", return_value=True),
        ):
            result = run_tls_audit(self.context())

        self.assertEqual(result.status, "success")
        self.assertEqual(
            result.data["findings"],
            [
                {"severity": "high", "type": "expired-certificate", "host": "example.com"},
                {"severity": "medium", "type": "self-signed-candidate", "host": "example.com"},
                {"severity": "high", "type": "legacy-tls-accepted", "host": "example.com"},
            ],
        )
        self.assertTrue(result.data["certificates"][0]["tls10_accepted"])
        self.assertTrue(result.data["certificates"][0]["tls11_accepted"])

    def test_origin_correlation_matches_approved_address_by_certificate_fingerprint(self) -> None:
        target_fingerprint = "b" * 64

        def probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
            del timeout
            if host == "192.0.2.10":
                return self._metadata(host, sha256=target_fingerprint)
            if host == "192.0.2.11":
                return self._metadata(host, sha256="c" * 64)
            if host == "192.0.2.12":
                raise OSError("origin probe failed")
            return self._metadata(
                host,
                sha256=target_fingerprint,
                chain_verification="verified" if verify else "not-verified",
            )

        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=[]),
            patch("scope_scanner.tls_audit._tls_probe", side_effect=probe),
            patch("scope_scanner.tls_audit._legacy_protocol_accepted", return_value=False),
        ):
            result = run_tls_audit(self.context(approved_addresses=["192.0.2.10", "192.0.2.11", "192.0.2.12"]))

        self.assertEqual(result.status, "success")
        self.assertEqual(
            result.data["origin_observations"],
            [
                {
                    "ip": "192.0.2.10",
                    "certificate_sha256": target_fingerprint,
                    "assessment": "same-certificate-as-target",
                }
            ],
        )
        origin_discoveries = [entry for entry in result.discoveries if entry["kind"] == "origin-candidate"]
        self.assertEqual(len(origin_discoveries), 1)
        self.assertEqual(origin_discoveries[0]["value"], "192.0.2.10")
        self.assertEqual(origin_discoveries[0]["source"], "tls-correlation")

    def test_ct_and_handshake_failures_produce_error_result_for_domain(self) -> None:
        with (
            patch(
                "scope_scanner.tls_audit._fetch_ct_names",
                side_effect=ScopeError("CT lookup failed: OSError: unavailable"),
            ),
            patch(
                "scope_scanner.tls_audit._tls_probe",
                side_effect=OSError("connection refused"),
            ),
        ):
            result = run_tls_audit(self.context())

        self.assertEqual(result.status, "error")
        self.assertEqual(result.data["certificates"], [])
        self.assertEqual(len(result.data["errors"]), 3)
        self.assertIn("CT lookup failed", result.error)
        self.assertIn("example.com: OSError: connection refused", result.error)
        self.assertIn("TLS audit failed on 3 endpoint(s)", result.summary)

    def test_domain_with_no_certificate_and_no_errors_is_still_successful(self) -> None:
        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=[]),
            patch("scope_scanner.tls_audit._tls_probe") as tls_probe,
        ):
            result = run_tls_audit(self.context(timeout=0))

        tls_probe.assert_not_called()
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["certificates"], [])
        self.assertEqual(result.data["errors"], [])

    def test_ip_target_without_domain_discovery_is_skipped(self) -> None:
        with (
            patch("scope_scanner.tls_audit._fetch_ct_names") as ct,
            patch("scope_scanner.tls_audit._tls_probe") as tls_probe,
        ):
            result = run_tls_audit(self.context("192.0.2.40", target_kind="ip"))

        ct.assert_not_called()
        tls_probe.assert_not_called()
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.summary, "No TLS certificates discovered")
        self.assertIsNone(result.error)

    def test_ip_target_with_domain_discovery_failure_is_skipped_without_certificates(self) -> None:
        scope = Scope(domains={"api.example.com"})
        discoveries = DiscoveryStore(scope)
        self.assertTrue(discoveries.add("domain", "api.example.com", "seed"))
        with (
            patch("scope_scanner.tls_audit._fetch_ct_names") as ct,
            patch(
                "scope_scanner.tls_audit._tls_probe",
                side_effect=ScopeError("TLS peer supplied no certificate"),
            ),
        ):
            result = run_tls_audit(self.context("192.0.2.40", target_kind="ip", discoveries=discoveries))

        ct.assert_not_called()
        self.assertEqual(result.status, "skipped")
        self.assertEqual(result.data["certificates"], [])
        self.assertIn("TLS peer supplied no certificate", result.data["errors"][0])

    def test_quick_profile_limits_certificate_candidates(self) -> None:
        scope = Scope(domains={f"host{index}.example.com" for index in range(8)})
        discoveries = DiscoveryStore(scope)
        for index in range(8):
            self.assertTrue(discoveries.add("domain", f"host{index}.example.com", "seed"))

        def probe(host: str, timeout: int, verify: bool) -> dict[str, Any]:
            del timeout, verify
            return self._metadata(host)

        with (
            patch("scope_scanner.tls_audit._fetch_ct_names", return_value=[]),
            patch("scope_scanner.tls_audit._tls_probe", side_effect=probe),
            patch("scope_scanner.tls_audit._legacy_protocol_accepted", return_value=False),
        ):
            result = run_tls_audit(
                self.context("192.0.2.50", target_kind="ip", profile="quick", discoveries=discoveries)
            )

        self.assertEqual(result.status, "success")
        self.assertEqual(len(result.data["certificates"]), 5)
        self.assertEqual(
            [entry["host"] for entry in result.data["certificates"]],
            ["host0.example.com", "host1.example.com", "host2.example.com", "host3.example.com", "host4.example.com"],
        )


if __name__ == "__main__":
    unittest.main()
