"""Deep branch coverage for the cloud, web, fuzzing and wordlist modules.

Every network-facing primitive (DNS, HTTP, HTTPS and TLS) is replaced by a
deterministic ``unittest.mock`` double, so this module never performs real
traffic.  The tests use temporary directories for the wordlist cache and
temporary files for every artifact they inspect.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scope_scanner.cloud_audit import (
    CLASSIFICATION_NOT_FOUND,
    CLASSIFICATION_PRIVATE,
    CLASSIFICATION_PUBLIC,
    CLASSIFICATION_REDIRECT,
    CLASSIFICATION_UNKNOWN,
    CLASSIFICATION_UNREACHABLE,
    MAX_RESPONSE_BYTES,
    _Reply,
    bucket_name_candidates,
    build_azure_listing_url,
    build_azure_url,
    build_gcs_url,
    build_r2_url,
    build_s3_url,
    build_spaces_url,
    classify_response,
    cloud_budget,
    extract_bucket_urls,
    run_cloud_audit,
)
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.fuzzing import _signature, _similar, run_fuzzing
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope, ScopeError
from scope_scanner.web_audit import (
    AdaptivePolicy,
    _canonical_url,
    _linked_resources,
    _redirect_chain,
    _request,
    _safe_get,
    _secret_candidates,
    _security_posture,
    fingerprint_waf,
    run_web_audit,
)
from scope_scanner.wordlists import Wordlist, WordlistManager

# --------------------------------------------------------------------------- #
# Shared helpers
# --------------------------------------------------------------------------- #


class _ContextCase(unittest.TestCase):
    """Common ``ScanContext`` factory."""

    def make_context(
        self,
        target: str = "example.com",
        kind: str = "domain",
        profile: str = "standard",
        timeout: int = 60,
        scope: Scope | None = None,
        discoveries: DiscoveryStore | None = None,
        auto_download: bool = False,
        approved_addresses: list[str] | None = None,
        output_dir: Path | None = None,
    ) -> ScanContext:
        return ScanContext(
            target=target,
            target_kind=kind,
            profile=profile,
            transport="direct",
            output_dir=output_dir if output_dir is not None else Path(tempfile.gettempdir()),
            timeout=timeout,
            scope=scope,
            discoveries=discoveries,
            auto_download=auto_download,
            approved_addresses=list(approved_addresses or []),
        )


# --------------------------------------------------------------------------- #
# cloud_audit doubles
# --------------------------------------------------------------------------- #


class _CloudTransport:
    """Deterministic replacement for ``cloud_audit._request``."""

    def __init__(self, routes: dict[str, tuple] | None = None, default: tuple = (404, {}, b"", None)):
        self.routes: dict[str, tuple] = dict(routes or {})
        self.default = default
        self.calls: list[dict[str, object]] = []

    def __call__(
        self,
        url: str,
        *,
        method: str = "GET",
        timeout: float = 10.0,
        max_body_bytes: int = MAX_RESPONSE_BYTES,
    ) -> _Reply:
        self.calls.append(
            {
                "url": url,
                "method": method,
                "timeout": timeout,
                "max_body_bytes": max_body_bytes,
            }
        )
        status, headers, body, error = self.routes.get(url, self.default)
        return _Reply(status=status, headers=dict(headers), body=body, error=error)

    @property
    def urls(self) -> list[str]:
        return [str(call["url"]) for call in self.calls]


S3_LISTING_XML = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
    b"<Contents><Key>index.html</Key><Size>10</Size></Contents>"
    b"<Contents><Key>backup.sql</Key><Size>20</Size></Contents>"
    b"</ListBucketResult>"
)

AZURE_LISTING_XML = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<EnumerationResults><Blobs><Blob><Name>index.html</Name></Blob></Blobs></EnumerationResults>'
)


# --------------------------------------------------------------------------- #
# cloud_audit pure helpers
# --------------------------------------------------------------------------- #


class CloudAuditHelperTests(unittest.TestCase):
    def test_url_builders_use_the_documented_endpoints(self) -> None:
        self.assertEqual(build_s3_url("bucket"), "https://bucket.s3.amazonaws.com/")
        self.assertEqual(build_s3_url("bucket", "eu-west-1"), "https://bucket.s3.eu-west-1.amazonaws.com/")
        self.assertEqual(build_gcs_url("bucket"), "https://storage.googleapis.com/bucket/")
        self.assertEqual(build_azure_url("acct", "cont"), "https://acct.blob.core.windows.net/cont")
        self.assertEqual(
            build_azure_listing_url("acct", "cont"),
            "https://acct.blob.core.windows.net/cont?restype=container&comp=list",
        )
        self.assertEqual(build_spaces_url("bucket"), "https://bucket.nyc3.digitaloceanspaces.com/")
        self.assertEqual(build_spaces_url("bucket", "fra1"), "https://bucket.fra1.digitaloceanspaces.com/")
        self.assertEqual(build_r2_url("bucket", "acct"), "https://bucket.acct.r2.dev/")

    def test_cloud_budget_falls_back_to_standard_for_unknown_profile(self) -> None:
        self.assertEqual(cloud_budget("quick").max_requests, 40)
        self.assertEqual(cloud_budget("standard").max_requests, 160)
        self.assertEqual(cloud_budget("deep").max_requests, 400)
        self.assertEqual(cloud_budget("does-not-exist"), cloud_budget("standard"))

    def test_bucket_name_candidates_are_derived_and_bounded(self) -> None:
        candidates = bucket_name_candidates("static.example.com", limit=5)
        self.assertEqual(len(candidates), 5)
        self.assertIn("static-example-com", candidates)
        self.assertEqual(candidates, bucket_name_candidates("static.example.com", limit=5))
        self.assertEqual(bucket_name_candidates("", limit=5), [])
        self.assertLessEqual(len(bucket_name_candidates("example.com", limit=3)), 3)

    def test_bucket_name_candidates_deduplicate_and_sanitize(self) -> None:
        candidates = bucket_name_candidates("EXAMPLE.com")
        self.assertEqual(len(candidates), len(set(candidates)))
        self.assertTrue(all(candidate == candidate.lower() for candidate in candidates))
        self.assertTrue(all(" " not in candidate and "_" not in candidate for candidate in candidates))

    def test_classify_response_maps_status_codes(self) -> None:
        self.assertEqual(classify_response(404), CLASSIFICATION_NOT_FOUND)
        self.assertEqual(classify_response(401), CLASSIFICATION_PRIVATE)
        self.assertEqual(classify_response(403), CLASSIFICATION_PRIVATE)
        self.assertEqual(classify_response(200), CLASSIFICATION_PUBLIC)
        self.assertEqual(classify_response(301), CLASSIFICATION_REDIRECT)
        self.assertEqual(classify_response(302), CLASSIFICATION_REDIRECT)
        self.assertEqual(classify_response(307), CLASSIFICATION_REDIRECT)
        self.assertEqual(classify_response(308), CLASSIFICATION_REDIRECT)
        self.assertEqual(classify_response(0), CLASSIFICATION_UNREACHABLE)
        self.assertEqual(classify_response(500), CLASSIFICATION_UNKNOWN)
        self.assertEqual(classify_response(418), CLASSIFICATION_UNKNOWN)

    def test_extract_bucket_urls_recognises_every_provider(self) -> None:
        text = (
            "https://my-bucket.s3.amazonaws.com/path "
            "https://storage.googleapis.com/gcs-bucket/app.js "
            "https://myaccount.blob.core.windows.net/azure-container "
            "https://space-bucket.nyc3.digitaloceanspaces.com/ "
            "https://r2-bucket.0123456789abcdef0123456789abcdef.r2.dev/x "
            "https://0123456789abcdef0123456789abcdef.r2.cloudflarestorage.com/storage-bucket"
        )
        extracted = extract_bucket_urls(text)
        by_provider = {item["provider"]: item for item in extracted}
        self.assertEqual(by_provider["s3"]["bucket"], "my-bucket")
        self.assertEqual(by_provider["gcs"]["bucket"], "gcs-bucket")
        self.assertEqual(by_provider["azure"]["bucket"], "azure-container")
        self.assertEqual(by_provider["spaces"]["bucket"], "space-bucket")
        r2_buckets = [item["bucket"] for item in extracted if item["provider"] == "r2"]
        self.assertEqual(sorted(r2_buckets), ["r2-bucket", "storage-bucket"])

    def test_extract_bucket_urls_deduplicates_and_honours_limit(self) -> None:
        text = "https://dup.s3.amazonaws.com/a https://dup.s3.amazonaws.com/b"
        extracted = extract_bucket_urls(text)
        self.assertEqual(len(extracted), 1)
        self.assertEqual(len(extract_bucket_urls(text, limit=1)), 1)

    def test_extract_bucket_urls_ignores_unknown_hosts(self) -> None:
        self.assertEqual(extract_bucket_urls("https://example.com/bucket"), [])


# --------------------------------------------------------------------------- #
# cloud_audit.run_cloud_audit
# --------------------------------------------------------------------------- #


class CloudAuditRunTests(_ContextCase):
    def _patched_names(self, names: list[str] | None = None):
        return patch(
            "scope_scanner.cloud_audit.bucket_name_candidates",
            return_value=list(names or ["example-com"]),
        )

    def test_run_cloud_audit_is_skipped_without_any_domain(self) -> None:
        context = self.make_context(target="203.0.113.10", kind="ip", scope=None)
        transport = _CloudTransport()
        with patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertEqual(result.status, "skipped")
        self.assertIn("No in-scope domain", result.summary)
        self.assertEqual(transport.calls, [])

    def test_run_cloud_audit_reports_a_private_bucket(self) -> None:
        scope = Scope(domains={"example.com"})
        store = DiscoveryStore(scope)
        context = self.make_context(profile="quick", scope=scope, discoveries=store)
        transport = _CloudTransport(
            routes={
                "https://example-com.s3.amazonaws.com/": (
                    403,
                    {"x-amz-error-code": "AccessDenied"},
                    b"",
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "s3")
        self.assertEqual(record["classification"], CLASSIFICATION_PRIVATE)
        self.assertEqual(record["label"], "Exists/Private")
        self.assertEqual(record["provider_error"], "AccessDenied")
        self.assertEqual(record["object_names"], [])
        self.assertEqual(result.data["counts"][CLASSIFICATION_PRIVATE], 1)
        self.assertEqual(result.status, "success")
        bucket_discoveries = [item for item in result.discoveries if item["kind"] == "bucket"]
        self.assertEqual(len(bucket_discoveries), 1)
        self.assertEqual(bucket_discoveries[0]["value"], "https://example-com.s3.amazonaws.com/")
        self.assertEqual(bucket_discoveries[0]["metadata"]["classification"], CLASSIFICATION_PRIVATE)
        self.assertIn("https://example-com.s3.amazonaws.com/", store.values("bucket"))

    def test_run_cloud_audit_extracts_object_names_from_a_listing(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(
            routes={"https://example-com.s3.amazonaws.com/": (200, {}, S3_LISTING_XML, None)}
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "s3")
        self.assertEqual(record["classification"], CLASSIFICATION_PUBLIC)
        self.assertEqual(record["label"], "Public Listing Enabled")
        self.assertEqual(record["object_names"], ["index.html", "backup.sql"])
        self.assertEqual(record["object_count"], 2)
        self.assertEqual(result.data["counts"][CLASSIFICATION_PUBLIC], 1)
        entries = [item["value"] for item in result.discoveries if item["kind"] == "wordlist-entry"]
        self.assertEqual(entries, ["index.html", "backup.sql"])
        self.assertEqual(result.status, "success")

    def test_run_cloud_audit_accepts_an_azure_enumeration_listing(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        url = "https://examplecom.blob.core.windows.net/example-com?restype=container&comp=list"
        transport = _CloudTransport(routes={url: (200, {}, AZURE_LISTING_XML, None)})
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "azure")
        self.assertEqual(record["classification"], CLASSIFICATION_PUBLIC)
        self.assertEqual(record["object_names"], ["index.html"])

    def test_run_cloud_audit_treats_a_false_200_as_unknown(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(
            routes={
                "https://example-com.s3.amazonaws.com/": (
                    200,
                    {"content-type": "text/html"},
                    b"<html><body>not a listing</body></html>",
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "s3")
        self.assertEqual(record["classification"], CLASSIFICATION_UNKNOWN)
        self.assertEqual(record["label"], "Unknown")
        self.assertEqual(record["object_names"], [])
        self.assertEqual(result.data["counts"][CLASSIFICATION_PUBLIC], 0)
        self.assertFalse([item for item in result.discoveries if item["kind"] == "bucket"])

    def test_run_cloud_audit_accepts_json_listings_without_xml_object_names(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(
            routes={
                "https://example-com.s3.amazonaws.com/": (
                    200,
                    {"content-type": "application/json"},
                    b'{"items": [{"name": "index.html"}]}',
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "s3")
        self.assertEqual(record["classification"], CLASSIFICATION_PUBLIC)
        self.assertEqual(record["object_names"], [])
        self.assertEqual(record["object_count"], 0)

    def test_run_cloud_audit_classifies_server_errors_as_unknown(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(
            routes={"https://example-com.s3.amazonaws.com/": (500, {}, b"", None)}
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        record = next(item for item in result.data["targets"] if item["provider"] == "s3")
        self.assertEqual(record["classification"], CLASSIFICATION_UNKNOWN)
        self.assertEqual(result.data["counts"][CLASSIFICATION_UNKNOWN], 1)

    def test_run_cloud_audit_fails_when_no_endpoint_responded(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(default=(0, {}, b"", "OSError: connection refused"))
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertEqual(result.status, "error")
        self.assertEqual(result.error, "No cloud storage endpoint responded")
        self.assertTrue(result.data["targets"])
        self.assertTrue(
            all(item["classification"] == CLASSIFICATION_UNREACHABLE for item in result.data["targets"])
        )

    def test_run_cloud_audit_reports_a_timeout_when_the_deadline_is_reached(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport()
        calls = {"count": 0}

        def fake_monotonic() -> float:
            calls["count"] += 1
            return 0.0 if calls["count"] == 1 else 1000.0

        with (
            self._patched_names(),
            patch("scope_scanner.cloud_audit._request", transport),
            patch("scope_scanner.cloud_audit.time.monotonic", side_effect=fake_monotonic),
        ):
            result = run_cloud_audit(context)
        self.assertEqual(result.status, "timeout")
        self.assertTrue(result.data["timed_out"])
        self.assertIn("module deadline reached", result.summary)
        self.assertEqual(result.data["targets"], [])
        self.assertEqual(transport.calls, [])

    def test_run_cloud_audit_only_uses_observed_r2_account_ids(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        account = "0123456789abcdef0123456789abcdef"
        transport = _CloudTransport(
            routes={
                "https://example.com/": (
                    200,
                    {"content-type": "text/html"},
                    f"<html>cloudflare account {account}</html>".encode(),
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        r2_records = [item for item in result.data["targets"] if item["provider"] == "r2"]
        self.assertEqual(len(r2_records), 1)
        self.assertEqual(r2_records[0]["url"], f"https://example-com.{account}.r2.dev/")
        self.assertEqual(r2_records[0]["note"], f"account={account}")

    def test_run_cloud_audit_does_not_derive_r2_account_ids(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport(
            routes={
                "https://example.com/": (
                    200,
                    {"content-type": "text/html"},
                    b"<html>no cloudflare account id here</html>",
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertFalse([item for item in result.data["targets"] if item["provider"] == "r2"])
        self.assertFalse([item for item in result.discoveries if item["kind"] == "bucket"])

    def test_run_cloud_audit_ignores_hex_strings_that_are_not_account_ids(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        too_long = "a" * 33
        transport = _CloudTransport(
            routes={
                "https://example.com/": (
                    200,
                    {"content-type": "text/html"},
                    f"<html>{too_long}</html>".encode(),
                    None,
                )
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertFalse([item for item in result.data["targets"] if item["provider"] == "r2"])

    def test_run_cloud_audit_reports_extracted_buckets_with_scope_flags(self) -> None:
        scope = Scope(domains={"example.com"})
        store = DiscoveryStore(scope)
        context = self.make_context(profile="quick", scope=scope, discoveries=store)
        asset = (
            b'<html><script src="https://example-com.s3.amazonaws.com/"></script>'
            b'<script src="https://other-bucket.s3.amazonaws.com/"></script></html>'
        )
        transport = _CloudTransport(routes={"https://example.com/": (200, {}, asset, None)})
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        extracted = {item["bucket"]: item for item in result.data["extracted_buckets"]}
        self.assertTrue(extracted["example-com"]["scope_derived"])
        self.assertFalse(extracted["other-bucket"]["scope_derived"])
        self.assertFalse(extracted["example-com"]["probed"])
        referenced = [
            item
            for item in result.discoveries
            if item["kind"] == "bucket" and item["metadata"].get("classification") == "referenced"
        ]
        self.assertEqual(len(referenced), 1)
        self.assertEqual(referenced[0]["value"], "https://example-com.s3.amazonaws.com/")

    def test_run_cloud_audit_fetches_in_scope_scripts_and_skips_foreign_ones(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        page = (
            b'<html><script src="/app.js"></script>'
            b'<script src="https://cdn.evil.test/vendor.js"></script></html>'
        )
        script = b'const endpoint = "https://storage.googleapis.com/example-bucket/file.js";'
        transport = _CloudTransport(
            routes={
                "https://example.com/": (200, {"content-type": "text/html"}, page, None),
                "https://example.com/app.js": (200, {"content-type": "application/javascript"}, script, None),
            }
        )
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertIn("https://example.com/app.js", transport.urls)
        self.assertNotIn("https://cdn.evil.test/vendor.js", transport.urls)
        extracted = {item["bucket"] for item in result.data["extracted_buckets"]}
        self.assertIn("example-bucket", extracted)
        self.assertEqual([asset["url"] for asset in result.data["assets"]][0], "https://example.com/")

    def test_run_cloud_audit_respects_the_request_budget(self) -> None:
        scope = Scope(domains={"example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport()
        with patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertEqual(result.data["request_budget"], 40)
        self.assertEqual(result.data["requests_made"], 40)
        self.assertLessEqual(len(result.data["targets"]), 38)
        self.assertEqual(len(transport.calls), 40)
        self.assertTrue(all(call["method"] == "GET" for call in transport.calls))

    def test_run_cloud_audit_collects_scope_domains_and_azure_accounts(self) -> None:
        scope = Scope(domains={"example.com", "shop.example.com"})
        context = self.make_context(profile="quick", scope=scope)
        transport = _CloudTransport()
        with self._patched_names(), patch("scope_scanner.cloud_audit._request", transport):
            result = run_cloud_audit(context)
        self.assertIn("example.com", result.data["domains"])
        domain_discoveries = [item for item in result.discoveries if item["kind"] == "domain"]
        self.assertTrue(domain_discoveries)
        azure_urls = [item["url"] for item in result.data["targets"] if item["provider"] == "azure"]
        self.assertTrue(any(url.startswith("https://examplecom.blob.core.windows.net/") for url in azure_urls))


# --------------------------------------------------------------------------- #
# web_audit doubles
# --------------------------------------------------------------------------- #


class _FakeWebResponse:
    def __init__(self, status: int = 200, headers: dict[str, str] | None = None, body: bytes = b"") -> None:
        self.status = status
        self._headers = dict(headers or {})
        self._body = body

    def read(self, limit: int | None = None) -> bytes:
        if limit is None:
            return self._body
        return self._body[:limit]

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers.items())


class _FakeWebConnection:
    def __init__(self, host: str, port: int, timeout: int | None = None, secure: bool = False, responder=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.secure = secure
        self.responder = responder
        self.requested: tuple[str, str, dict[str, str]] | None = None
        self.closed = False

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
        self.requested = (method, path, dict(headers or {}))

    def getresponse(self) -> _FakeWebResponse:
        return self.responder(self)

    def close(self) -> None:
        self.closed = True


class _WebTransport:
    """Routes requests to a caller supplied responder."""

    def __init__(self, responder) -> None:
        self.responder = responder
        self.requests: list[dict[str, object]] = []
        self.connections: list[_FakeWebConnection] = []

    def connection(self, host: str, port: int, secure: bool, timeout: int) -> _FakeWebConnection:
        connection = _FakeWebConnection(host, port, timeout, secure, self._respond)
        self.connections.append(connection)
        return connection

    def _respond(self, connection: _FakeWebConnection) -> _FakeWebResponse:
        assert connection.requested is not None
        method, path, headers = connection.requested
        self.requests.append(
            {
                "host": connection.host,
                "port": connection.port,
                "secure": connection.secure,
                "method": method,
                "path": path,
                "headers": headers,
            }
        )
        status, response_headers, body = self.responder(connection.host, connection.port, path, headers)
        return _FakeWebResponse(status=status, headers=response_headers, body=body)


class _CappedPolicy(AdaptivePolicy):
    """Adaptive policy with a deliberately tiny request allowance."""

    def __init__(self, base_delay: float = 0.05, limit: int = 1) -> None:
        super().__init__(base_delay=base_delay)
        self.limit = limit

    def before_request(self) -> None:
        if self.requests >= self.limit:
            self.blocked = True
            raise RuntimeError("Adaptive transport stopped after request budget exhaustion")
        super().before_request()


# --------------------------------------------------------------------------- #
# web_audit pure helpers
# --------------------------------------------------------------------------- #


class WebAuditHelperTests(_ContextCase):
    def setUp(self) -> None:
        super().setUp()
        sleep_patcher = patch("scope_scanner.web_audit.time.sleep")
        self.sleep = sleep_patcher.start()
        self.addCleanup(sleep_patcher.stop)

    def test_fingerprint_waf_detects_known_vendors(self) -> None:
        cases = [
            ({"cf-ray": "abc"}, "", "Cloudflare"),
            ({"cookie": "__cf_bm=1"}, "", "Cloudflare"),
            ({"server": "cloudflare"}, "", "Cloudflare"),
            ({"x-amzn-waf": "1"}, "", "AWS WAF"),
            ({"x-amzn-waf-action": "block"}, "", "AWS WAF"),
            ({"x-akamai-transformed": "1"}, "", "Akamai"),
            ({"incap_ses": "1"}, "", "Imperva"),
            ({"visid_incap": "1"}, "", "Imperva"),
            ({"server": "bigipserver"}, "", "F5 BIG-IP"),
            ({"x-f5-trace": "1"}, "", "F5 BIG-IP"),
            ({}, "<html>mod_security rule</html>", "ModSecurity"),
            ({"x-sucuri-id": "1"}, "", "Sucuri"),
            ({"x-fastly-request-id": "1"}, "", "Fastly"),
        ]
        for headers, body, expected in cases:
            with self.subTest(headers=headers, body=body):
                self.assertEqual(fingerprint_waf(headers, body), expected)

    def test_fingerprint_waf_returns_none_for_unknown_servers(self) -> None:
        self.assertIsNone(fingerprint_waf({"server": "nginx"}, "<html>ok</html>"))

    def test_adaptive_policy_backs_off_and_decays(self) -> None:
        policy = AdaptivePolicy(base_delay=0.05, delay=0.05, jitter=0.0)
        policy.after_request(403, None)
        self.assertAlmostEqual(policy.delay, 0.1)
        policy.after_request(429, "0")
        self.assertAlmostEqual(policy.delay, 0.2)
        policy.after_request(200, None)
        self.assertAlmostEqual(policy.delay, 0.16)
        self.assertFalse(policy.blocked)
        self.assertEqual(policy.failures, {"default": 2})

    def test_adaptive_policy_never_falls_below_the_base_delay(self) -> None:
        policy = AdaptivePolicy(base_delay=0.05, delay=0.05, jitter=0.0)
        for _ in range(10):
            policy.after_request(200, None)
        self.assertAlmostEqual(policy.delay, 0.05)

    def test_adaptive_policy_blocks_after_three_failures_on_one_url(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        for _ in range(3):
            policy.after_request(429, "0", "https://example.com/")
        self.assertTrue(policy.blocked)
        self.assertEqual(policy.failures["https://example.com/"], 3)
        with self.assertRaises(RuntimeError):
            policy.before_request()

    def test_adaptive_policy_tracks_failures_per_url(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        policy.after_request(403, None, "https://example.com/a")
        policy.after_request(403, None, "https://example.com/b")
        self.assertFalse(policy.blocked)
        self.assertEqual(policy.failures, {"https://example.com/a": 1, "https://example.com/b": 1})

    def test_adaptive_policy_stops_when_the_request_budget_is_exhausted(self) -> None:
        policy = AdaptivePolicy(base_delay=0.0, jitter=0.0, max_requests=2)
        policy.before_request()
        policy.before_request()
        self.assertEqual(policy.requests, 2)
        with self.assertRaises(RuntimeError):
            policy.before_request()
        self.assertTrue(policy.blocked)

    def test_adaptive_policy_honours_numeric_retry_after(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        policy.after_request(429, "120")
        self.assertEqual(self.sleep.call_args.args[0], 5.0)

    def test_adaptive_policy_honours_http_date_retry_after(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        with patch("scope_scanner.web_audit.time.time", return_value=2_000_000_000.0):
            policy.after_request(429, "Wed, 21 Oct 2015 07:28:00 GMT")
        self.assertEqual(self.sleep.call_args.args[0], 0.0)

    def test_adaptive_policy_caps_http_date_retry_after(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        future = "Fri, 01 Jan 2100 00:00:00 GMT"
        with patch("scope_scanner.web_audit.time.time", return_value=0.0):
            policy.after_request(429, future)
        self.assertEqual(self.sleep.call_args.args[0], 5.0)

    def test_adaptive_policy_ignores_unparsable_retry_after(self) -> None:
        policy = AdaptivePolicy(base_delay=0.01, jitter=0.0)
        policy.after_request(429, "not-a-date")
        self.assertEqual(self.sleep.call_args.args[0], 0.0)

    def test_security_posture_reports_missing_csp_and_hsts(self) -> None:
        findings = _security_posture({"url": "https://example.com/", "status": 200, "headers": {}})
        types = {finding["type"] for finding in findings}
        self.assertIn("missing-csp", types)
        self.assertIn("missing-hsts", types)
        self.assertNotIn("permissive-cors", types)

    def test_security_posture_reports_weak_csp_directives(self) -> None:
        headers = {
            "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval'",
            "strict-transport-security": "max-age=31536000",
        }
        findings = _security_posture({"url": "https://example.com/", "status": 200, "headers": headers})
        by_type = {finding["type"]: finding for finding in findings}
        self.assertEqual(by_type["wildcard-csp-source"]["severity"], "medium")
        self.assertEqual(by_type["unsafe-csp-directive"]["severity"], "low")

    def test_security_posture_reports_short_hsts_max_age(self) -> None:
        headers = {
            "content-security-policy": "default-src 'self'",
            "strict-transport-security": "max-age=100",
        }
        findings = _security_posture({"url": "https://example.com/", "status": 200, "headers": headers})
        by_type = {finding["type"]: finding for finding in findings}
        self.assertIn("short-hsts-max-age", by_type)
        self.assertNotIn("missing-hsts", by_type)

    def test_security_posture_skips_hsts_checks_for_plain_http(self) -> None:
        headers = {"content-security-policy": "default-src 'self'"}
        findings = _security_posture({"url": "http://example.com/", "status": 200, "headers": headers})
        self.assertFalse([finding for finding in findings if finding["type"] == "missing-hsts"])

    def test_security_posture_reports_permissive_cors(self) -> None:
        headers = {
            "content-security-policy": "default-src 'self'",
            "access-control-allow-origin": "*",
        }
        findings = _security_posture({"url": "https://example.com/", "status": 200, "headers": headers})
        cors = next(finding for finding in findings if finding["type"] == "permissive-cors")
        self.assertEqual(cors["severity"], "low")
        self.assertIn("credentials=False", cors["evidence"])

    def test_security_posture_escalates_cors_with_credentials(self) -> None:
        headers = {
            "content-security-policy": "default-src 'self'",
            "access-control-allow-origin": "https://example.com",
            "access-control-allow-credentials": "TRUE",
        }
        findings = _security_posture({"url": "https://example.com/", "status": 200, "headers": headers})
        cors = next(finding for finding in findings if finding["type"] == "permissive-cors")
        self.assertEqual(cors["severity"], "high")
        self.assertIn("credentials=True", cors["evidence"])

    def test_security_posture_ignores_non_success_responses(self) -> None:
        self.assertEqual(_security_posture({"url": "https://example.com/", "status": 404, "headers": {}}), [])
        self.assertEqual(_security_posture({"url": "https://example.com/", "status": 500, "headers": {}}), [])

    def test_linked_resources_filters_and_sorts_javascript(self) -> None:
        html = (
            '<script src="/a.js"></script>'
            '<script src="b.js"></script>'
            '<script src="/style.css"></script>'
            '<script src="/chunk.js"></script>'
        )
        resources = _linked_resources(html, "https://example.com/app/")
        self.assertEqual(
            resources,
            [
                "https://example.com/a.js",
                "https://example.com/app/b.js",
                "https://example.com/chunk.js",
            ],
        )

    def test_secret_candidates_detect_multiple_secret_types_without_leaking(self) -> None:
        secret = "AKIAABCDEFGHIJKLMNOP"
        token = "ghp_" + "a" * 20
        jwt = "eyJabcdefghij.klmnopqrst.uvwxyzabcd"
        text = f'aws="{secret}" gh="{token}" jwt="{jwt}" key="-----BEGIN PRIVATE KEY-----"'
        findings = _secret_candidates(text)
        kinds = {finding["type"] for finding in findings}
        self.assertEqual(
            kinds,
            {"aws-access-key", "github-token", "jwt", "private-key"},
        )
        for finding in findings:
            self.assertEqual(len(finding["sha256"]), 64)
            self.assertGreater(finding["length"], 0)
        self.assertNotIn(secret, json.dumps(findings))
        self.assertNotIn(token, json.dumps(findings))

    def test_canonical_url_normalises_scheme_port_and_fragment(self) -> None:
        self.assertEqual(
            _canonical_url("HTTPS://Example.com:443/path?x=1#fragment"),
            "https://example.com/path?x=1",
        )
        self.assertEqual(_canonical_url("http://example.com:80"), "http://example.com/")
        self.assertEqual(_canonical_url("http://example.com:8080/x"), "http://example.com:8080/x")
        self.assertEqual(_canonical_url("http://[2001:db8::1]:8080/"), "http://[2001:db8::1]:8080/")

    def test_request_sets_the_host_header_with_a_non_default_port(self) -> None:
        captured: dict[str, object] = {}

        def responder(host, port, path, headers):
            captured["path"] = path
            captured["host"] = headers["Host"]
            captured["user_agent"] = headers["User-Agent"]
            return 200, {"Content-Type": "text/plain"}, b"ok"

        transport = _WebTransport(responder)
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            response = _request("http://example.com:8080/path?q=1", 5, policy)
        self.assertEqual(captured["path"], "/path?q=1")
        self.assertEqual(captured["host"], "example.com:8080")
        self.assertIn("authorized-web-audit", str(captured["user_agent"]))
        self.assertEqual(response["status"], 200)
        self.assertEqual(response["body"], b"ok")
        self.assertFalse(response["truncated"])
        self.assertEqual(transport.requests[0]["method"], "GET")

    def test_request_omits_the_default_port_from_the_host_header(self) -> None:
        captured: dict[str, object] = {}

        def responder(host, port, path, headers):
            captured["host"] = headers["Host"]
            return 200, {}, b"ok"

        transport = _WebTransport(responder)
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            _request("https://example.com/", 5, policy)
        self.assertEqual(captured["host"], "example.com")

    def test_safe_get_skips_out_of_scope_urls(self) -> None:
        context = self.make_context(scope=Scope(domains={"example.com"}))
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        with patch("scope_scanner.web_audit._request") as request:
            response = _safe_get("https://evil.test/", context, policy, 5)
        request.assert_not_called()
        self.assertEqual(response["error"], "Out-of-scope URL skipped")
        self.assertEqual(response["status"], 0)
        self.assertEqual(response["body"], b"")

    def test_safe_get_reports_transport_errors(self) -> None:
        context = self.make_context(scope=Scope(domains={"example.com"}))
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        with patch("scope_scanner.web_audit._request", side_effect=OSError("connection refused")):
            response = _safe_get("https://example.com/", context, policy, 5)
        self.assertEqual(response["status"], 0)
        self.assertIn("OSError", response["error"])

    def test_redirect_chain_reuses_the_initial_response(self) -> None:
        context = self.make_context(scope=Scope(domains={"example.com"}))
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        initial = {
            "url": "https://example.com/",
            "status": 302,
            "headers": {"location": "/next"},
            "body": b"",
        }
        final = {"url": "https://example.com/next", "status": 200, "headers": {}, "body": b"done"}
        with patch("scope_scanner.web_audit._safe_get", return_value=final) as safe_get:
            chain = _redirect_chain("https://example.com/", context, policy, 5, initial)
        safe_get.assert_called_once()
        self.assertEqual(safe_get.call_args.args[0], "https://example.com/next")
        self.assertEqual(len(chain), 2)
        self.assertEqual(chain[0]["status"], 302)
        self.assertEqual(chain[1]["status"], 200)
        self.assertNotIn("body", chain[0])
        self.assertNotIn("body", chain[1])

    def test_redirect_chain_blocks_out_of_scope_redirects(self) -> None:
        context = self.make_context(scope=Scope(domains={"example.com"}))
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        initial = {
            "url": "https://example.com/",
            "status": 302,
            "headers": {"location": "https://evil.test/landing"},
            "body": b"",
        }
        with patch("scope_scanner.web_audit._safe_get") as safe_get:
            chain = _redirect_chain("https://example.com/", context, policy, 5, initial)
        safe_get.assert_not_called()
        self.assertEqual(chain[-1], {"blocked_out_of_scope_redirect": "https://evil.test/landing"})
        self.assertEqual(len(chain), 2)

    def test_redirect_chain_stops_on_a_non_redirect_response(self) -> None:
        context = self.make_context(scope=Scope(domains={"example.com"}))
        policy = AdaptivePolicy(base_delay=0.0, delay=0.0, jitter=0.0)
        initial = {"url": "https://example.com/", "status": 200, "headers": {}, "body": b"ok"}
        with patch("scope_scanner.web_audit._safe_get") as safe_get:
            chain = _redirect_chain("https://example.com/", context, policy, 5, initial)
        safe_get.assert_not_called()
        self.assertEqual(len(chain), 1)


# --------------------------------------------------------------------------- #
# web_audit.run_web_audit
# --------------------------------------------------------------------------- #


class WebAuditRunTests(_ContextCase):
    def setUp(self) -> None:
        super().setUp()
        sleep_patcher = patch("scope_scanner.web_audit.time.sleep")
        self.sleep = sleep_patcher.start()
        self.addCleanup(sleep_patcher.stop)

    def test_run_web_audit_reports_waf_fingerprints(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            return 200, {"cf-ray": "abc", "content-type": "text/html"}, b"<html><body>ok</body></html>"

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["waf_fingerprints"], ["Cloudflare"])
        signals = [item for item in result.discoveries if item["kind"] == "waf-signal"]
        self.assertEqual(len(signals), 2)
        self.assertEqual(signals[0]["value"], "Cloudflare")
        self.assertEqual(result.data["requests_made"], 4)
        self.assertEqual(result.data["request_budget"], 50)
        self.assertIn("WAF: Cloudflare", result.summary)

    def test_run_web_audit_follows_in_scope_redirects(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            if path == "/":
                return 302, {"location": "/final"}, b""
            if path == "/final":
                return 200, {"content-type": "text/html"}, b"<html>final</html>"
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        probe = result.data["probes"][0]
        self.assertEqual(probe["status"], 302)
        chain = probe["redirect_chain"]
        self.assertEqual(len(chain), 2)
        self.assertEqual(chain[1]["url"], f"{probe['url']}final")
        self.assertEqual(chain[1]["status"], 200)

    def test_run_web_audit_marks_out_of_scope_redirects(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            if path == "/":
                return 302, {"location": "https://evil.test/landing"}, b""
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        chain = result.data["probes"][0]["redirect_chain"]
        self.assertEqual(chain[-1], {"blocked_out_of_scope_redirect": "https://evil.test/landing"})

    def test_run_web_audit_analyses_javascript_routes_and_secrets(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))
        secret = "AKIAABCDEFGHIJKLMNOP"
        script_body = (
            f'fetch("/api/v1/users"); fetch("/graphql"); const key = "{secret}";'
        ).encode()

        def responder(host, port, path, headers):
            if path == "/":
                html = b'<html><script src="/app.js"></script></html>'
                return 200, {"content-type": "text/html"}, html
            if path == "/app.js":
                return 200, {"content-type": "application/javascript"}, script_body
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        analysis = result.data["js_analysis"]
        self.assertEqual(len(analysis), 1)
        self.assertTrue(analysis[0]["url"].endswith("/app.js"))
        self.assertEqual(analysis[0]["api_routes"], ["/api/v1/users", "/graphql"])
        self.assertEqual(analysis[0]["secret_candidates"][0]["type"], "aws-access-key")
        self.assertNotIn(secret, json.dumps(result.data))
        js_values = [item["value"] for item in result.discoveries if item["source"] == "js-analysis"]
        self.assertTrue(any(value.endswith("/app.js") for value in js_values))
        self.assertTrue(any(value.endswith("/api/v1/users") for value in js_values))
        self.assertTrue(any(value.endswith("/graphql") for value in js_values))

    def test_run_web_audit_skips_out_of_scope_scripts(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            if path == "/":
                html = b'<html><script src="https://cdn.evil.test/vendor.js"></script></html>'
                return 200, {"content-type": "text/html"}, html
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        self.assertEqual(result.data["js_analysis"], [])
        self.assertFalse([request for request in transport.requests if "evil.test" in str(request["host"])])

    def test_run_web_audit_parses_robots_txt_and_sitemap(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            if path == "/robots.txt":
                return 200, {"content-type": "text/plain"}, b"User-agent: *\nDisallow: /secret\nAllow: /public\n"
            if path == "/sitemap.xml":
                body = (
                    b"<urlset><loc>https://example.com/page</loc>"
                    b"<loc>https://evil.test/page</loc></urlset>"
                )
                return 200, {"content-type": "application/xml"}, body
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        values = {(item["source"], item["value"]) for item in result.discoveries}
        self.assertIn(("web-discovery", "https://example.com/robots.txt"), values)
        self.assertIn(("web-discovery", "https://example.com/sitemap.xml"), values)
        self.assertIn(("robots.txt", "https://example.com/secret"), values)
        self.assertIn(("robots.txt", "https://example.com/public"), values)
        self.assertIn(("sitemap.xml", "https://example.com/page"), values)
        self.assertNotIn(("sitemap.xml", "https://evil.test/page"), values)

    def test_run_web_audit_reports_the_security_posture(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            if path == "/":
                return (
                    200,
                    {
                        "content-type": "text/html",
                        "access-control-allow-origin": "*",
                    },
                    b"<html>ok</html>",
                )
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        posture = result.data["security_posture"]
        types = {finding["type"] for finding in posture}
        self.assertIn("permissive-cors", types)
        self.assertIn("missing-csp", types)

    def test_run_web_audit_backs_off_on_repeated_blocks(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            return 429, {"retry-after": "0"}, b"slow down"

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        self.assertAlmostEqual(result.data["adaptive_delay_seconds"], 2.0)
        self.assertFalse(result.data["waf_blocked"])
        self.assertEqual(result.data["requests_made"], 6)

    def test_run_web_audit_stops_when_the_request_budget_is_exhausted(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            return 200, {"content-type": "text/html"}, b"<html>ok</html>"

        transport = _WebTransport(responder)
        with (
            patch("scope_scanner.web_audit._connection", side_effect=transport.connection),
            patch("scope_scanner.web_audit.AdaptivePolicy", _CappedPolicy),
        ):
            result = run_web_audit(context)
        self.assertTrue(result.data["waf_blocked"])
        self.assertEqual(result.data["requests_made"], 1)
        self.assertEqual(len(transport.requests), 1)
        errors = [probe["error"] for probe in result.data["probes"] if probe["error"]]
        self.assertTrue(any("RuntimeError" in str(error) for error in errors))

    def test_run_web_audit_reports_a_timeout_when_the_deadline_is_reached(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))
        calls = {"count": 0}

        def fake_monotonic() -> float:
            calls["count"] += 1
            return 0.0 if calls["count"] == 1 else 1000.0

        transport = _WebTransport(lambda host, port, path, headers: (200, {}, b""))
        with (
            patch("scope_scanner.web_audit._connection", side_effect=transport.connection),
            patch("scope_scanner.web_audit.time.monotonic", side_effect=fake_monotonic),
        ):
            result = run_web_audit(context)
        self.assertEqual(result.status, "timeout")
        self.assertIn("deadline", result.error)
        self.assertEqual(result.data["probes"], [])
        self.assertEqual(transport.requests, [])

    def test_run_web_audit_probes_alternate_ports_for_standard_profiles(self) -> None:
        context = self.make_context(profile="standard", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            result = run_web_audit(context)
        ports = {request["port"] for request in transport.requests}
        self.assertIn(8080, ports)
        self.assertIn(8443, ports)
        host_headers = {(request["port"], request["headers"]["Host"]) for request in transport.requests}
        self.assertIn((8080, "example.com:8080"), host_headers)
        self.assertIn((8443, "example.com:8443"), host_headers)
        self.assertIn((80, "example.com"), host_headers)
        self.assertEqual(result.status, "success")

    def test_run_web_audit_quick_profile_skips_alternate_ports(self) -> None:
        context = self.make_context(profile="quick", scope=Scope(domains={"example.com"}))

        def responder(host, port, path, headers):
            return 404, {}, b""

        transport = _WebTransport(responder)
        with patch("scope_scanner.web_audit._connection", side_effect=transport.connection):
            run_web_audit(context)
        ports = {request["port"] for request in transport.requests}
        self.assertNotIn(8080, ports)
        self.assertNotIn(8443, ports)


# --------------------------------------------------------------------------- #
# wordlists
# --------------------------------------------------------------------------- #


class _FakeWordlistResponse:
    def __init__(self, status: int = 200, body: bytes = b"", chunk_size: int = 65536, ignore_limit: bool = False):
        self.status = status
        self._remaining = body
        self._chunk_size = chunk_size
        self._ignore_limit = ignore_limit

    def read(self, limit: int | None = None) -> bytes:
        if not self._remaining:
            return b""
        if self._ignore_limit:
            data, self._remaining = self._remaining, b""
            return data
        size = self._chunk_size if limit is None else min(limit, self._chunk_size)
        data, self._remaining = self._remaining[:size], self._remaining[size:]
        return data


class _FakeWordlistConnection:
    def __init__(
        self,
        host: str,
        port: int,
        timeout: int | None = None,
        response=None,
        error: BaseException | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.response = response
        self.error = error
        self.requested: tuple[str, str, dict[str, str]] | None = None
        self.closed = False

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
        if self.error is not None:
            raise self.error
        self.requested = (method, path, dict(headers or {}))

    def getresponse(self):
        return self.response

    def close(self) -> None:
        self.closed = True


class WordlistManagerTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        sleep_patcher = patch("scope_scanner.wordlists.time.sleep")
        self.sleep = sleep_patcher.start()
        self.addCleanup(sleep_patcher.stop)
        self._temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.root = Path(self._temporary.name)
        self.manager = WordlistManager(self.root)

    def _write_cached(self, content: bytes = b"www\napi\n", key: str = "subdomains/quick") -> tuple[Path, str]:
        path = self.root / "subdomains-quick.txt"
        path.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        (self.root / "integrity.json").write_text(json.dumps({key: digest}), encoding="utf-8")
        return path, digest

    def test_ensure_returns_the_cached_file_when_the_hash_matches(self) -> None:
        path, digest = self._write_cached()
        with patch("scope_scanner.wordlists.WordlistManager._download") as download:
            wordlist = self.manager.ensure("subdomains", "quick", auto_download=False)
        download.assert_not_called()
        self.assertIsNotNone(wordlist)
        self.assertEqual(wordlist.kind, "subdomains")
        self.assertEqual(wordlist.profile, "quick")
        self.assertEqual(wordlist.path, path)
        self.assertEqual(wordlist.sha256, digest)

    def test_ensure_redownloads_when_the_cached_file_is_corrupted(self) -> None:
        self._write_cached(content=b"www\n")
        destination = self.root / "subdomains-quick.txt"
        destination.write_bytes(b"corrupt\n")
        digest = hashlib.sha256(b"fresh\n").hexdigest()
        with patch("scope_scanner.wordlists.WordlistManager._download", return_value=digest) as download:
            wordlist = self.manager.ensure("subdomains", "quick", auto_download=True)
        download.assert_called_once()
        self.assertEqual(download.call_args.args[0], "subdomains")
        self.assertEqual(download.call_args.args[1], "quick")
        self.assertEqual(download.call_args.args[2], "Discovery/DNS/subdomains-top1million-5000.txt")
        self.assertEqual(download.call_args.args[3], destination)
        self.assertEqual(wordlist.sha256, digest)
        manifest = json.loads((self.root / "integrity.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["subdomains/quick"], digest)

    def test_ensure_prompts_before_downloading(self) -> None:
        with (
            patch("builtins.input", return_value="n") as prompt,
            patch("scope_scanner.wordlists.WordlistManager._download") as download,
        ):
            wordlist = self.manager.ensure("subdomains", "quick", auto_download=False)
        prompt.assert_called_once()
        self.assertIn("Download subdomains wordlist for quick?", prompt.call_args.args[0])
        download.assert_not_called()
        self.assertIsNone(wordlist)

    def test_ensure_downloads_after_an_affirmative_prompt(self) -> None:
        digest = hashlib.sha256(b"data\n").hexdigest()
        with (
            patch("builtins.input", return_value="YES"),
            patch("scope_scanner.wordlists.WordlistManager._download", return_value=digest) as download,
        ):
            wordlist = self.manager.ensure("subdomains", "quick", auto_download=False)
        download.assert_called_once()
        self.assertIsNotNone(wordlist)
        self.assertEqual(wordlist.sha256, digest)

    def test_ensure_returns_none_when_the_prompt_is_interrupted(self) -> None:
        with (
            patch("builtins.input", side_effect=EOFError),
            patch("scope_scanner.wordlists.WordlistManager._download") as download,
        ):
            self.assertIsNone(self.manager.ensure("subdomains", "quick", auto_download=False))
        download.assert_not_called()

    def test_ensure_returns_none_on_keyboard_interrupt(self) -> None:
        with (
            patch("builtins.input", side_effect=KeyboardInterrupt),
            patch("scope_scanner.wordlists.WordlistManager._download") as download,
        ):
            self.assertIsNone(self.manager.ensure("subdomains", "quick", auto_download=False))
        download.assert_not_called()

    def test_ensure_rejects_unknown_kinds_and_profiles(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self.manager.ensure("bogus", "quick", auto_download=False)
        self.assertIn("Unknown wordlist profile: bogus/quick", str(caught.exception))
        with self.assertRaises(ValueError) as caught:
            self.manager.ensure("subdomains", "bogus", auto_download=False)
        self.assertIn("Unknown wordlist profile: subdomains/bogus", str(caught.exception))

    def test_manifest_tolerates_corrupt_json(self) -> None:
        (self.root / "integrity.json").write_text("not json at all", encoding="utf-8")
        self.assertEqual(self.manager._manifest(), {})
        with (
            patch("builtins.input", return_value="n"),
            patch("scope_scanner.wordlists.WordlistManager._download") as download,
        ):
            self.assertIsNone(self.manager.ensure("subdomains", "quick", auto_download=False))
        download.assert_not_called()

    def test_manifest_tolerates_non_object_json(self) -> None:
        (self.root / "integrity.json").write_text("[]", encoding="utf-8")
        self.assertEqual(self.manager._manifest(), {})

    def test_manifest_tolerates_unreadable_files(self) -> None:
        (self.root / "integrity.json").write_text("{}", encoding="utf-8")
        with patch.object(Path, "read_text", side_effect=OSError("permission denied")):
            self.assertEqual(self.manager._manifest(), {})

    def test_valid_file_checks_the_digest(self) -> None:
        path, digest = self._write_cached(content=b"payload\n")
        self.assertTrue(self.manager._valid_file(path, digest))
        self.assertFalse(self.manager._valid_file(path, "0" * 64))
        self.assertFalse(self.manager._valid_file(self.root / "missing.txt", digest))

    def test_download_retries_three_times_before_failing(self) -> None:
        connections: list[_FakeWordlistConnection] = []

        def factory(host, port, timeout=None):
            connection = _FakeWordlistConnection(host, port, timeout, error=OSError("network unreachable"))
            connections.append(connection)
            return connection

        destination = self.root / "subdomains-quick.txt"
        with patch("scope_scanner.wordlists.http.client.HTTPSConnection", side_effect=factory) as constructor:
            with self.assertRaises(ScopeError) as caught:
                self.manager._download("subdomains", "quick", "Discovery/DNS/list.txt", destination)
        self.assertEqual(constructor.call_count, 3)
        self.assertEqual(self.sleep.call_count, 3)
        self.assertIn("Unable to download wordlist subdomains/quick", str(caught.exception))
        self.assertIn("network unreachable", str(caught.exception))
        self.assertFalse(destination.exists())
        self.assertFalse(destination.with_suffix(".download").exists())
        self.assertTrue(all(connection.closed for connection in connections))

    def test_download_recovers_after_a_transient_failure(self) -> None:
        payload = b"www\napi\n"
        connections: list[_FakeWordlistConnection] = []

        def factory(host, port, timeout=None):
            if not connections:
                connection = _FakeWordlistConnection(host, port, timeout, error=OSError("temporary"))
            else:
                connection = _FakeWordlistConnection(
                    host, port, timeout, response=_FakeWordlistResponse(status=200, body=payload)
                )
            connections.append(connection)
            return connection

        destination = self.root / "subdomains-quick.txt"
        with patch("scope_scanner.wordlists.http.client.HTTPSConnection", side_effect=factory):
            digest = self.manager._download("subdomains", "quick", "Discovery/DNS/list.txt", destination)
        self.assertEqual(len(connections), 2)
        self.assertEqual(destination.read_bytes(), payload)
        self.assertEqual(digest, hashlib.sha256(payload).hexdigest())
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)
        method, path, headers = connections[1].requested
        self.assertEqual(method, "GET")
        self.assertIn("/danielmiessler/SecLists/", path)
        self.assertIn("ScopeScan/2.0", headers["User-Agent"])

    def test_download_fails_on_a_non_200_status(self) -> None:
        def factory(host, port, timeout=None):
            return _FakeWordlistConnection(host, port, timeout, response=_FakeWordlistResponse(status=404))

        with patch("scope_scanner.wordlists.http.client.HTTPSConnection", side_effect=factory):
            with self.assertRaises(ScopeError) as caught:
                self.manager._download("subdomains", "quick", "Discovery/DNS/list.txt", self.root / "out.txt")
        self.assertIn("HTTP 404", str(caught.exception))
        self.assertEqual(self.sleep.call_count, 3)

    def test_download_reports_progress(self) -> None:
        body = b"a" * (4 * 1024 * 1024 + 1)

        def factory(host, port, timeout=None):
            return _FakeWordlistConnection(
                host, port, timeout, response=_FakeWordlistResponse(status=200, body=body)
            )

        output = io.StringIO()
        with patch("scope_scanner.wordlists.http.client.HTTPSConnection", side_effect=factory):
            with contextlib.redirect_stdout(output):
                self.manager._download("subdomains", "quick", "Discovery/DNS/list.txt", self.root / "out.txt")
        self.assertIn("Downloading subdomains/quick: 4.0 MiB", output.getvalue())

    def test_save_manifest_writes_sorted_json_with_tight_permissions(self) -> None:
        self.manager._save_manifest({"subdomains/quick": "abc", "directories/quick": "def"})
        manifest_path = self.root / "integrity.json"
        self.assertTrue(manifest_path.is_file())
        self.assertEqual(stat.S_IMODE(manifest_path.stat().st_mode), 0o600)
        content = manifest_path.read_text(encoding="utf-8")
        self.assertTrue(content.endswith("\n"))
        self.assertLess(content.index("directories/quick"), content.index("subdomains/quick"))
        self.assertEqual(json.loads(content), {"subdomains/quick": "abc", "directories/quick": "def"})

    def test_entries_skips_comments_and_blank_lines_and_honours_the_limit(self) -> None:
        path = self.root / "entries.txt"
        path.write_text("# comment\n\nwww\napi\nmail\n", encoding="utf-8")
        wordlist = Wordlist("subdomains", "quick", path, "0" * 64)
        self.assertEqual(self.manager.entries(wordlist, 2), ["www", "api"])
        self.assertEqual(self.manager.entries(wordlist, 10), ["www", "api", "mail"])


# --------------------------------------------------------------------------- #
# fuzzing
# --------------------------------------------------------------------------- #


class _FakeWordlistManager:
    def __init__(self, entries_by_kind: dict[str, list[str]]) -> None:
        self.entries_by_kind = entries_by_kind
        self.ensure_calls: list[tuple[str, str, bool]] = []

    def ensure(self, kind: str, profile: str, auto_download: bool) -> Wordlist | None:
        self.ensure_calls.append((kind, profile, auto_download))
        if kind not in self.entries_by_kind:
            return None
        return Wordlist(kind, profile, Path("/nonexistent/wordlist.txt"), "0" * 64)

    def entries(self, wordlist: Wordlist, limit: int) -> list[str]:
        return list(self.entries_by_kind.get(wordlist.kind, []))[:limit]


class _FakeFuzzTransport:
    """Deterministic replacement for ``fuzzing._request``."""

    def __init__(self, responder) -> None:
        self.responder = responder
        self.calls: list[dict[str, object]] = []

    def __call__(self, url: str, host_header: str | None, timeout: int) -> dict[str, object]:
        self.calls.append({"url": url, "host_header": host_header, "timeout": timeout})
        status, headers, body = self.responder(url, host_header)
        return {
            "status": status,
            "headers": headers,
            "body": body,
            "signature": _signature(status, body),
        }

    @property
    def roots(self) -> set[str]:
        roots: set[str] = set()
        for call in self.calls:
            url = str(call["url"])
            without_scheme = url.split("://", 1)[1]
            roots.add(without_scheme.split("/", 1)[0])
        return roots


class FuzzingTests(_ContextCase):
    def _patch_manager(self, manager: _FakeWordlistManager):
        return patch("scope_scanner.fuzzing.WordlistManager", lambda: manager)

    def test_signature_normalises_digits_and_long_hex_values(self) -> None:
        first = _signature(200, b"item 1234 value")
        second = _signature(200, b"item 9876 value")
        self.assertEqual(first.structural_hash, second.structural_hash)
        self.assertTrue(_similar(first, second))
        different = _signature(200, b"item 1234 value with more words")
        self.assertFalse(_similar(first, different))
        self.assertNotEqual(_signature(200, b"a").status, _signature(404, b"a").status)

    def test_run_fuzzing_filters_wildcard_dns_answers(self) -> None:
        context = self.make_context(
            target="example.com",
            profile="quick",
            scope=Scope(suffixes={"example.com"}),
        )
        manager = _FakeWordlistManager({"subdomains": ["wild", "real"], "vhost": [], "directories": []})

        def resolver(name: str) -> list[str]:
            if name.startswith("scope-scan-"):
                return ["203.0.113.10"]
            return {"wild.example.com": ["203.0.113.10"], "real.example.com": ["198.51.100.5"]}.get(name, [])

        transport = _FakeFuzzTransport(lambda url, host_header: (404, {}, b"not found"))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", side_effect=resolver),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(result.data["wildcard_addresses"], ["203.0.113.10"])
        self.assertEqual(result.data["dns"], [{"domain": "real.example.com", "addresses": ["198.51.100.5"]}])
        domains = [item["value"] for item in result.discoveries if item["kind"] == "domain"]
        self.assertEqual(domains, ["real.example.com"])
        self.assertEqual(manager.ensure_calls[0], ("subdomains", "quick", False))

    def test_run_fuzzing_reports_vhost_differences(self) -> None:
        context = self.make_context(
            target="example.com",
            profile="quick",
            scope=Scope(suffixes={"example.com"}),
            approved_addresses=["203.0.113.10"],
        )
        manager = _FakeWordlistManager({"subdomains": [], "vhost": ["admin"], "directories": []})

        def responder(url, host_header):
            if host_header == "admin.example.com":
                return 200, {}, b"admin panel with distinct content"
            if url.endswith("/"):
                return 200, {}, b"default landing page"
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(len(result.data["vhost"]), 1)
        record = result.data["vhost"][0]
        self.assertEqual(record["ip"], "203.0.113.10")
        self.assertEqual(record["host"], "admin.example.com")
        self.assertEqual(record["status"], 200)
        self.assertEqual(record["length"], len(b"admin panel with distinct content"))
        vhost_discoveries = [item for item in result.discoveries if item["source"] == "vhost-fuzz"]
        self.assertEqual(len(vhost_discoveries), 1)
        self.assertEqual(vhost_discoveries[0]["value"], "http://203.0.113.10/")
        self.assertEqual(vhost_discoveries[0]["metadata"]["host"], "admin.example.com")

    def test_run_fuzzing_skips_vhost_names_outside_the_scope(self) -> None:
        context = self.make_context(
            target="example.com",
            profile="quick",
            scope=Scope(domains={"example.com"}),
            approved_addresses=["203.0.113.10"],
        )
        manager = _FakeWordlistManager({"subdomains": [], "vhost": ["admin"], "directories": []})
        transport = _FakeFuzzTransport(lambda url, host_header: (200, {}, b"content"))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.data["vhost"], [])
        self.assertFalse([call for call in transport.calls if call["host_header"]])

    def test_run_fuzzing_filters_soft_404_directory_responses(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": ["admin"]})
        soft_404 = b"<html>not found</html>"

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, soft_404
            if url.endswith("/admin"):
                return 200, {}, soft_404
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.data["directories"], [])
        self.assertFalse([item for item in result.discoveries if item["source"] == "directory-fuzz"])

    def test_run_fuzzing_reports_distinct_directory_content(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": ["admin"]})
        body = b"<html><body>administrative console</body></html>"

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, b"<html>not found</html>"
            if url.endswith("/admin"):
                return 200, {}, body
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(len(result.data["directories"]), 2)
        for record in result.data["directories"]:
            self.assertTrue(record["url"].endswith("/admin"))
            self.assertEqual(record["severity"], "info")
            self.assertEqual(record["evidence_sha256"], hashlib.sha256(body).hexdigest())

    def test_run_fuzzing_reports_sensitive_env_and_git_files(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})
        env_body = b"API_KEY=supersecret\n"
        git_body = b"ref: refs/heads/main\n"

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, b"<html>not found</html>"
            if url.endswith("/.env"):
                return 200, {}, env_body
            if url.endswith("/.git/HEAD"):
                return 200, {}, git_body
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        findings = result.data["directories"]
        self.assertEqual(len(findings), 4)
        env_findings = [item for item in findings if item["url"].endswith("/.env")]
        git_findings = [item for item in findings if item["url"].endswith("/.git/HEAD")]
        self.assertEqual(len(env_findings), 2)
        self.assertEqual(len(git_findings), 2)
        for record in env_findings:
            self.assertEqual(record["severity"], "critical")
            self.assertEqual(record["evidence_sha256"], hashlib.sha256(env_body).hexdigest())
        for record in git_findings:
            self.assertEqual(record["severity"], "critical")
            self.assertEqual(record["evidence_sha256"], hashlib.sha256(git_body).hexdigest())

    def test_run_fuzzing_rejects_invalid_env_and_git_payloads(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, b"<html>not found</html>"
            if url.endswith("/.env"):
                return 200, {}, b"nothing useful in here"
            if url.endswith("/.git/HEAD"):
                return 200, {}, b"garbage payload"
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.data["directories"], [])

    def test_run_fuzzing_validates_swagger_payloads(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, b"<html>not found</html>"
            if url.endswith("/swagger.json"):
                return 200, {}, b'{"unrelated": true}'
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.data["directories"], [])

    def test_run_fuzzing_reports_a_valid_swagger_document(self) -> None:
        context = self.make_context(target="example.com", profile="quick", scope=Scope(domains={"example.com"}))
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})
        payload = b'{"swagger": "2.0", "paths": {}}'

        def responder(url, host_header):
            if "/scope-scan-" in url:
                return 200, {}, b"<html>not found</html>"
            if url.endswith("/swagger.json"):
                return 200, {}, payload
            return 404, {}, b"not found"

        transport = _FakeFuzzTransport(responder)
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        findings = result.data["directories"]
        self.assertEqual(len(findings), 2)
        for record in findings:
            self.assertTrue(record["url"].endswith("/swagger.json"))
            self.assertEqual(record["severity"], "medium")

    def test_run_fuzzing_deduplicates_canonical_base_urls(self) -> None:
        scope = Scope(domains={"example.com"})
        store = DiscoveryStore(scope)
        store.add("url", "https://example.com:443/", "test")
        store.add("url", "http://example.com:80/", "test")
        store.add("url", "https://example.com/", "test")
        context = self.make_context(profile="quick", scope=scope, discoveries=store)
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})
        transport = _FakeFuzzTransport(lambda url, host_header: (404, {}, b"not found"))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            run_fuzzing(context)
        self.assertEqual(transport.roots, {"example.com"})
        calibration_calls = [call for call in transport.calls if "/scope-scan-" in str(call["url"])]
        self.assertEqual(len(calibration_calls), 6)

    def test_run_fuzzing_uses_ip_targets_without_dns_fuzzing(self) -> None:
        context = self.make_context(target="203.0.113.10", kind="ip", profile="quick")
        manager = _FakeWordlistManager({"subdomains": ["ignored"], "vhost": [], "directories": []})
        transport = _FakeFuzzTransport(lambda url, host_header: (404, {}, b"not found"))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=["198.51.100.1"]) as resolver,
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        resolver.assert_not_called()
        self.assertEqual([call[0] for call in manager.ensure_calls], ["vhost", "directories"])
        self.assertEqual(result.data["dns"], [])
        self.assertEqual(transport.roots, {"203.0.113.10"})

    def test_run_fuzzing_brackets_ipv6_targets(self) -> None:
        context = self.make_context(target="2001:db8::1", kind="ip", profile="quick")
        manager = _FakeWordlistManager({"subdomains": [], "vhost": [], "directories": []})
        transport = _FakeFuzzTransport(lambda url, host_header: (404, {}, b"not found"))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            run_fuzzing(context)
        self.assertEqual(transport.roots, {"[2001:db8::1]"})

    def test_run_fuzzing_skips_unreachable_vhost_and_directory_endpoints(self) -> None:
        context = self.make_context(
            target="example.com",
            profile="quick",
            scope=Scope(suffixes={"example.com"}),
            approved_addresses=["203.0.113.10"],
        )
        manager = _FakeWordlistManager({"subdomains": [], "vhost": ["admin", "api"], "directories": ["secret"]})
        transport = _FakeFuzzTransport(lambda url, host_header: (0, {}, b""))
        with (
            self._patch_manager(manager),
            patch("scope_scanner.fuzzing._resolve", return_value=[]),
            patch("scope_scanner.fuzzing._request", transport),
        ):
            result = run_fuzzing(context)
        self.assertEqual(result.status, "success")
        self.assertFalse([call for call in transport.calls if call["host_header"]])
        self.assertFalse([call for call in transport.calls if str(call["url"]).endswith("/secret")])
        self.assertGreaterEqual(len(result.data["errors"]), 2)

    def test_wordlist_manager_suppresses_prompt_when_env_set(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manager = WordlistManager(Path(directory))
            self.assertFalse(manager.is_cached("subdomains", "quick"))
            with (
                patch.dict("os.environ", {"SCOPE_SCAN_NO_WORDLIST_PROMPT": "1"}),
                patch("builtins.input") as prompt,
            ):
                self.assertIsNone(manager.ensure("subdomains", "quick", auto_download=False))
            prompt.assert_not_called()


if __name__ == "__main__":
    unittest.main()
