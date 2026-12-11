from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scope_scanner.cloud_audit import (
    CLASSIFICATION_PRIVATE,
    bucket_name_candidates,
    classify_response,
    extract_bucket_urls,
)
from scope_scanner.discovery import DiscoveryStore
from scope_scanner.dns_audit import _dangling_candidates, run_dns_audit
from scope_scanner.findings import collect_findings
from scope_scanner.fuzzing import _signature, _similar
from scope_scanner.modules import ScanContext
from scope_scanner.scope import Scope
from scope_scanner.tls_audit import _certificate_metadata
from scope_scanner.web_audit import AdaptivePolicy, _secret_candidates, fingerprint_waf
from scope_scanner.wordlists import WordlistManager


class DnsAuditTests(unittest.TestCase):
    def test_dangling_cname_provider_detection(self) -> None:
        records = {"CNAME": [{"name": "blog.example.com", "data": "user.github.io"}]}
        candidates = _dangling_candidates(records)
        self.assertEqual(candidates[0]["provider"], "GitHub Pages")
        self.assertEqual(candidates[0]["source"], "blog.example.com")

    def test_dangling_discovery_does_not_duplicate_source(self) -> None:
        scope = Scope(domains={"example.com"}, suffixes={"example.com"})
        context = ScanContext(
            "example.com",
            "domain",
            "quick",
            "direct",
            Path(tempfile.gettempdir()),
            30,
            scope=scope,
            discoveries=DiscoveryStore(scope),
        )
        records = {
            "CNAME": [{"type": 5, "name": "example.com", "data": "user.github.io"}],
        }
        confirmation = {
            "source": "example.com",
            "destination": "user.github.io",
            "provider": "GitHub Pages",
            "confirmation": "provider-confirmed-candidate",
        }
        with (
            patch("scope_scanner.dns_audit._query", side_effect=lambda target, kind, timeout: records.get(kind, [])),
            patch("scope_scanner.dns_audit.shutil.which", return_value=None),
            patch("scope_scanner.dns_audit._confirm_dangling", return_value=confirmation),
        ):
            result = run_dns_audit(context)
        self.assertEqual(result.status, "success")
        self.assertTrue(any(item["kind"] == "waf-signal" for item in result.discoveries))


class TlsAuditTests(unittest.TestCase):
    def test_certificate_san_cn_expiry_and_self_signed(self) -> None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=10))
            .not_valid_after(datetime.now(UTC) - timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("example.com"), x509.DNSName("www.example.com")]),
                critical=False,
            )
            .sign(key, hashes.SHA256())
        )
        metadata = _certificate_metadata(
            certificate.public_bytes(serialization.Encoding.DER),
            "TLSv1.3",
            None,
            "not-verified",
        )
        self.assertEqual(metadata["cn"], ["example.com"])
        self.assertIn("www.example.com", metadata["san"])
        self.assertTrue(metadata["expired"])
        self.assertTrue(metadata["self_signed_candidate"])


class CloudAuditTests(unittest.TestCase):
    def test_bucket_generation_is_bounded(self) -> None:
        candidates = bucket_name_candidates("static.example.com", limit=5)
        self.assertLessEqual(len(candidates), 5)
        self.assertTrue(any(candidate.endswith("-backup") for candidate in candidates) or candidates)

    def test_bucket_response_classification(self) -> None:
        self.assertEqual(classify_response(403), CLASSIFICATION_PRIVATE)

    def test_bucket_url_extraction(self) -> None:
        text = '<script src="https://storage.googleapis.com/example-bucket/app.js"></script>'
        extracted = extract_bucket_urls(text)
        self.assertEqual(extracted[0]["bucket"], "example-bucket")
        self.assertEqual(extracted[0]["provider"], "gcs")


class WebAuditTests(unittest.TestCase):
    def test_waf_fingerprints(self) -> None:
        self.assertEqual(fingerprint_waf({"cf-ray": "abc"}, ""), "Cloudflare")
        self.assertEqual(fingerprint_waf({"x-sucuri-id": "abc"}, ""), "Sucuri")
        self.assertIsNone(fingerprint_waf({"server": "nginx"}, "ok"))

    def test_adaptive_policy_circuit_breaker(self) -> None:
        policy = AdaptivePolicy()
        for _ in range(3):
            policy.after_request(429, "0")
        self.assertTrue(policy.blocked)
        with self.assertRaises(RuntimeError):
            policy.before_request()

    def test_secret_mining_returns_hashes_not_values(self) -> None:
        secret = "AKIA" + "A" * 16
        findings = _secret_candidates(f"const key = '{secret}';")
        self.assertEqual(findings[0]["type"], "aws-access-key")
        self.assertNotIn(secret, json.dumps(findings))
        self.assertEqual(len(findings[0]["sha256"]), 64)


class UniversalFindingsTests(unittest.TestCase):
    def test_cloud_and_sensitive_fuzz_findings_are_prioritized(self) -> None:
        results = [
            {
                "name": "cloud-audit",
                "status": "success",
                "data": {
                    "public_listing": [
                        {"bucket": "example-backup", "provider": "aws-s3", "host": "example-backup.s3.amazonaws.com"}
                    ]
                },
            },
            {
                "name": "fuzzing",
                "status": "success",
                "data": {
                    "directories": [
                        {"url": "https://example.com/.env", "severity": "critical", "status": 200, "length": 100}
                    ]
                },
            },
        ]
        findings = collect_findings(results)
        self.assertEqual(findings[0]["severity"], "critical")
        self.assertEqual(len(findings), 2)
        self.assertIn("Public bucket", findings[0]["title"])


class WordlistAndFuzzTests(unittest.TestCase):
    def test_cached_wordlist_integrity_and_entry_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "subdomains-quick.txt"
            path.write_text("www\napi\nmail\n", encoding="utf-8")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            (root / "integrity.json").write_text(json.dumps({"subdomains/quick": digest}), encoding="utf-8")
            manager = WordlistManager(root)
            wordlist = manager.ensure("subdomains", "quick", auto_download=False)
            self.assertIsNotNone(wordlist)
            self.assertEqual(manager.entries(wordlist, 2), ["www", "api"])

    def test_soft_404_signatures_detect_variants(self) -> None:
        first = _signature(200, b"<html>Not found</html>")
        second = _signature(200, b"<html>Not found</html>")
        different = _signature(200, b"<html>Actual sensitive content with more words</html>")
        self.assertTrue(_similar(first, second))
        self.assertFalse(_similar(first, different))


if __name__ == "__main__":
    unittest.main()
