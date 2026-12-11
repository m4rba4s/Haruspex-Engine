from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch

from scope_scanner.models import ModuleResult
from scope_scanner.modules import ScanContext, ScanModule, execute_module, nmap_command, parse_nmap_xml
from scope_scanner.report import write_reports
from scope_scanner.runner import _clean_environment


class SecretHandlingTests(unittest.TestCase):
    def test_reports_redact_secrets_and_use_private_modes(self) -> None:
        secret_values = {
            "authorization": "Bearer synthetic-secret-value",
            "set-cookie": "session=synthetic-secret-value",
            "nested": {
                "token": "synthetic-token-value",
                "message": "nvapi-syntheticValue1234567890",
            },
        }
        original = json.dumps(secret_values)
        report = {
            "metadata": {"target": "example.com"},
            "summary": {"success": 1},
            "results": [{"name": "http", "status": "success", "data": secret_values}],
        }
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "reports"
            paths = write_reports(report, output)
            json_text = paths["json"].read_text()
            html_text = paths["html"].read_text()
            self.assertNotIn("synthetic-secret-value", json_text)
            self.assertNotIn("synthetic-secret-value", html_text)
            self.assertNotIn("synthetic-token-value", json_text)
            self.assertNotIn("nvapi-syntheticValue1234567890", html_text)
            self.assertIn("[REDACTED]", json_text)
            self.assertEqual(json.dumps(secret_values), original)
            self.assertEqual(stat.S_IMODE(paths["json"].stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths["html"].stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)

    def test_subprocess_environment_strips_credentials(self) -> None:
        environment = {
            "PATH": "/usr/bin",
            "HOME": "/home/test",
            "AWS_SECRET_ACCESS_KEY": "synthetic",
            "HTTP_PROXY": "http://user:pass@proxy",
            "SCOPE_SCAN_READY_FD": "9",
            "NMAP_UNPRIVILEGED": "1",
        }
        with patch.dict(os.environ, environment, clear=True):
            cleaned = _clean_environment()
        self.assertEqual(cleaned["PATH"], "/usr/bin")
        self.assertEqual(cleaned["NMAP_UNPRIVILEGED"], "1")
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", cleaned)
        self.assertNotIn("HTTP_PROXY", cleaned)
        self.assertNotIn("SCOPE_SCAN_READY_FD", cleaned)


class XmlBoundaryTests(unittest.TestCase):
    def test_standard_nmap_doctype_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_text(
                '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host>'
                '<address addr="192.0.2.1" addrtype="ipv4"/><ports/></host></nmaprun>',
                encoding="utf-8",
            )
            parsed = parse_nmap_xml(path)
        self.assertEqual(len(parsed["hosts"]), 1)

    def test_entity_declaration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_text(
                '<!DOCTYPE nmaprun [<!ENTITY exploit "value">]><nmaprun/>',
                encoding="utf-8",
            )
            with self.assertRaises(ET.ParseError):
                parse_nmap_xml(path)


class BinaryPinningTests(unittest.TestCase):
    def test_nmap_uses_resolved_absolute_binary(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = ScanContext(
                "example.com",
                "domain",
                "quick",
                "direct",
                Path(directory),
                60,
                binary_paths={"nmap": "/opt/scanner/nmap"},
            )
            self.assertEqual(nmap_command(context)[0], "/opt/scanner/nmap")
            module = ScanModule("nmap", "quick", "nmap", False, lambda _: ModuleResult(name="nmap"))
            with patch("scope_scanner.modules.shutil.which", return_value=None):
                result = execute_module(module, context)
            self.assertNotEqual(result.status, "skipped")


if __name__ == "__main__":
    unittest.main()
