from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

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
    run_http,
    run_nikto,
    run_nuclei_http,
)


class ModuleTests(unittest.TestCase):
    def context(self, profile: str = "standard", kind: str = "domain") -> ScanContext:
        return ScanContext(
            "example.com" if kind == "domain" else "192.0.2.1", kind, profile, "direct", Path(tempfile.gettempdir()), 60
        )

    def test_nmap_uses_unprivileged_tcp_and_no_udp(self) -> None:
        for profile in ("quick", "standard", "deep"):
            command = nmap_command(self.context(profile))
            self.assertIn("-sT", command)
            self.assertIn("-Pn", command)
            self.assertNotIn("-sS", command)
            self.assertNotIn("-sU", command)
            if profile != "quick":
                self.assertIn("default and not external and not broadcast", command)

    def test_active_modules_require_explicit_opt_in(self) -> None:
        module = next(module for module in available_modules(self.context("deep")) if module.name == "nikto")
        result = execute_module(module, self.context("deep"))
        self.assertEqual(result.status, "skipped")
        self.assertIn("--active", result.error)

    def test_ipv6_url_host_and_nmap_flag(self) -> None:
        self.assertEqual(format_url_host("2001:db8::1"), "[2001:db8::1]")
        context = ScanContext("2001:db8::1", "ip", "quick", "direct", Path(tempfile.gettempdir()), 60)
        self.assertIn("-6", nmap_command(context))

    def test_oniux_nmap_disables_reverse_dns(self) -> None:
        context = ScanContext("example.com", "domain", "quick", "oniux", Path(tempfile.gettempdir()), 60)
        command = nmap_command(context)
        self.assertIn("-n", command)
        self.assertIn("-sT", command)
        self.assertIn("-Pn", command)

    def test_oniux_dns_marks_synthetic_addresses(self) -> None:
        context = ScanContext("example.com", "domain", "quick", "oniux", Path(tempfile.gettempdir()), 60)
        with patch("scope_scanner.modules._resolve_direct", return_value=["10.1.2.3"]):
            result = run_dns(context)
        self.assertEqual(result.status, "success")
        self.assertTrue(result.data["synthetic_oniux_addresses"])

    def test_oniux_dns_does_not_mark_preflight_address_as_synthetic(self) -> None:
        context = ScanContext(
            "example.com",
            "domain",
            "quick",
            "oniux",
            Path(tempfile.gettempdir()),
            60,
            approved_addresses=["10.1.2.3"],
        )
        with patch("scope_scanner.modules._resolve_direct", return_value=["10.1.2.3"]):
            result = run_dns(context)
        self.assertFalse(result.data["synthetic_oniux_addresses"])
        self.assertEqual(result.data["synthetic_addresses"], [])
        self.assertIn("preflight-approved", result.data["note"])

    def test_deep_nmap_covers_all_tcp_ports(self) -> None:
        self.assertIn("-p-", nmap_command(self.context("deep")))

    def test_nmap_xml_is_parsed_into_open_services(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "nmap.xml"
            path.write_text(
                """<?xml version=\"1.0\"?><nmaprun><host>
                <address addr=\"192.0.2.1\" addrtype=\"ipv4\"/>
                <hostnames><hostname name=\"example.com\" type=\"PTR\"/></hostnames>
                <ports>
                <port protocol=\"tcp\" portid=\"80\"><state state=\"open\"/>
                <service name=\"http\" product=\"nginx\" version=\"1.27\"/>
                <script id=\"http-title\" output=\"Example\"/></port>
                <port protocol=\"tcp\" portid=\"22\"><state state=\"closed\"/></port>
                </ports></host></nmaprun>""",
                encoding="utf-8",
            )
            parsed = parse_nmap_xml(path)
        host = parsed["hosts"][0]
        self.assertEqual(len(host["open_ports"]), 1)
        self.assertEqual(host["open_ports"][0]["port"], 80)
        self.assertEqual(host["open_ports"][0]["service"]["product"], "nginx")
        self.assertEqual(host["open_ports"][0]["scripts"][0]["id"], "http-title")

    def test_json_lines_parser_retains_findings_and_counts_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "findings.jsonl"
            path.write_text('{"id":"one","severity":"high"}\ninvalid\n{"id":"two"}\n', encoding="utf-8")
            findings, errors, truncated = parse_json_lines(path)
        self.assertEqual([finding["id"] for finding in findings], ["one", "two"])
        self.assertEqual(errors, 1)
        self.assertFalse(truncated)

    def test_nuclei_findings_are_embedded_in_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = ScanContext("example.com", "domain", "deep", "direct", Path(directory), 60)
            (Path(directory) / "nuclei-http.jsonl").write_text('{"id":"finding","severity":"high"}\n', encoding="utf-8")
            completed = ModuleResult(name="nuclei-http")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nuclei_http(context)
        self.assertEqual(result.data["finding_count"], 1)
        self.assertIn("1 finding", result.summary)

    def test_nikto_findings_are_embedded_in_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            context = ScanContext("example.com", "domain", "deep", "direct", Path(directory), 60)
            (Path(directory) / "nikto.json").write_text(
                '[{"vulnerabilities":[{"id":"one"},{"id":"two"}]}]',
                encoding="utf-8",
            )
            completed = ModuleResult(name="nikto")
            completed.finish("success")
            with patch("scope_scanner.modules.run_command", return_value=completed):
                result = run_nikto(context)
        self.assertEqual(result.data["finding_count"], 2)
        self.assertIn("2 finding", result.summary)

    def test_nikto_is_noninteractive_and_does_not_use_removed_flag(self) -> None:
        command = nikto_command(self.context("deep"))
        self.assertIn("-nointeractive", command)
        self.assertIn("-nocheck", command)
        self.assertNotIn("-no404", command)
        self.assertIn("json", command)

    def test_domain_only_modules_are_omitted_for_ip(self) -> None:
        names = {module.name for module in available_modules(self.context("deep", "ip"))}
        self.assertNotIn("subfinder", names)
        self.assertNotIn("dnsx", names)
        self.assertIn("nmap", names)

    def test_onion_unsupported_module_is_explicitly_skipped(self) -> None:
        host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        context = ScanContext(host, "domain", "quick", "oniux", Path(tempfile.gettempdir()), 60)
        module = ScanModule("nmap", "quick", "nmap", False, lambda _: None)
        result = execute_module(module, context)
        self.assertEqual(result.status, "skipped")
        self.assertIn("SOCKS5h", result.error)

    def test_onion_http_uses_socks_connection(self) -> None:
        host = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion"
        context = ScanContext(host, "domain", "quick", "oniux", Path(tempfile.gettempdir()), 60)
        response = Mock(status=200, reason="OK")
        response.getheaders.return_value = []
        response.read.return_value = b"<title>Onion lab</title>"
        connection = Mock()
        connection.sock = Mock()
        connection.getresponse.return_value = response
        with patch("scope_scanner.modules.open_http_connection", return_value=connection) as open_connection:
            result = run_http(context)
        self.assertEqual(result.status, "success")
        self.assertEqual(open_connection.call_count, 2)
        self.assertEqual(result.data["probes"][0]["status"], 200)
        self.assertEqual(result.data["probes"][0]["title"], "Onion lab")

    def test_missing_binary_is_skipped(self) -> None:
        module = next(module for module in available_modules(self.context()) if module.name == "nmap")
        with patch("scope_scanner.modules.shutil.which", return_value=None):
            result = execute_module(module, self.context())
        self.assertEqual(result.status, "skipped")

    def test_unhandled_module_exception_becomes_result(self) -> None:
        def explode(_: ScanContext) -> ModuleResult:
            raise RuntimeError("test failure")

        module = ScanModule("broken", "quick", None, False, explode)
        result = execute_module(module, self.context())
        self.assertEqual(result.status, "error")
        self.assertIsInstance(result, ModuleResult)


if __name__ == "__main__":
    unittest.main()
