from __future__ import annotations

import unittest
import unittest.mock
from typing import Any

from scope_scanner import evidence_graph as eg
from scope_scanner.evidence_graph import build_evidence_graph


class EvidenceGraphTests(unittest.TestCase):
    def test_bfs_attack_path_and_deduplication(self) -> None:
        discoveries: list[dict[str, Any]] = [
            {"kind": "domain", "value": "example.com", "source": "ct"},
            {
                "kind": "ip",
                "value": "192.0.2.10",
                "source": "dns",
                "metadata": {"in_scope": True},
            },
            {
                "kind": "ip",
                "value": "192.0.2.10",
                "source": "nmap",
                "metadata": {"in_scope": True},
            },
            {"kind": "bucket", "value": "backup", "source": "cloud"},
        ]
        findings = [
            {
                "severity": "high",
                "title": "Public bucket listing: backup",
                "source": "cloud-audit",
                "evidence": "s3",
                "recommendation": "Close",
                "category": "public-cloud-bucket",
            }
        ]
        graph = build_evidence_graph("example.com", findings, discoveries)
        self.assertEqual(graph["critical_path"][0], "target")
        self.assertTrue(graph["critical_path"])
        self.assertEqual(len([node for node in graph["nodes"] if node.get("value") == "192.0.2.10"]), 1)
        self.assertIn("mermaid", graph)
        self.assertIn("dot", graph)

    def test_low_severity_has_no_critical_path(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "info",
                    "title": "Note",
                    "source": "http",
                    "evidence": "x",
                    "recommendation": "x",
                    "category": "info",
                }
            ],
            [],
        )
        self.assertEqual(graph["critical_path"], [])

    def test_scope_and_escaping(self) -> None:
        discoveries = [
            {"kind": "domain", "value": "outside.test", "source": "ct"},
            {"kind": "domain", "value": 'example.com"><script>', "source": "ct"},
        ]
        findings = [
            {
                "severity": "high",
                "title": "Bad <script>alert(1)</script>",
                "source": "web",
                "evidence": "x",
                "recommendation": "x",
                "category": "web",
            }
        ]
        graph = build_evidence_graph("example.com", findings, discoveries)
        self.assertNotIn("outside.test", graph["mermaid"])
        self.assertNotIn("<script>alert(1)</script>", graph["mermaid"])
        self.assertNotIn("<script>alert(1)</script>", graph["dot"])


class EvidenceGraphScopeTests(unittest.TestCase):
    """Scope admission rules for every supported discovery kind."""

    def _node_values(self, target: str, discoveries: list[dict[str, object]]) -> list[str]:
        graph = build_evidence_graph(target, [], discoveries)
        return [node["value"] for node in graph["nodes"] if node.get("kind") != "target"]

    def test_domain_scope_admits_target_and_subdomains(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "domain", "value": "example.com"},
                {"kind": "domain", "value": "api.example.com"},
                {"kind": "domain", "value": "notexample.com"},
                {"kind": "domain", "value": "outside.test"},
            ],
        )
        self.assertIn("example.com", values)
        self.assertIn("api.example.com", values)
        self.assertNotIn("notexample.com", values)
        self.assertNotIn("outside.test", values)

    def test_url_discovery_uses_parsed_host(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "url", "value": "https://api.example.com/v1"},
                {"kind": "url", "value": "http://outside.test/v1"},
                {"kind": "url", "value": "ftp://example.com/file"},
                {"kind": "url", "value": "not a url"},
            ],
        )
        self.assertIn("https://api.example.com/v1", values)
        self.assertNotIn("http://outside.test/v1", values)
        self.assertNotIn("ftp://example.com/file", values)
        self.assertNotIn("not a url", values)

    def test_ip_discovery_requires_explicit_in_scope_for_domain_target(self) -> None:
        admitted = self._node_values(
            "example.com",
            [{"kind": "ip", "value": "192.0.2.10", "metadata": {"in_scope": True}}],
        )
        self.assertIn("192.0.2.10", admitted)

        unflagged = self._node_values(
            "example.com",
            [{"kind": "ip", "value": "192.0.2.10", "metadata": {}}],
        )
        self.assertNotIn("192.0.2.10", unflagged)

        explicitly_out = self._node_values(
            "example.com",
            [{"kind": "ip", "value": "192.0.2.10", "metadata": {"in_scope": False}}],
        )
        self.assertNotIn("192.0.2.10", explicitly_out)

        marked_out_of_scope = self._node_values(
            "example.com",
            [{"kind": "ip", "value": "192.0.2.10", "metadata": {"in_scope": True, "out_of_scope": True}}],
        )
        self.assertNotIn("192.0.2.10", marked_out_of_scope)

    def test_origin_candidate_requires_explicit_in_scope_for_domain_target(self) -> None:
        admitted = self._node_values(
            "example.com",
            [
                {
                    "kind": "origin-candidate",
                    "value": "198.51.100.5",
                    "metadata": {"in_scope": True},
                }
            ],
        )
        self.assertIn("198.51.100.5", admitted)
        unflagged = self._node_values(
            "example.com",
            [{"kind": "origin-candidate", "value": "198.51.100.5"}],
        )
        self.assertNotIn("198.51.100.5", unflagged)

    def test_ip_target_admits_only_the_exact_address(self) -> None:
        values = self._node_values(
            "192.0.2.10",
            [
                {"kind": "ip", "value": "192.0.2.10"},
                {"kind": "ip", "value": "192.0.2.11"},
                {"kind": "origin-candidate", "value": "192.0.2.10"},
                {"kind": "origin-candidate", "value": "192.0.2.99"},
                {"kind": "ip", "value": "not-an-ip"},
            ],
        )
        self.assertEqual(values.count("192.0.2.10"), 2)
        self.assertNotIn("192.0.2.11", values)
        self.assertNotIn("192.0.2.99", values)
        self.assertNotIn("not-an-ip", values)

    def test_ip_target_rejects_domain_and_url_discoveries(self) -> None:
        values = self._node_values(
            "192.0.2.10",
            [
                {"kind": "domain", "value": "example.com"},
                {"kind": "domain", "value": "192.0.2.10"},
                {"kind": "url", "value": "https://example.com/"},
            ],
        )
        self.assertEqual(values, ["192.0.2.10"])

    def test_unknown_discovery_kind_is_rejected(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "telepathy", "value": "signal"},
                {"kind": "", "value": "blank-kind"},
                {"kind": "domain", "value": ""},
            ],
        )
        self.assertEqual(values, [])

    def test_bucket_scope_uses_metadata_host(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "bucket", "value": "inside", "metadata": {"domain": "example.com"}},
                {"kind": "bucket", "value": "outside", "metadata": {"host": "outside.test"}},
                {"kind": "bucket", "value": "unlabelled"},
            ],
        )
        self.assertIn("inside", values)
        self.assertNotIn("outside", values)
        self.assertIn("unlabelled", values)

    def test_api_route_scope_uses_metadata_url_and_host(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "api-route", "value": "/ok", "metadata": {"url": "https://api.example.com/v1"}},
                {"kind": "api-route", "value": "/bad-url", "metadata": {"url": "https://outside.test/v1"}},
                {"kind": "api-route", "value": "/bad-host", "metadata": {"host": "outside.test"}},
                {"kind": "api-route", "value": "/plain"},
            ],
        )
        self.assertIn("/ok", values)
        self.assertNotIn("/bad-url", values)
        self.assertNotIn("/bad-host", values)
        self.assertIn("/plain", values)

    def test_wordlist_and_waf_signal_are_observations(self) -> None:
        values = self._node_values(
            "example.com",
            [
                {"kind": "wordlist-entry", "value": "admin"},
                {"kind": "waf-signal", "value": "waf detected"},
            ],
        )
        self.assertIn("admin", values)
        self.assertIn("waf detected", values)

    def test_invalid_target_scope_rejects_host_bound_discoveries(self) -> None:
        graph = build_evidence_graph(
            "not a host",
            [],
            [
                {"kind": "domain", "value": "example.com"},
                {"kind": "url", "value": "https://example.com/"},
            ],
        )
        self.assertEqual(graph["scope"]["kind"], "unknown")
        self.assertFalse(graph["scope"]["host"])
        self.assertEqual([node for node in graph["nodes"] if node.get("kind") != "target"], [])

    def test_target_variants_are_normalized(self) -> None:
        for target, expected_host in (
            ("https://Example.COM./path", "example.com"),
            ("//example.com", "example.com"),
            ("*.example.com", "example.com"),
            (".example.com", "example.com"),
            ("192.0.2.10", "192.0.2.10"),
            ("2001:db8::1", "2001:db8::1"),
        ):
            with self.subTest(target=target):
                graph = build_evidence_graph(target, [], [])
                self.assertEqual(graph["scope"]["host"], expected_host)
                self.assertTrue(graph["scope"]["kind"] in {"domain", "ip"})

    def test_domain_scope_rule_and_exact_target_rule(self) -> None:
        self.assertEqual(
            build_evidence_graph("example.com", [], [])["scope"]["domain_rule"],
            "target and subdomains",
        )
        self.assertEqual(
            build_evidence_graph("192.0.2.10", [], [])["scope"]["domain_rule"],
            "exact target",
        )

    def test_findings_with_out_of_scope_urls_are_rejected(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Leak at https://outside.test/path",
                    "source": "web",
                    "evidence": "x",
                },
                {
                    "severity": "high",
                    "title": "Allowed at https://api.example.com/path",
                    "source": "web",
                    "evidence": "x",
                },
            ],
            [],
        )
        titles = [node["value"] for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(len(titles), 1)
        self.assertIn("api.example.com", titles[0])

    def test_cloud_provider_urls_are_allowed_in_findings(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Bucket at https://bucket.s3.amazonaws.com/x",
                    "source": "web",
                    "evidence": "x",
                },
                {
                    "severity": "high",
                    "title": "Storage at https://x.storage.googleapis.com/y",
                    "source": "web",
                    "evidence": "x",
                },
            ],
            [],
        )
        findings = [node for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(len(findings), 2)

    def test_public_bucket_findings_are_always_admitted(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "critical",
                    "title": "Public bucket at https://other-bucket.s3.amazonaws.com",
                    "source": "cloud",
                    "evidence": "x",
                    "category": "public-cloud-bucket",
                }
            ],
            [],
        )
        findings = [node for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(len(findings), 1)


class EvidenceGraphNodeTests(unittest.TestCase):
    def test_discovery_merge_combines_sources_and_keeps_highest_confidence(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [],
            [
                {"kind": "domain", "value": "api.example.com", "source": "ct", "metadata": {"confidence": 0.4}},
                {"kind": "domain", "value": "api.example.com", "source": "dns", "metadata": {"confidence": 0.75}},
            ],
        )
        nodes = [node for node in graph["nodes"] if node.get("kind") == "domain"]
        self.assertEqual(len(nodes), 1)
        node = nodes[0]
        self.assertEqual(node["sources"], ["ct", "dns"])
        self.assertEqual(node["source"], "ct")
        self.assertEqual(node["confidence"], 0.75)
        self.assertEqual(node["metadata"]["sources"], ["ct", "dns"])

    def test_discovery_merge_keeps_existing_metadata_and_fills_missing(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [],
            [
                {
                    "kind": "domain",
                    "value": "api.example.com",
                    "source": "ct",
                    "metadata": {"note": "first", "empty": ""},
                },
                {
                    "kind": "domain",
                    "value": "api.example.com",
                    "source": "dns",
                    "metadata": {"note": "second", "empty": "filled", "extra": 1},
                },
            ],
        )
        node = next(node for node in graph["nodes"] if node.get("kind") == "domain")
        self.assertEqual(node["metadata"]["note"], "first")
        self.assertEqual(node["metadata"]["empty"], "filled")
        self.assertEqual(node["metadata"]["extra"], 1)

    def test_domain_deduplication_is_case_and_trailing_dot_insensitive(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [],
            [
                {"kind": "domain", "value": "API.Example.com.", "source": "ct"},
                {"kind": "domain", "value": "api.example.com", "source": "dns"},
            ],
        )
        domains = [node for node in graph["nodes"] if node.get("kind") == "domain"]
        self.assertEqual(len(domains), 1)

    def test_explicit_confidence_variants(self) -> None:
        for metadata, expected in (
            ({"confidence": 80}, 0.8),
            ({"confidence": 0.25}, 0.25),
            ({"confidence": 1}, 1.0),
            ({"confidence": 0}, 0.0),
        ):
            with self.subTest(metadata=metadata):
                graph = build_evidence_graph(
                    "example.com",
                    [],
                    [{"kind": "domain", "value": "api.example.com", "metadata": metadata}],
                )
                node = next(node for node in graph["nodes"] if node.get("kind") == "domain")
                self.assertEqual(node["confidence"], expected)

    def test_invalid_explicit_confidence_falls_back_to_default(self) -> None:
        for metadata in ({"confidence": True}, {"confidence": "high"}, {"confidence": -0.1}, {"confidence": 101}):
            with self.subTest(metadata=metadata):
                graph = build_evidence_graph(
                    "example.com",
                    [],
                    [{"kind": "domain", "value": "api.example.com", "metadata": metadata}],
                )
                node = next(node for node in graph["nodes"] if node.get("kind") == "domain")
                self.assertEqual(node["confidence"], 0.9)

    def test_unknown_source_defaults_to_unknown(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [],
            [{"kind": "domain", "value": "api.example.com"}],
        )
        node = next(node for node in graph["nodes"] if node.get("kind") == "domain")
        self.assertEqual(node["source"], "unknown")
        self.assertEqual(node["sources"], ["unknown"])

    def test_finding_deduplication_merges_severity_sources_and_evidence(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "low",
                    "title": "Repeated issue",
                    "source": "scanner-a",
                    "evidence": "first evidence",
                    "recommendation": "fix",
                    "category": "misc",
                },
                {
                    "severity": "critical",
                    "title": "Repeated issue",
                    "source": "scanner-b",
                    "evidence": "second evidence",
                    "recommendation": "fix",
                    "category": "misc",
                },
                {
                    "severity": "critical",
                    "title": "Repeated issue",
                    "source": "scanner-c",
                    "evidence": "first evidence",
                    "recommendation": "fix",
                    "category": "misc",
                },
            ],
            [],
        )
        findings = [node for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(len(findings), 1)
        node = findings[0]
        self.assertEqual(node["severity"], "critical")
        self.assertEqual(node["sources"], ["scanner-a", "scanner-b", "scanner-c"])
        self.assertEqual(node["metadata"]["evidence"], ["first evidence", "second evidence"])

    def test_untitled_finding_gets_default_value(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [{"severity": "medium", "title": "   ", "source": "scanner"}],
            [],
        )
        findings = [node for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(findings[0]["value"], "Untitled finding")
        self.assertEqual(findings[0]["category"], "uncategorized")

    def test_findings_are_sorted_by_severity(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {"severity": "low", "title": "low finding"},
                {"severity": "critical", "title": "critical finding"},
                {"severity": "medium", "title": "medium finding"},
            ],
            [],
        )
        severities = [node["severity"] for node in graph["nodes"] if node.get("kind") == "finding"]
        self.assertEqual(severities, ["critical", "medium", "low"])

    def test_malformed_entries_are_ignored(self) -> None:
        malformed_findings: list[Any] = [None, "finding", {"severity": "high", "title": "real finding"}]
        malformed_discoveries: list[Any] = [None, "discovery", {"kind": "domain", "value": "api.example.com"}]
        graph = build_evidence_graph("example.com", malformed_findings, malformed_discoveries)
        self.assertEqual(len([node for node in graph["nodes"] if node.get("kind") == "finding"]), 1)
        self.assertEqual(len([node for node in graph["nodes"] if node.get("kind") == "domain"]), 1)

    def test_metadata_is_json_safe_and_bounded(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [],
            [
                {
                    "kind": "domain",
                    "value": "api.example.com",
                    "metadata": {
                        "tags": {"b", "a"},
                        "nested": {"list": [1, 2, {"deep": object()}]},
                        "raw": object(),
                    },
                }
            ],
        )
        node = next(node for node in graph["nodes"] if node.get("kind") == "domain")
        self.assertEqual(node["metadata"]["tags"], ["a", "b"])
        self.assertIsInstance(node["metadata"]["raw"], str)
        self.assertIsInstance(node["metadata"]["nested"]["list"][2]["deep"], str)


class EvidenceGraphPathTests(unittest.TestCase):
    def test_matching_discovery_creates_enables_edge(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Exposed route api.example.com/v1",
                    "source": "scanner",
                    "evidence": "found on api.example.com",
                    "category": "web",
                }
            ],
            [{"kind": "domain", "value": "api.example.com", "source": "ct"}],
        )
        relations = {edge["relation"] for edge in graph["edges"]}
        self.assertIn("enables", relations)
        self.assertNotIn("affects", relations)

    def test_unmatched_finding_creates_affects_edge(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Unrelated title",
                    "source": "scanner",
                    "evidence": "nothing concrete",
                    "category": "web",
                }
            ],
            [{"kind": "domain", "value": "api.example.com", "source": "ct"}],
        )
        relations = {edge["relation"] for edge in graph["edges"]}
        self.assertIn("affects", relations)
        self.assertNotIn("enables", relations)

    def test_metadata_indicators_can_match_findings(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Sensitive endpoint observed",
                    "source": "scanner",
                    "evidence": "see /admin/config route",
                    "category": "web",
                }
            ],
            [
                {
                    "kind": "api-route",
                    "value": "/admin/config",
                    "source": "crawl",
                    "metadata": {"path": "/admin/config"},
                }
            ],
        )
        relations = {edge["relation"] for edge in graph["edges"]}
        self.assertIn("enables", relations)

    def test_url_discovery_links_to_finding_by_host(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Leaked route on api.example.com",
                    "source": "scanner",
                    "evidence": "https://api.example.com/v1/users returned data",
                    "category": "web",
                }
            ],
            [{"kind": "url", "value": "https://api.example.com/v1/users", "source": "crawl"}],
        )
        relations = {edge["relation"] for edge in graph["edges"]}
        self.assertIn("enables", relations)
        self.assertNotIn("affects", relations)

    def test_bfs_prefers_the_shortest_deterministic_path(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "high",
                    "title": "Critical route target.example.com",
                    "source": "scanner",
                    "evidence": "target.example.com",
                    "category": "web",
                }
            ],
            [
                {"kind": "domain", "value": "aaa.example.com", "source": "ct"},
                {"kind": "domain", "value": "zzz.example.com", "source": "ct"},
                {"kind": "domain", "value": "target.example.com", "source": "ct"},
            ],
        )
        path = graph["critical_path"]
        self.assertEqual(path[0], "target")
        self.assertEqual(path[-1], graph["critical_high_paths"][path[-1]][-1])
        self.assertEqual(len(path), 3)
        middle = next(node for node in graph["nodes"] if node["id"] == path[1])
        self.assertEqual(middle["value"], "target.example.com")

    def test_critical_path_prefers_critical_over_high(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {"severity": "high", "title": "High issue", "source": "s", "evidence": "x"},
                {"severity": "critical", "title": "Critical issue", "source": "s", "evidence": "x"},
            ],
            [],
        )
        self.assertEqual(graph["critical_path_detail"]["severity"], "critical")
        self.assertEqual(graph["attack_path"], graph["critical_path"])
        self.assertEqual(len(graph["critical_high_paths"]), 2)
        self.assertEqual(graph["critical_path_detail"]["length"], len(graph["critical_path"]))
        self.assertEqual(len(graph["critical_path_detail"]["steps"]), len(graph["critical_path"]))

    def test_no_critical_findings_yields_empty_path(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [{"severity": "medium", "title": "Medium issue", "source": "s", "evidence": "x"}],
            [],
        )
        self.assertEqual(graph["critical_path"], [])
        self.assertEqual(graph["attack_path"], [])
        self.assertEqual(graph["critical_path_detail"], {})
        self.assertEqual(graph["critical_high_paths"], {})

    def test_empty_target_has_no_edges(self) -> None:
        graph = build_evidence_graph(
            "",
            [{"severity": "high", "title": "Issue", "source": "s", "evidence": "x"}],
            [{"kind": "domain", "value": "example.com"}],
        )
        self.assertEqual(graph["edges"], [])
        self.assertEqual(graph["critical_path"], [])
        self.assertEqual(graph["target"], "")
        self.assertEqual([node for node in graph["nodes"] if node.get("kind") == "target"], [])

    def test_empty_graph_renders_placeholder(self) -> None:
        graph = build_evidence_graph("", [], [])
        self.assertEqual(graph["nodes"], [])
        self.assertEqual(graph["edges"], [])
        self.assertIn("No in-scope evidence nodes", graph["mermaid"])
        self.assertIn("digraph ScopeScanEvidence", graph["dot"])


class EvidenceGraphRendererTests(unittest.TestCase):
    def test_mermaid_and_dot_escape_hostile_labels(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [
                {
                    "severity": "critical",
                    "title": 'Evil |label| {x} [y] `code` "quoted" \\slash',
                    "source": "s",
                    "evidence": "x",
                    "category": "web",
                }
            ],
            [],
        )
        mermaid = graph["mermaid"]
        dot = graph["dot"]
        for raw in ("|label|", "{x}", "[y]", "`code`", '"quoted"'):
            self.assertNotIn(raw, mermaid)
        self.assertNotIn('"quoted"', dot)
        # Braces and brackets become complete HTML entities (semicolon included).
        self.assertIn("&#123;", mermaid)
        self.assertIn("&#125;", mermaid)
        self.assertIn("&#91;", mermaid)
        self.assertIn("&#93;", mermaid)
        self.assertIn("&#124", mermaid)
        # No raw graph-syntax characters survive into the rendered label.
        hostile_line = next(line for line in mermaid.splitlines() if "Evil" in line)
        label = hostile_line.split('["', 1)[1].rsplit('"]', 1)[0]
        for raw in ("|", "{", "}", "[", "]", "`", "\\"):
            self.assertNotIn(raw, label)
        self.assertIn("&quot", dot)

    def test_mermaid_contains_class_definitions_and_edge_labels(self) -> None:
        graph = build_evidence_graph(
            "example.com",
            [{"severity": "high", "title": "Issue", "source": "s", "evidence": "x"}],
            [{"kind": "domain", "value": "api.example.com"}],
        )
        self.assertIn("classDef target", graph["mermaid"])
        self.assertIn("classDef discovery", graph["mermaid"])
        self.assertIn("classDef finding", graph["mermaid"])
        self.assertIn("classDef critical", graph["mermaid"])
        self.assertIn('-->|"discovered"|', graph["mermaid"])
        self.assertIn("digraph ScopeScanEvidence", graph["dot"])
        self.assertIn('[label="discovered"]', graph["dot"])

    def test_renderers_handle_nodes_without_labels(self) -> None:
        nodes = [{"id": "x", "kind": "discovery", "value": "fallback"}]
        mermaid = eg._render_mermaid(nodes, [], [])
        dot = eg._render_dot(nodes, [])
        self.assertIn("fallback", mermaid)
        self.assertIn("fallback", dot)

    def test_mermaid_escape_and_dot_quoting_helpers(self) -> None:
        escaped = eg._mermaid_escape('a"b')
        self.assertNotIn('"', escaped)
        self.assertIn("&quot", escaped)
        self.assertEqual(eg._mermaid_escape("a\\b"), "a&#92&#59;b")
        self.assertEqual(eg._dot_quote("a\nb"), '"a b"')
        expected_label = "&" + "lt;a href=" + "&" + "quot;x" + "&" + "quot;" + "&" + "gt;"
        self.assertEqual(eg._dot_label('<a href="x">'), expected_label)


class EvidenceGraphHelperTests(unittest.TestCase):
    def test_clean_text_behaviour(self) -> None:
        self.assertEqual(eg._clean_text(None), "")
        self.assertEqual(eg._clean_text(42), "42")
        self.assertEqual(eg._clean_text("a\x00b"), "a b")
        self.assertEqual(eg._clean_text("a\n b"), "a b")
        self.assertTrue(eg._clean_text("x" * 100, limit=20).endswith("..."))

    def test_normalized_kind_and_severity(self) -> None:
        self.assertEqual(eg._normalized_kind("API_Route"), "api-route")
        self.assertEqual(eg._normalized_severity("informational"), "info")
        self.assertEqual(eg._normalized_severity("nonsense"), "info")
        self.assertEqual(eg._normalized_severity("HIGH"), "high")

    def test_host_from_url_rejects_non_http(self) -> None:
        self.assertEqual(eg._host_from_url("ftp://example.com/x"), "")
        self.assertEqual(eg._host_from_url(""), "")
        self.assertEqual(eg._host_from_url("https://EXAMPLE.com./x"), "example.com")

    def test_metadata_flag_tri_state(self) -> None:
        self.assertTrue(eg._metadata_flag({"in_scope": True}, "in_scope") is True)
        self.assertTrue(eg._metadata_flag({"in_scope": "YES"}, "in_scope") is True)
        self.assertTrue(eg._metadata_flag({"in_scope": "1"}, "in_scope") is True)
        self.assertTrue(eg._metadata_flag({"in_scope": False}, "in_scope") is False)
        self.assertTrue(eg._metadata_flag({"in_scope": "no"}, "in_scope") is False)
        self.assertTrue(eg._metadata_flag({"in_scope": "0"}, "in_scope") is False)
        self.assertIsNone(eg._metadata_flag({"in_scope": "maybe"}, "in_scope"))
        self.assertIsNone(eg._metadata_flag({}, "in_scope"))

    def test_canonical_discovery_value(self) -> None:
        self.assertEqual(eg._canonical_discovery_value("domain", "Example.com."), "example.com")
        self.assertEqual(eg._canonical_discovery_value("url", "https://Example.com/x"), "https://example.com/x")
        self.assertEqual(eg._canonical_discovery_value("bucket", "Backup"), "backup")
        self.assertEqual(eg._canonical_discovery_value("ip", " 192.0.2.1 "), "192.0.2.1")

    def test_json_safe_depth_limit(self) -> None:
        deep: object = "leaf"
        for _ in range(10):
            deep = {"nested": deep}
        result = eg._json_safe(deep)
        self.assertIsInstance(result, dict)
        value = result
        for _ in range(6):
            value = value["nested"]
        self.assertIsInstance(value, str)

    def test_explicit_confidence_helper(self) -> None:
        self.assertIsNone(eg._explicit_confidence({"confidence": True}))
        self.assertIsNone(eg._explicit_confidence({"confidence": "x"}))
        self.assertIsNone(eg._explicit_confidence({"confidence": -0.1}))
        self.assertIsNone(eg._explicit_confidence({"confidence": 150}))
        self.assertEqual(eg._explicit_confidence({"confidence": 50}), 0.5)

    def test_bfs_path_helper(self) -> None:
        adjacency = {"a": ["b", "c"], "b": ["d"], "c": ["d"], "d": []}
        self.assertEqual(eg._bfs_path(adjacency, "a", "a"), ["a"])
        self.assertEqual(eg._bfs_path(adjacency, "a", "d"), ["a", "b", "d"])
        self.assertEqual(eg._bfs_path(adjacency, "a", "missing"), [])

    def test_host_from_url_rejects_malformed_ipv6(self) -> None:
        self.assertEqual(eg._host_from_url("http://[::1"), "")
        self.assertEqual(eg._host_from_url("http://host]"), "")

    def test_host_from_url_handles_ipv6_host(self) -> None:
        self.assertEqual(eg._host_from_url("http://[2001:db8::1]:8080/x"), "2001:db8::1")

    def test_host_from_url_survives_parser_errors(self) -> None:
        class _ExplodingSplit:
            scheme = "https"

            @property
            def hostname(self) -> str:
                raise ValueError("malformed host")

        with unittest.mock.patch.object(eg, "urlsplit", return_value=_ExplodingSplit()):
            self.assertEqual(eg._host_from_url("https://example.com/"), "")

    def test_canonical_discovery_value_for_url_without_host(self) -> None:
        self.assertEqual(eg._canonical_discovery_value("url", "not-a-url"), "not-a-url")

    def test_finding_matches_discovery_requires_text(self) -> None:
        self.assertFalse(eg._finding_matches_discovery({}, "domain", "example.com", {}))
        self.assertFalse(eg._finding_matches_discovery({"title": "   "}, "domain", "example.com", {}))

    def test_build_discovery_nodes_skips_non_mappings(self) -> None:
        scope = eg._scope_context("example.com")
        malformed: list[Any] = ["not-a-mapping", None, {"kind": "domain", "value": ""}]
        nodes, records = eg._build_discovery_nodes(malformed, scope)
        self.assertEqual(nodes, [])
        self.assertEqual(records, {})


if __name__ == "__main__":
    unittest.main()
