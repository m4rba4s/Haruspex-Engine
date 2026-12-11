from __future__ import annotations

import copy
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from scope_scanner import detection_studio as ds
from scope_scanner.detection_studio import build_detection_pack, validate_detection_pack, write_detection_pack


class DetectionStudioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = [
            {
                "severity": "critical",
                "title": "Public bucket listing: backup",
                "source": "cloud-audit",
                "evidence": "s3",
                "recommendation": "Close it",
                "category": "public-cloud-bucket",
            },
            {
                "severity": "high",
                "title": "Potential WAF detection gap: xss",
                "source": "waf-assessment",
                "evidence": "HTTP 200",
                "recommendation": "Normalize",
                "category": "waf-detection-gap",
            },
        ]
        self.discoveries = [{"kind": "bucket", "value": "backup", "source": "cloud-audit", "metadata": {}}]
        self.pack = build_detection_pack(self.findings, self.discoveries)

    def test_pack_structure_mitre_and_fixtures(self) -> None:
        sigma = yaml.safe_load(self.pack["sigma_yaml"])
        self.assertIsInstance(sigma, dict)
        self.assertTrue(any(str(tag).lower().startswith("attack.") for tag in sigma.get("tags", [])))
        self.assertIn("RULE ", self.pack["yara_rules"].upper())
        self.assertIn("sid:", self.pack["suricata_rules"])
        lines = self.pack["fixtures"].strip().splitlines()
        self.assertGreaterEqual(len(lines), 2)
        for line in lines:
            fixture = json.loads(line)
            self.assertIn("expected_detection", fixture)
            self.assertIsInstance(fixture["expected_detection"], bool)
        self.assertIn("mitre_attack", self.pack["manifest"])
        self.assertTrue(validate_detection_pack(self.pack))

    def test_invalid_attack_id_is_rejected(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["manifest"]["mitre_attack"]["public-cloud-bucket"] = ["INVALID"]
        with self.assertRaises(ValueError):
            validate_detection_pack(pack)

    def test_invalid_fixture_is_rejected(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["fixtures"] = "not-json"
        with self.assertRaises(ValueError):
            validate_detection_pack(pack)

    def test_private_detection_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            paths = write_detection_pack(self.pack, Path(directory))
            self.assertEqual(len(paths), 6)
            for path in paths.values():
                self.assertTrue(path.is_file())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            manifest = json.loads(paths["manifest"].read_text())
            self.assertIn("category_rules", manifest)


class DetectionStudioClassificationTests(unittest.TestCase):
    """Every supported finding type must map to a stable detection category."""

    def _detected_category(self, finding: dict[str, Any]) -> str:
        pack = build_detection_pack([finding], [])
        category = pack["manifest"]["findings"][0]["detection_category"]
        assert isinstance(category, str)
        return category

    def test_explicit_aliases_are_normalized(self) -> None:
        cases = {
            "public-bucket": "public-cloud-bucket",
            "PUBLIC_CLOUD_BUCKET_LISTING": "public-cloud-bucket",
            "sensitive-file": "sensitive-content",
            "sensitive-files": "sensitive-content",
            "sensitive-file-exposure": "sensitive-content",
            "waf-detection-gap": "waf-normalization-gap",
            "waf-gap": "waf-normalization-gap",
            "waf-normalization": "waf-normalization-gap",
            "network-gap": "network-enforcement-gap",
            "network-enforcement": "network-enforcement-gap",
            "temporal-gap": "temporal-detection-gap",
            "beacon-detection-gap": "temporal-detection-gap",
        }
        for category, expected in cases.items():
            with self.subTest(category=category):
                self.assertEqual(self._detected_category({"category": category}), expected)

    def test_category_with_spaces_and_underscores(self) -> None:
        self.assertEqual(
            self._detected_category({"category": "public cloud bucket"}),
            "public-cloud-bucket",
        )
        self.assertEqual(
            self._detected_category({"category": "sensitive_content"}),
            "sensitive-content",
        )

    def test_keyword_fallback_classification(self) -> None:
        cases: list[tuple[dict[str, Any], str]] = [
            ({"title": "Public bucket listing exposed"}, "public-cloud-bucket"),
            ({"title": "Bucket listing returned"}, "public-cloud-bucket"),
            ({"title": "Sensitive password file"}, "sensitive-content"),
            ({"title": "Leaked .env file"}, "sensitive-content"),
            ({"title": "id_rsa copied"}, "sensitive-content"),
            ({"title": "Repository .git/config disclosed"}, "sensitive-content"),
            ({"title": "WAF bypass accepted payload"}, "waf-normalization-gap"),
            ({"title": "WAF normalization mismatch"}, "waf-normalization-gap"),
            ({"title": "Network enforcement inconsistent"}, "network-enforcement-gap"),
            ({"title": "Network gap observed"}, "network-enforcement-gap"),
            ({"title": "Temporal beacon observed"}, "temporal-detection-gap"),
            ({"title": "Periodic request lag1=0.9"}, "temporal-detection-gap"),
            ({"title": "Totally unrelated observation"}, "generic-finding"),
        ]
        for finding, expected in cases:
            with self.subTest(finding=finding):
                self.assertEqual(self._detected_category(finding), expected)

    def test_evidence_text_is_used_for_classification(self) -> None:
        self.assertEqual(
            self._detected_category({"evidence": "bucket listing is public"}),
            "public-cloud-bucket",
        )
        self.assertEqual(
            self._detected_category({"evidence": "request for .git/config"}),
            "sensitive-content",
        )

    def test_generic_finding_adds_generic_category(self) -> None:
        pack = build_detection_pack([{"title": "scope-scan-finding unusual signal"}], [])
        categories = {rule["category"] for rule in pack["manifest"]["category_rules"]}
        self.assertIn("generic-finding", categories)
        self.assertEqual(pack["manifest"]["category_rules"][-1]["category"], "generic-finding")
        self.assertEqual(pack["manifest"]["category_rules"][-1]["sigma_level"], "medium")

    def test_generic_indicator_is_escaped_in_yara_and_suricata(self) -> None:
        title = 'scope-scan-finding "quoted" \\ path\nsecond line'
        pack = build_detection_pack([{"title": title}], [])
        expected = 'scope-scan-finding \\"quoted\\" \\\\ path second line'
        self.assertIn(f'$finding_indicator = "{expected}"', pack["yara_rules"])
        self.assertIn(f'content:"{expected}"', pack["suricata_rules"])
        self.assertNotIn("$finding_indicator = \"scope-scan-finding\"\n", pack["yara_rules"])

    def test_multiple_generic_findings_produce_one_fixture_pair(self) -> None:
        findings = [
            {"severity": "medium", "title": "first generic signal alpha", "source": "scanner-a"},
            {"severity": "high", "title": "second generic signal beta", "source": "scanner-b"},
        ]
        pack = build_detection_pack(findings, [])
        self.assertTrue(validate_detection_pack(pack))

        documents = [json.loads(line) for line in pack["fixtures"].splitlines() if line.strip()]
        generic = [document for document in documents if document["category"] == "generic-finding"]
        self.assertEqual(len(generic), 2)
        positives = [document for document in generic if document["expected_detection"]]
        negatives = [document for document in generic if not document["expected_detection"]]
        self.assertEqual(len(positives), 1)
        self.assertEqual(len(negatives), 1)
        self.assertEqual(len({document["id"] for document in documents}), len(documents))

        indicator = pack["manifest"]["generic_indicator"]
        self.assertEqual(indicator, "first generic signal alpha")
        self.assertEqual(positives[0]["sample"], indicator)
        self.assertEqual(negatives[0]["sample"], "ordinary background activity without a finding indicator")
        self.assertEqual(pack["manifest"]["fixture_count"], len(documents))
        self.assertIn(f'$finding_indicator = "{indicator}"', pack["yara_rules"])
        self.assertIn(f'content:"{indicator}"', pack["suricata_rules"])

    def test_manifest_generic_indicator_must_match_artifacts(self) -> None:
        pack = build_detection_pack([{"severity": "medium", "title": "custom generic indicator"}], [])
        self.assertTrue(validate_detection_pack(pack))

        tampered = copy.deepcopy(pack)
        tampered["manifest"]["generic_indicator"] = "different indicator"
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(tampered)
        self.assertIn("generic YARA indicator does not match the manifest", str(caught.exception))

        tampered = copy.deepcopy(pack)
        tampered["manifest"]["generic_indicator"] = "   "
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(tampered)
        self.assertIn("generic_indicator must be a non-empty string", str(caught.exception))

    def test_generic_fixture_expectation_is_checked_against_indicator(self) -> None:
        pack = build_detection_pack([{"severity": "medium", "title": "custom generic indicator"}], [])
        documents = [json.loads(line) for line in pack["fixtures"].splitlines() if line.strip()]
        for document in documents:
            if document["category"] == "generic-finding" and document["expected_detection"]:
                document["sample"] = "unrelated sample text"
        pack["fixtures"] = "".join(json.dumps(document, sort_keys=True) + "\n" for document in documents)
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(pack)
        self.assertIn("expectation does not match its sample", str(caught.exception))

    def test_empty_and_malformed_inputs(self) -> None:
        malformed_findings: list[Any] = [
            None,
            "not-a-mapping",
            42,
            {"severity": None, "title": "Public bucket listing", "source": None, "category": None},
        ]
        malformed_discoveries: list[Any] = [
            None,
            "nope",
            {"kind": "bucket", "value": "b", "metadata": "bad"},
        ]
        pack = build_detection_pack(malformed_findings, malformed_discoveries)
        self.assertEqual(pack["manifest"]["inputs"]["findings"], 1)
        self.assertEqual(pack["manifest"]["inputs"]["discoveries"], 1)
        self.assertEqual(pack["manifest"]["findings"][0]["severity"], "info")
        self.assertEqual(pack["manifest"]["findings"][0]["source"], "unknown")
        self.assertEqual(pack["manifest"]["findings"][0]["detection_category"], "public-cloud-bucket")
        self.assertTrue(validate_detection_pack(pack))

    def test_empty_pack_is_valid(self) -> None:
        pack = build_detection_pack([], [])
        self.assertEqual(pack["manifest"]["inputs"], {"findings": 0, "discoveries": 0})
        self.assertEqual(pack["manifest"]["fixture_count"], 10)
        self.assertTrue(validate_detection_pack(pack))
        self.assertEqual(len(pack["fixtures"].strip().splitlines()), 10)

    def test_severity_mapping_and_counts(self) -> None:
        pack = build_detection_pack(
            [
                {"severity": "informational", "title": "info one"},
                {"severity": "bogus", "title": "info two"},
                {"severity": "low", "title": "low one"},
                {"severity": "medium", "title": "medium one"},
                {"severity": "high", "title": "high one"},
                {"severity": "critical", "title": "critical one"},
            ],
            [],
        )
        counts = pack["manifest"]["severity_counts"]
        self.assertEqual(counts["info"], 2)
        self.assertEqual(counts["low"], 1)
        self.assertEqual(counts["medium"], 1)
        self.assertEqual(counts["high"], 1)
        self.assertEqual(counts["critical"], 1)
        self.assertEqual(pack["manifest"]["overall_severity"], "critical")
        self.assertEqual(pack["manifest"]["overall_sigma_level"], "critical")

    def test_most_urgent_severity_wins_per_category(self) -> None:
        pack = build_detection_pack(
            [
                {"severity": "low", "title": "Public bucket listing low", "category": "public-cloud-bucket"},
                {"severity": "critical", "title": "Public bucket listing high", "category": "public-cloud-bucket"},
            ],
            [],
        )
        rule = next(r for r in pack["manifest"]["category_rules"] if r["category"] == "public-cloud-bucket")
        self.assertEqual(rule["severity"], "critical")


class DetectionStudioEscapingTests(unittest.TestCase):
    def test_clean_text_removes_controls_and_bounds_length(self) -> None:
        self.assertEqual(ds._clean_text(None), "")
        self.assertEqual(ds._clean_text(123), "123")
        self.assertEqual(ds._clean_text("a\x00b\x1fc"), "a b c")
        self.assertEqual(ds._clean_text("a\u200db"), "a b")
        self.assertEqual(ds._clean_text("x\n\n  y\tz"), "x y z")
        truncated = ds._clean_text("a" * 600, limit=20)
        self.assertTrue(truncated.endswith("..."))
        self.assertEqual(len(truncated), 20)
        self.assertEqual(ds._clean_text("a" * 600, limit=2), "a...")

    def test_normalized_key_and_severity(self) -> None:
        self.assertEqual(ds._normalized_key(" Public_Bucket "), "public-bucket")
        self.assertEqual(ds._normalize_severity("informational"), "info")
        self.assertEqual(ds._normalize_severity("unknown"), "info")
        self.assertEqual(ds._normalize_severity("HIGH"), "high")
        self.assertEqual(ds._most_urgent("critical", "high"), "critical")
        self.assertEqual(ds._most_urgent("low", "critical"), "critical")
        self.assertEqual(ds._sigma_level("info"), "informational")

    def test_source_helpers_default_to_unknown(self) -> None:
        self.assertEqual(ds._finding_source({"source": "scanner"}), "scanner")
        self.assertEqual(ds._finding_source({}), "unknown")
        self.assertEqual(ds._finding_source({"source": "   "}), "unknown")
        self.assertEqual(ds._discovery_source({"source": "ct"}), "ct")
        self.assertEqual(ds._discovery_source({}), "unknown")
        self.assertEqual(ds._discovery_source({"source": None}), "unknown")

    def test_attack_references_use_dotted_paths(self) -> None:
        self.assertEqual(
            ds._attack_references(["T1071.001", "T1530"]),
            [
                "https://attack.mitre.org/techniques/T1071/001/",
                "https://attack.mitre.org/techniques/T1530/",
            ],
        )

    def test_yara_escape(self) -> None:
        self.assertEqual(ds._yara_escape('a"b\\c'), 'a\\"b\\\\c')
        self.assertEqual(ds._yara_escape("line\r\n\tend"), "line\\r\\n\\tend")
        self.assertEqual(ds._yara_escape("é"), "\\xc3\\xa9")

    def test_suricata_escape(self) -> None:
        self.assertEqual(ds._suricata_escape('a"b\\c'), 'a\\"b\\\\c')
        self.assertEqual(ds._suricata_escape("a\nb\rc"), "a b c")

    def test_yaml_scalar_types(self) -> None:
        self.assertEqual(ds._yaml_scalar(None), "null")
        self.assertEqual(ds._yaml_scalar(True), "true")
        self.assertEqual(ds._yaml_scalar(False), "false")
        self.assertEqual(ds._yaml_scalar(7), "7")
        self.assertEqual(ds._yaml_scalar(1.5), "1.5")
        self.assertEqual(ds._yaml_scalar('a"b'), '"a\\"b"')
        with self.assertRaises(TypeError):
            ds._yaml_scalar(object())

    def test_emit_yaml_handles_collections(self) -> None:
        self.assertEqual(ds._emit_yaml({}), "{}")
        self.assertEqual(ds._emit_yaml([]), "[]")
        self.assertEqual(ds._emit_yaml(()), "[]")
        self.assertEqual(ds._emit_yaml("plain"), '"plain"')
        self.assertEqual(ds._emit_yaml(7), "7")
        self.assertEqual(ds._emit_yaml([{}]), "- {}")
        self.assertEqual(ds._emit_yaml([[]]), "- []")
        rendered = ds._emit_yaml({"a": {}, "b": [], "c": [{"x": 1}], "d": (1, 2)})
        parsed = yaml.safe_load(rendered)
        self.assertEqual(parsed, {"a": {}, "b": [], "c": [{"x": 1}], "d": [1, 2]})

    def test_title_cannot_inject_yaml_structure(self) -> None:
        finding = {
            "severity": "high",
            "title": 'Evil": true\n  injection: "yes',
            "evidence": "x",
            "category": "generic",
        }
        pack = build_detection_pack([finding], [])
        parsed = yaml.safe_load(pack["sigma_yaml"])
        self.assertEqual(parsed, pack["manifest"]["sigma"])
        self.assertNotIn("injection", parsed)
        self.assertNotIn("Evil", parsed)
        keywords = parsed["detection"]["generic_finding"]["keywords"]
        self.assertTrue(all(isinstance(keyword, str) for keyword in keywords))
        self.assertTrue(any("Evil" in keyword for keyword in keywords))

    def test_sigma_keywords_deduplicate_case_insensitively(self) -> None:
        spec = ds._CATEGORY_BY_KEY["public-cloud-bucket"]
        findings = [{"title": "ListBucketResult"}, {"title": "listbucketresult"}, {"title": "unique title"}]
        discoveries = [
            {"kind": "bucket", "value": "backup"},
            {"kind": "bucket", "value": "BACKUP"},
            {"kind": "domain", "value": "example.com"},
        ]
        keywords = ds._sigma_keywords(spec, findings, discoveries)
        lowered = [keyword.casefold() for keyword in keywords]
        self.assertEqual(len(lowered), len(set(lowered)))
        self.assertIn("backup", lowered)
        self.assertNotIn("example.com", lowered)
        self.assertIn("unique title", lowered)


class DetectionStudioValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pack = build_detection_pack(
            [{"severity": "high", "title": "Public bucket listing", "category": "public-cloud-bucket"}],
            [{"kind": "bucket", "value": "backup"}],
        )

    def _expect_error(self, mutate, message_fragment: str) -> None:
        pack: dict[str, Any] = copy.deepcopy(self.pack)
        mutate(pack)
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(pack)
        self.assertIn(message_fragment, str(caught.exception))

    @staticmethod
    def _fixture_documents(pack: dict[str, Any]) -> list[dict[str, Any]]:
        return [json.loads(line) for line in str(pack["fixtures"]).splitlines() if line.strip()]

    def test_pack_must_be_mapping(self) -> None:
        with self.assertRaises(ValueError):
            validate_detection_pack([])  # type: ignore[arg-type]

    def test_pack_without_generic_indicator_is_rejected(self) -> None:
        pack = copy.deepcopy(self.pack)
        del pack["manifest"]["generic_indicator"]
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(pack)
        self.assertIn("generic_indicator must be a non-empty string", str(caught.exception))

    def test_missing_pack_fields(self) -> None:
        self._expect_error(lambda pack: pack.pop("yara_rules"), "missing fields")

    def test_manifest_must_be_mapping(self) -> None:
        self._expect_error(lambda pack: pack.__setitem__("manifest", []), "manifest must be a mapping")

    def test_manifest_mappings(self) -> None:
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("severity_mapping", {}),
            "severity_mapping is invalid",
        )
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("files", {}),
            "files mapping is invalid",
        )

    def test_attack_mapping_validation(self) -> None:
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("mitre_attack", []),
            "mitre_attack must be a non-empty mapping",
        )
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("mitre_attack", {}),
            "mitre_attack must be a non-empty mapping",
        )
        self._expect_error(
            lambda pack: pack["manifest"]["mitre_attack"].__setitem__("", ["T1530"]),
            "invalid category",
        )
        self._expect_error(
            lambda pack: pack["manifest"]["mitre_attack"].__setitem__("public-cloud-bucket", []),
            "must not be empty",
        )
        self._expect_error(
            lambda pack: pack["manifest"]["mitre_attack"].__setitem__("public-cloud-bucket", [123]),
            "Invalid MITRE ATT&CK identifier",
        )
        self._expect_error(
            lambda pack: pack["manifest"]["mitre_attack"].__setitem__("public-cloud-bucket", ["T1234"]),
            "Unsupported MITRE ATT&CK identifier",
        )

    def test_sigma_document_validation(self) -> None:
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("sigma", []),
            "manifest sigma must be a mapping",
        )

        def remove_field(pack: dict[str, Any]) -> None:
            del pack["manifest"]["sigma"]["author"]

        self._expect_error(remove_field, "is missing fields")

        def blank_title(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["title"] = "  "

        self._expect_error(blank_title, "title must be a non-empty string")

        def bad_id(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["id"] = "not-a-uuid"

        self._expect_error(bad_id, "id must be a UUID")

        def bad_level(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["level"] = "nuclear"

        self._expect_error(bad_level, "Invalid Sigma level")

        def bad_tags(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["tags"] = []

        self._expect_error(bad_tags, "tags must be a non-empty list")

        def bad_detection(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"] = "nope"

        self._expect_error(bad_detection, "detection must be a mapping")

        def empty_condition(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"]["condition"] = " "

        self._expect_error(empty_condition, "condition must not be empty")

        def no_selectors(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"] = {"condition": "x"}

        self._expect_error(no_selectors, "at least one selector")

        def empty_selector(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"]["public_cloud_bucket"] = {}

        self._expect_error(empty_selector, "must not be empty")

        def field_not_list(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"]["public_cloud_bucket"]["keywords"] = "x"

        self._expect_error(field_not_list, "must not be empty")

        def empty_keyword(pack: dict[str, Any]) -> None:
            pack["manifest"]["sigma"]["detection"]["public_cloud_bucket"]["keywords"] = ["  "]

        self._expect_error(empty_keyword, "contains an empty keyword")

    def test_sigma_tags_must_match_mappings(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["manifest"]["sigma"]["tags"] = ["attack.t9999"]
        pack["sigma_yaml"] = ds._emit_yaml(pack["manifest"]["sigma"]) + "\n"
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(pack)
        self.assertIn("tags do not match", str(caught.exception))

    def test_sigma_yaml_must_match_manifest(self) -> None:
        self._expect_error(
            lambda pack: pack.__setitem__("sigma_yaml", "title: tampered\n"),
            "does not match the validated manifest rule",
        )

    def test_sigma_selector_keywords_must_be_non_empty_strings(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["manifest"]["sigma"]["detection"]["public_cloud_bucket"]["keywords"] = ["  "]
        pack["sigma_yaml"] = ds._emit_yaml(pack["manifest"]["sigma"]) + "\n"
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(pack)
        self.assertIn("contains an empty keyword", str(caught.exception))

    def test_sigma_selectors_without_keywords_field_are_accepted(self) -> None:
        pack = copy.deepcopy(self.pack)
        detection = pack["manifest"]["sigma"]["detection"]
        detection["public_cloud_bucket"] = {"selection": ["value"]}
        pack["sigma_yaml"] = ds._emit_yaml(pack["manifest"]["sigma"]) + "\n"
        self.assertTrue(validate_detection_pack(pack))

    def test_yara_validation(self) -> None:
        self._expect_error(lambda pack: pack.__setitem__("yara_rules", ""), "yara_rules must not be empty")
        self._expect_error(
            lambda pack: pack.__setitem__("yara_rules", "not a rule"),
            "does not contain a rule",
        )

        def duplicate(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = pack["yara_rules"] + "\n" + pack["yara_rules"]

        self._expect_error(duplicate, "Duplicate YARA rule")

        def missing_meta(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = (
                'rule Bad\n{\n    strings:\n        $a = "x"\n    condition:\n        any of them\n}\n'
            )

        self._expect_error(missing_meta, "is missing meta")

        def missing_strings(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = (
                'rule Bad\n{\n    meta:\n        description = "x"\n    condition:\n        any of them\n}\n'
            )

        self._expect_error(missing_strings, "is missing strings")

        def missing_condition(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = (
                'rule Bad\n{\n    meta:\n        description = "x"\n    strings:\n        $a = "x"\n}\n'
            )

        self._expect_error(missing_condition, "is missing condition")

        def empty_condition(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = (
                'rule Bad\n{\n    meta:\n        description = "x"\n    strings:\n        $a = "x"\n'
                "    condition:\n        \n}\n"
            )

        self._expect_error(empty_condition, "empty condition")

        def no_strings(pack: dict[str, Any]) -> None:
            pack["yara_rules"] = (
                'rule Bad\n{\n    meta:\n        description = "x"\n    strings:\n    condition:\n        true\n}\n'
            )

        self._expect_error(no_strings, "no string declarations")

    def test_suricata_validation(self) -> None:
        self._expect_error(lambda pack: pack.__setitem__("suricata_rules", ""), "suricata_rules must not be empty")

        def bad_action(pack: dict[str, Any]) -> None:
            pack["suricata_rules"] = "bogus http any any -> any any (sid:1;)"

        self._expect_error(bad_action, "Invalid Suricata rule action")

        def malformed(pack: dict[str, Any]) -> None:
            pack["suricata_rules"] = "alert http any any -> any any sid:1;"

        self._expect_error(malformed, "Malformed Suricata rule")

        def missing_sid(pack: dict[str, Any]) -> None:
            pack["suricata_rules"] = 'alert http any any -> any any (msg:"x"; content:"y";)'

        self._expect_error(missing_sid, "missing sid")

        def duplicate_sid(pack: dict[str, Any]) -> None:
            rule = 'alert http any any -> any any (msg:"x"; content:"y"; sid:1;)'
            pack["suricata_rules"] = rule + "\n" + rule

        self._expect_error(duplicate_sid, "Duplicate Suricata sid")

        def missing_content(pack: dict[str, Any]) -> None:
            pack["suricata_rules"] = 'alert http any any -> any any (msg:"x"; sid:1;)'

        self._expect_error(missing_content, "must contain msg and content")

    def test_bpftrace_validation(self) -> None:
        self._expect_error(
            lambda pack: pack.__setitem__("bpftrace_script", "   "),
            "bpftrace_script must not be empty",
        )
        self._expect_error(
            lambda pack: pack.__setitem__("bpftrace_script", "BEGIN { }"),
            "must contain BEGIN and tracepoint probes",
        )

    def test_suricata_comments_and_blank_lines_are_ignored(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["suricata_rules"] = "# comment\n\n" + pack["suricata_rules"]
        self.assertTrue(validate_detection_pack(pack))

    def test_generic_suricata_indicator_must_match_manifest(self) -> None:
        pack = build_detection_pack([{"severity": "medium", "title": "custom generic indicator"}], [])
        tampered = copy.deepcopy(pack)
        tampered["suricata_rules"] = tampered["suricata_rules"].replace(
            'content:"custom generic indicator"', 'content:"scope-scan-finding"'
        )
        with self.assertRaises(ValueError) as caught:
            validate_detection_pack(tampered)
        self.assertIn("generic Suricata indicator does not match the manifest", str(caught.exception))

    def test_validate_sigma_document_rejects_non_mapping(self) -> None:
        with self.assertRaises(ValueError) as caught:
            ds._validate_sigma_document("not-a-mapping")
        self.assertIn("manifest.sigma must be a mapping", str(caught.exception))

    def test_fixture_parsing_failures(self) -> None:
        self._expect_error(lambda pack: pack.__setitem__("fixtures", 12), "fixtures must be JSONL text")
        self._expect_error(lambda pack: pack.__setitem__("fixtures", ""), "fixtures must not be empty")
        self._expect_error(lambda pack: pack.__setitem__("fixtures", "[]\n"), "must be an object")
        self._expect_error(
            lambda pack: pack.__setitem__("fixtures", '{"expected_detection": true, "category": "x", "sample": "y"}\n'),
            "missing id",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": true, "category": "x", "sample": "y"}\n'
                '{"id": "a", "expected_detection": false, "category": "x", "sample": "z"}\n',
            ),
            "Duplicate fixture id",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": "yes", "category": "x", "sample": "y"}\n'
                '{"id": "b", "expected_detection": false, "category": "x", "sample": "z"}\n',
            ),
            "expected_detection must be a boolean",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": true, "sample": "y"}\n'
                '{"id": "b", "expected_detection": false, "category": "x", "sample": "z"}\n',
            ),
            "is missing category",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": true, "category": "x", "sample": "  "}\n'
                '{"id": "b", "expected_detection": false, "category": "x", "sample": "z"}\n',
            ),
            "sample must not be empty",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": false, "category": "x", "sample": "z"}\n',
            ),
            "at least one positive case",
        )
        self._expect_error(
            lambda pack: pack.__setitem__(
                "fixtures",
                '{"id": "a", "expected_detection": true, "category": "x", "sample": "y"}\n',
            ),
            "at least one negative case",
        )

    def test_fixture_list_input_is_supported(self) -> None:
        pack = copy.deepcopy(self.pack)
        documents = [json.loads(line) for line in pack["fixtures"].splitlines() if line.strip()]
        pack["fixtures"] = documents
        self.assertTrue(validate_detection_pack(pack))

    def test_manifest_fixture_count_must_match(self) -> None:
        self._expect_error(
            lambda pack: pack["manifest"].__setitem__("fixture_count", 999),
            "fixture_count does not match",
        )

    def test_fixtures_must_cover_every_category(self) -> None:
        def mutate(pack: dict[str, Any]) -> None:
            documents = self._fixture_documents(pack)
            for document in documents:
                if document["category"] == "public-cloud-bucket":
                    document["category"] = "unknown-category"
            pack["fixtures"] = "".join(json.dumps(doc) + "\n" for doc in documents)

        self._expect_error(mutate, "do not cover every detection category")

    def test_fixture_requires_mitre_mapping(self) -> None:
        def mutate(pack: dict[str, Any]) -> None:
            documents = self._fixture_documents(pack)
            documents[0].pop("mitre_attack")
            pack["fixtures"] = "".join(json.dumps(doc) + "\n" for doc in documents)

        self._expect_error(mutate, "missing MITRE mappings")

    def test_fixture_expectation_must_match_sample(self) -> None:
        def mutate(pack: dict[str, Any]) -> None:
            documents = self._fixture_documents(pack)
            documents[0]["sample"] = "nothing matches here"
            pack["fixtures"] = "".join(json.dumps(doc) + "\n" for doc in documents)

        self._expect_error(mutate, "expectation does not match its sample")


class DetectionStudioWriteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pack = build_detection_pack(
            [{"severity": "high", "title": "Public bucket listing", "category": "public-cloud-bucket"}],
            [{"kind": "bucket", "value": "backup"}],
        )

    def test_write_creates_private_directory_and_overwrites(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "nested" / "pack"
            paths = write_detection_pack(self.pack, root)
            self.assertTrue(root.is_dir())
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            for path in paths.values():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertTrue(path.read_text(encoding="utf-8"))
            second = write_detection_pack(self.pack, root)
            first_contents = {key: value.read_text() for key, value in paths.items()}
            second_contents = {key: value.read_text() for key, value in second.items()}
            self.assertEqual(second_contents, first_contents)
            leftovers = [entry.name for entry in root.iterdir() if entry.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])

    def test_write_accepts_fixture_list(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["fixtures"] = [json.loads(line) for line in pack["fixtures"].splitlines() if line.strip()]
        with tempfile.TemporaryDirectory() as directory:
            paths = write_detection_pack(pack, Path(directory))
            content = paths["fixtures"].read_text(encoding="utf-8")
            self.assertTrue(content.endswith("\n"))
            self.assertEqual(len(content.strip().splitlines()), pack["manifest"]["fixture_count"])

    def test_write_rejects_invalid_pack_before_creating_files(self) -> None:
        pack = copy.deepcopy(self.pack)
        pack["manifest"]["severity_mapping"] = {}
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):
                write_detection_pack(pack, Path(directory))
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_write_rejects_unsupported_fixture_type(self) -> None:
        pack = copy.deepcopy(self.pack)
        with mock.patch.object(ds, "validate_detection_pack", return_value=True):
            pack["fixtures"] = 42
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaises(ValueError):
                    write_detection_pack(pack, Path(directory))

    def test_temporary_file_is_removed_when_replace_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(ds.os, "replace", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    write_detection_pack(self.pack, root)
            self.assertEqual([entry.name for entry in root.iterdir() if entry.name.endswith(".tmp")], [])

    def test_private_write_uses_nofollow_when_available(self) -> None:
        self.assertTrue(hasattr(os, "O_NOFOLLOW"))

    def test_private_write_without_nofollow_support(self) -> None:
        class _OsWithoutNofollow:
            """Proxy for :mod:`os` that hides ``O_NOFOLLOW``."""

            def __getattr__(self, name: str) -> object:
                if name == "O_NOFOLLOW":
                    raise AttributeError(name)
                return getattr(os, name)

        with mock.patch.object(ds, "os", _OsWithoutNofollow()):
            with tempfile.TemporaryDirectory() as directory:
                paths = write_detection_pack(self.pack, Path(directory))
                for path in paths.values():
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
