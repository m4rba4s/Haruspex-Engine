"""Detection Studio for ScopeScan.

This module turns scoped report findings and discoveries into a portable set of
defensive detection artifacts.  The implementation deliberately uses only the
Python standard library: generated Sigma YAML is emitted from a small, strict
YAML-compatible data model rather than by concatenating untrusted strings.

The generated pack contains:

* one Sigma rule with named selectors for public object-storage buckets,
  sensitive files, WAF/normalization gaps, network-enforcement gaps, and
  temporal/beacon detection gaps;
* focused YARA and Suricata rules for the same categories;
* a read-only bpftrace probe for sensitive-file access and connection timing;
* JSONL fixtures with both positive and negative expectations; and
* a manifest describing severities, ATT&CK mappings, and output files.

Generated artifacts are evidence for defenders.  A match must still be
validated against the original finding and the environment's normal traffic.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import unicodedata
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "ATTACK_TECHNIQUE_NAMES",
    "MITRE_ATTACK_IDS",
    "SEVERITY_MAPPING",
    "build_detection_pack",
    "validate_detection_pack",
    "write_detection_pack",
]


#: Mapping from ScopeScan severities to the levels used by Sigma rules.
SEVERITY_MAPPING: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "informational",
}

_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(_SEVERITY_ORDER)}
_SIGMA_LEVEL_RANK: dict[str, int] = {
    "informational": 4,
    "low": 3,
    "medium": 2,
    "high": 1,
    "critical": 0,
}

#: ATT&CK identifiers used by the generated rules.
MITRE_ATTACK_IDS: frozenset[str] = frozenset(
    {
        "T1046",
        "T1071.001",
        "T1190",
        "T1530",
        "T1552.001",
    }
)

#: Human-readable names for the ATT&CK techniques referenced by this module.
ATTACK_TECHNIQUE_NAMES: dict[str, str] = {
    "T1046": "Network Service Discovery",
    "T1071.001": "Web Protocols",
    "T1190": "Exploit Public-Facing Application",
    "T1530": "Data from Cloud Storage",
    "T1552.001": "Credentials In Files",
}

_ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITESPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True, slots=True)
class _CategorySpec:
    """Static definition of one supported detection category."""

    key: str
    aliases: tuple[str, ...]
    attack_ids: tuple[str, ...]
    default_severity: str
    sigma_selector: str
    yara_name: str
    yara_description: str
    yara_strings: tuple[tuple[str, str], ...]
    suricata_sid: int
    suricata_message: str
    suricata_buffer: str
    suricata_content: str
    positive_sample: str
    negative_sample: str


_CATEGORY_SPECS: tuple[_CategorySpec, ...] = (
    _CategorySpec(
        key="public-cloud-bucket",
        aliases=("public-cloud-bucket", "public-bucket", "public-cloud-bucket-listing"),
        attack_ids=("T1530",),
        default_severity="critical",
        sigma_selector="public_cloud_bucket",
        yara_name="ScopeScan_Public_Cloud_Bucket",
        yara_description="Detects public object-storage listing and provider endpoint indicators",
        yara_strings=(
            ("listing", "ListBucketResult"),
            ("s3_endpoint", ".s3.amazonaws.com"),
            ("gcs_endpoint", "storage.googleapis.com"),
            ("azure_endpoint", ".blob.core.windows.net"),
        ),
        suricata_sid=4200101,
        suricata_message="ScopeScan Public Cloud Bucket Listing",
        suricata_buffer="http_body",
        suricata_content="ListBucketResult",
        positive_sample="ListBucketResult scope-scan-public-bucket-fixture",
        negative_sample="ordinary application response without an object-store listing",
    ),
    _CategorySpec(
        key="sensitive-content",
        aliases=("sensitive-content", "sensitive-file", "sensitive-files", "sensitive-file-exposure"),
        attack_ids=("T1552.001",),
        default_severity="medium",
        sigma_selector="sensitive_file",
        yara_name="ScopeScan_Sensitive_File_Exposure",
        yara_description="Detects access to commonly exposed sensitive file names",
        yara_strings=(
            ("environment_file", "/.env"),
            ("git_config", "/.git/config"),
            ("private_key", "id_rsa"),
            ("backup_archive", "backup.zip"),
        ),
        suricata_sid=4200102,
        suricata_message="ScopeScan Sensitive File Request",
        suricata_buffer="http_uri",
        suricata_content=".env",
        positive_sample="GET /app/.env HTTP/1.1",
        negative_sample="GET /assets/app.js HTTP/1.1",
    ),
    _CategorySpec(
        key="waf-normalization-gap",
        aliases=(
            "waf-normalization-gap",
            "waf-detection-gap",
            "waf-gap",
            "waf-normalization",
        ),
        attack_ids=("T1190",),
        default_severity="high",
        sigma_selector="waf_normalization_gap",
        yara_name="ScopeScan_WAF_Normalization_Gap",
        yara_description="Detects WAF normalization and payload detection gap indicators",
        yara_strings=(
            ("normalization_marker", "waf-normalization-gap"),
            ("detection_marker", "waf-detection-gap"),
            ("encoded_traversal", "%2e%2e"),
            ("sql_probe", "' OR '1'='1"),
            ("xss_probe", "<script>"),
        ),
        suricata_sid=4200103,
        suricata_message="ScopeScan WAF Normalization Gap Indicator",
        suricata_buffer="http_uri",
        suricata_content="%2e%2e",
        positive_sample="GET /download?file=%2e%2e%2fetc%2fpasswd",
        negative_sample="GET /download?file=report.pdf",
    ),
    _CategorySpec(
        key="network-enforcement-gap",
        aliases=("network-enforcement-gap", "network-gap", "network-enforcement"),
        attack_ids=("T1046",),
        default_severity="high",
        sigma_selector="network_enforcement_gap",
        yara_name="ScopeScan_Network_Enforcement_Gap",
        yara_description="Detects inconsistent direct and anonymized-network enforcement indicators",
        yara_strings=(
            ("gap_marker", "network-enforcement-gap"),
            ("direct_observation", "Direct HTTP"),
            ("onion_observation", "onion HTTP"),
        ),
        suricata_sid=4200104,
        suricata_message="ScopeScan Network Enforcement Gap Indicator",
        suricata_buffer="http_user_agent",
        suricata_content="network-enforcement-gap",
        positive_sample="network-enforcement-gap: Direct HTTP 200, onion HTTP 403",
        negative_sample="network policy health check completed without an enforcement difference",
    ),
    _CategorySpec(
        key="temporal-detection-gap",
        aliases=("temporal-detection-gap", "temporal-gap", "beacon-detection-gap"),
        attack_ids=("T1071.001",),
        default_severity="medium",
        sigma_selector="temporal_detection_gap",
        yara_name="ScopeScan_Temporal_Detection_Gap",
        yara_description="Detects periodic beacon and low-variation timing indicators",
        yara_strings=(
            ("gap_marker", "temporal-detection-gap"),
            ("beacon_observation", "Periodic beacon pattern"),
            ("lag_metric", "lag1="),
            ("coefficient_metric", "CV="),
        ),
        suricata_sid=4200105,
        suricata_message="ScopeScan Temporal Beacon Indicator",
        suricata_buffer="http_user_agent",
        suricata_content="temporal-detection-gap",
        positive_sample="temporal-detection-gap CV=0.01 lag1=0.99 p95=251",
        negative_sample="human browsing traffic with irregular request intervals",
    ),
)

_CATEGORY_BY_KEY: dict[str, _CategorySpec] = {spec.key: spec for spec in _CATEGORY_SPECS}
_CATEGORY_BY_ALIAS: dict[str, _CategorySpec] = {
    alias: spec for spec in _CATEGORY_SPECS for alias in spec.aliases
}
_GENERIC_ATTACK_IDS: tuple[str, ...] = ("T1190",)
_GENERIC_KEY = "generic-finding"

_FILE_NAMES: dict[str, str] = {
    "sigma_yaml": "sigma.yaml",
    "yara_rules": "yara.yar",
    "suricata_rules": "suricata.rules",
    "bpftrace_script": "bpftrace.bt",
    "manifest": "manifest.json",
    "fixtures": "fixtures.jsonl",
}


def _clean_text(value: Any, limit: int = 500) -> str:
    """Return a bounded, single-line representation safe to embed in artifacts."""

    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = _CONTROL_RE.sub(" ", text)
    text = "".join(" " if unicodedata.category(char) == "Cf" else char for char in text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: max(1, limit - 3)].rstrip() + "..."
    return text


def _normalized_key(value: Any) -> str:
    """Normalize a category-like token for comparisons."""

    return _clean_text(value, 120).strip().lower().replace("_", "-").replace(" ", "-")


def _normalize_severity(value: Any) -> str:
    """Return one of ScopeScan's five canonical severities."""

    severity = _normalized_key(value)
    if severity == "informational":
        return "info"
    return severity if severity in _SEVERITY_RANK else "info"


def _most_urgent(first: str, second: str) -> str:
    """Return the more urgent of two canonical severities."""

    if _SEVERITY_RANK[first] <= _SEVERITY_RANK[second]:
        return first
    return second


def _sigma_level(severity: str) -> str:
    """Return the Sigma level corresponding to a canonical severity."""

    return SEVERITY_MAPPING[_normalize_severity(severity)]


def _classify_finding(finding: Mapping[str, Any]) -> str:
    """Map a report finding to a supported detection category."""

    category = _normalized_key(finding.get("category"))
    spec = _CATEGORY_BY_ALIAS.get(category)
    if spec is not None:
        return spec.key

    text = " ".join(
        (
            _clean_text(finding.get("title"), 240),
            _clean_text(finding.get("evidence"), 600),
            category.replace("-", " "),
        )
    ).lower()
    if "bucket" in text and ("public" in text or "listing" in text):
        return "public-cloud-bucket"
    if "sensitive" in text or any(marker in text for marker in (".env", "id_rsa", ".git/config")):
        return "sensitive-content"
    if "waf" in text and any(marker in text for marker in ("gap", "normal", "bypass", "accepted")):
        return "waf-normalization-gap"
    if "network" in text and any(marker in text for marker in ("gap", "enforcement", "inconsistent")):
        return "network-enforcement-gap"
    if any(marker in text for marker in ("temporal", "beacon", "lag1", "periodic")):
        return "temporal-detection-gap"
    return _GENERIC_KEY


def _finding_source(finding: Mapping[str, Any]) -> str:
    """Return a stable source label for a finding."""

    return _clean_text(finding.get("source"), 120) or "unknown"


def _discovery_source(discovery: Mapping[str, Any]) -> str:
    """Return a stable source label for a discovery."""

    return _clean_text(discovery.get("source"), 120) or "unknown"


def _sigma_keywords(
    spec: _CategorySpec,
    findings: Sequence[Mapping[str, Any]],
    discoveries: Sequence[Mapping[str, Any]],
) -> list[str]:
    """Return non-empty, de-duplicated Sigma keywords for a category."""

    keywords = [value for _, value in spec.yara_strings]
    for finding in findings:
        title = _clean_text(finding.get("title"), 160)
        if title and title.casefold() not in {keyword.casefold() for keyword in keywords}:
            keywords.append(title)
    if spec.key == "public-cloud-bucket":
        for discovery in discoveries:
            if _normalized_key(discovery.get("kind")) != "bucket":
                continue
            value = _clean_text(discovery.get("value"), 200)
            if value and value.casefold() not in {keyword.casefold() for keyword in keywords}:
                keywords.append(value)
    return keywords[:12]


def _yara_escape(value: str) -> str:
    """Escape a string for a YARA text string literal."""

    output: list[str] = []
    for byte in value.encode("utf-8", errors="replace"):
        character = chr(byte)
        if character == "\\":
            output.append("\\\\")
        elif character == '"':
            output.append('\\"')
        elif character == "\n":
            output.append("\\n")
        elif character == "\r":
            output.append("\\r")
        elif character == "\t":
            output.append("\\t")
        elif 0x20 <= byte <= 0x7E:
            output.append(character)
        else:
            output.append(f"\\x{byte:02x}")
    return "".join(output)


def _build_yara_rules(category_specs: Sequence[_CategorySpec], severities: Mapping[str, str]) -> str:
    """Return complete YARA source for all active categories."""

    rules: list[str] = []
    for spec in category_specs:
        severity = _sigma_level(severities[spec.key])
        lines = [
            f"rule {spec.yara_name}",
            "{",
            "    meta:",
            f'        description = "{_yara_escape(spec.yara_description)}"',
            f'        category = "{_yara_escape(spec.key)}"',
            f'        severity = "{_yara_escape(severity)}"',
            f'        mitre_attack = "{_yara_escape(",".join(spec.attack_ids))}"',
            "    strings:",
        ]
        for name, value in spec.yara_strings:
            lines.append(f'        ${name} = "{_yara_escape(value)}" ascii wide nocase')
        lines.extend(("    condition:", "        any of them", "}"))
        rules.append("\n".join(lines))
    return "\n\n".join(rules) + "\n"


def _suricata_escape(value: str) -> str:
    """Escape a value used in a Suricata content or msg literal."""

    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").replace("\r", " ")


def _build_suricata_rules(category_specs: Sequence[_CategorySpec]) -> str:
    """Return complete Suricata rules for all active categories."""

    lines: list[str] = []
    for spec in category_specs:
        lines.append(
            "alert http any any -> any any ("
            f'msg:"{_suricata_escape(spec.suricata_message)}"; '
            "flow:established,to_client; "
            f"{spec.suricata_buffer}; "
            f'content:"{_suricata_escape(spec.suricata_content)}"; nocase; '
            f"sid:{spec.suricata_sid}; rev:1;)"
        )
    return "\n".join(lines) + "\n"


def _build_bpftrace_script() -> str:
    """Return a read-only bpftrace probe for file access and timing telemetry."""

    return """#!/usr/bin/env bpftrace
/*
 * ScopeScan Detection Studio bpftrace probes
 *
 * The openat probe identifies access to commonly exposed sensitive files.
 * The connect probes retain per-process timing so periodic beacons can be
 * baselined by the defender.  No process is modified and no network payload
 * is generated.
 */
BEGIN
{
    printf("ScopeScan defensive probes active\\n");
}

tracepoint:syscalls:sys_enter_openat
{
    $path = str(args->filename);
    if ($path == ".env" || $path ~ /\\.env$/ || $path ~ /id_rsa$/ || $path ~ /\\.git\\/config$/)
    {
        printf("ScopeScan sensitive-file access: %s %s\\n", comm, $path);
    }
}

tracepoint:syscalls:sys_enter_connect
{
    @connect_start[comm] = nsecs;
}

tracepoint:syscalls:sys_exit_connect
{
    if (@connect_start[comm] != 0)
    {
        @connect_interval_ms = (nsecs - @connect_start[comm]) / 1000000;
        delete(@connect_start[comm]);
    }
}

interval:s:30
{
    print(@connect_interval_ms);
    clear(@connect_interval_ms);
}
"""


def _yaml_scalar(value: Any) -> str:
    """Return a YAML-safe scalar.

    JSON's double-quoted string syntax is a subset of YAML 1.2.  Quoting every
    string this way prevents report content from changing the YAML structure.
    """

    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    raise TypeError(f"Unsupported YAML scalar type: {type(value).__name__}")


def _emit_yaml(value: Any, indent: int = 0) -> str:
    """Emit a deterministic YAML document from JSON-compatible values."""

    prefix = " " * indent
    if isinstance(value, Mapping):
        if not value:
            return prefix + "{}"
        lines: list[str] = []
        for key, item in value.items():
            key_text = _yaml_scalar(str(key))
            if isinstance(item, (Mapping, list, tuple)):
                if not item:
                    empty = "{}" if isinstance(item, Mapping) else "[]"
                    lines.append(f"{prefix}{key_text}: {empty}")
                else:
                    lines.append(f"{prefix}{key_text}:")
                    lines.append(_emit_yaml(item, indent + 2))
            else:
                lines.append(f"{prefix}{key_text}: {_yaml_scalar(item)}")
        return "\n".join(lines)
    if isinstance(value, (list, tuple)):
        if not value:
            return prefix + "[]"
        lines = []
        for item in value:
            if isinstance(item, (Mapping, list, tuple)):
                if not item:
                    empty = "{}" if isinstance(item, Mapping) else "[]"
                    lines.append(f"{prefix}- {empty}")
                else:
                    # A JSON flow collection is valid YAML and avoids ambiguous
                    # indentation for nested sequence entries.
                    lines.append(f"{prefix}- {json.dumps(item, ensure_ascii=False, sort_keys=True)}")
            else:
                lines.append(f"{prefix}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return prefix + _yaml_scalar(value)


def _attack_references(attack_ids: Sequence[str]) -> list[str]:
    """Return stable ATT&CK reference URLs."""

    return [f"https://attack.mitre.org/techniques/{identifier.replace('.', '/')}/" for identifier in attack_ids]


def _build_sigma_document(
    category_specs: Sequence[_CategorySpec],
    findings: Sequence[Mapping[str, Any]],
    discoveries: Sequence[Mapping[str, Any]],
    severities: Mapping[str, str],
    overall_level: str,
) -> dict[str, Any]:
    """Build the structured Sigma rule before YAML emission."""

    grouped: dict[str, list[Mapping[str, Any]]] = {spec.key: [] for spec in category_specs}
    for finding in findings:
        grouped[_classify_finding(finding)].append(finding)

    detection: dict[str, Any] = {}
    all_attack_ids: set[str] = set()
    for spec in category_specs:
        category_findings = grouped.get(spec.key, [])
        detection[spec.sigma_selector] = {
            "keywords": _sigma_keywords(spec, category_findings, discoveries),
        }
        all_attack_ids.update(spec.attack_ids)

    selectors = [spec.sigma_selector for spec in category_specs]
    detection["condition"] = " or ".join(selectors)
    attack_ids = sorted(all_attack_ids)
    document: dict[str, Any] = {
        "title": "ScopeScan Detections for Observed Assessment Evidence",
        "id": "",
        "status": "experimental",
        "description": (
            "Detects indicators corresponding to the categories observed by an authorized ScopeScan "
            "assessment. Matches require validation against local baselines."
        ),
        "references": _attack_references(attack_ids),
        "author": "ScopeScan Detection Studio",
        "tags": [f"attack.{identifier.lower()}" for identifier in attack_ids],
        "detection": detection,
        "fields": ["category", "severity", "source"],
        "falsepositives": [
            "Authorized security testing performed in the assessed environment",
            "Applications that legitimately use the same protocol or file naming convention",
        ],
        "level": overall_level,
    }
    digest = hashlib.sha256(json.dumps(document, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
    document["id"] = str(uuid.UUID(hex=digest[:32]))
    return document


def _fixture_document(spec: _CategorySpec, expected: bool) -> dict[str, Any]:
    """Return one positive or negative JSONL fixture."""

    return {
        "id": f"{spec.key}-{'positive' if expected else 'negative'}",
        "rule_id": spec.yara_name,
        "category": spec.key,
        "mitre_attack": list(spec.attack_ids),
        "expected_detection": expected,
        "sample": spec.positive_sample if expected else spec.negative_sample,
        "description": (
            f"Synthetic {'matching' if expected else 'non-matching'} evidence for {spec.key}."
        ),
    }


def _generic_fixture(expected: bool, indicator: str) -> dict[str, Any]:
    """Return a fixture for an otherwise uncategorized finding."""

    return {
        "id": f"generic-finding-{'positive' if expected else 'negative'}",
        "rule_id": "ScopeScan_Generic_Finding",
        "category": _GENERIC_KEY,
        "mitre_attack": list(_GENERIC_ATTACK_IDS),
        "expected_detection": expected,
        "sample": indicator if expected else "ordinary background activity without a finding indicator",
        "description": (
            f"Synthetic {'matching' if expected else 'non-matching'} evidence for an uncategorized finding."
        ),
    }


def _category_severities(
    findings: Sequence[Mapping[str, Any]],
) -> dict[str, str]:
    """Return the most urgent observed severity for each category."""

    severities = {spec.key: spec.default_severity for spec in _CATEGORY_SPECS}
    severities[_GENERIC_KEY] = "medium"
    for finding in findings:
        key = _classify_finding(finding)
        severity = _normalize_severity(finding.get("severity"))
        severities[key] = _most_urgent(severities[key], severity)
    return severities


def build_detection_pack(
    findings: Sequence[Mapping[str, Any]],
    discoveries: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build a complete defensive detection pack.

    Args:
        findings: Report findings with ``severity``, ``title``, ``source``,
            ``evidence``, ``recommendation``, and ``category`` fields.
        discoveries: Discovery dictionaries with ``kind``, ``value``,
            ``source``, and ``metadata`` fields.

    Returns:
        A dictionary containing ``sigma_yaml``, ``yara_rules``,
        ``suricata_rules``, ``bpftrace_script``, ``manifest``, and ``fixtures``.
        The fixtures value is JSONL text; every line is a complete JSON object.
    """

    clean_findings = [finding for finding in findings if isinstance(finding, Mapping)]
    clean_discoveries = [discovery for discovery in discoveries if isinstance(discovery, Mapping)]
    severities = _category_severities(clean_findings)
    active_keys = {spec.key for spec in _CATEGORY_SPECS}
    if any(_classify_finding(finding) == _GENERIC_KEY for finding in clean_findings):
        active_keys.add(_GENERIC_KEY)
    category_specs = [spec for spec in _CATEGORY_SPECS if spec.key in active_keys]

    if _GENERIC_KEY in active_keys:
        category_specs.append(
            _CategorySpec(
                key=_GENERIC_KEY,
                aliases=(_GENERIC_KEY,),
                attack_ids=_GENERIC_ATTACK_IDS,
                default_severity="medium",
                sigma_selector="generic_finding",
                yara_name="ScopeScan_Generic_Finding",
                yara_description="Detects a report-specific indicator from an uncategorized finding",
                yara_strings=(("finding_indicator", "scope-scan-finding"),),
                suricata_sid=4200199,
                suricata_message="ScopeScan Generic Finding Indicator",
                suricata_buffer="http_user_agent",
                suricata_content="scope-scan-finding",
                positive_sample="scope-scan-finding generic indicator",
                negative_sample="ordinary background activity",
            )
        )

    overall_level = min(
        (severities[spec.key] for spec in category_specs),
        key=lambda severity: _SIGMA_LEVEL_RANK[_sigma_level(severity)],
    )
    overall_sigma_level = _sigma_level(overall_level)
    sigma_document = _build_sigma_document(
        category_specs,
        clean_findings,
        clean_discoveries,
        severities,
        overall_sigma_level,
    )
    sigma_yaml = _emit_yaml(sigma_document) + "\n"

    # Generic findings need a concrete indicator.  Replace the static generic
    # string with the first bounded, non-empty finding title.
    generic_titles = [
        _clean_text(finding.get("title"), 160)
        for finding in clean_findings
        if _classify_finding(finding) == _GENERIC_KEY and _clean_text(finding.get("title"), 160)
    ]
    generic_indicator = generic_titles[0] if generic_titles else "scope-scan-finding"
    yara_rules = _build_yara_rules(category_specs, severities)
    if generic_indicator != "scope-scan-finding":
        escaped = _yara_escape(generic_indicator)
        yara_rules = yara_rules.replace(
            '$finding_indicator = "scope-scan-finding"',
            f'$finding_indicator = "{escaped}"',
        )
    suricata_rules = _build_suricata_rules(category_specs)
    if generic_indicator != "scope-scan-finding":
        escaped_suricata = _suricata_escape(generic_indicator)
        suricata_rules = suricata_rules.replace(
            'content:"scope-scan-finding"',
            f'content:"{escaped_suricata}"',
        )

    fixture_documents = [
        _fixture_document(spec, expected)
        for spec in category_specs
        if spec.key != _GENERIC_KEY
        for expected in (True, False)
    ]
    if _GENERIC_KEY in active_keys:
        fixture_documents.extend(
            (_generic_fixture(True, generic_indicator), _generic_fixture(False, generic_indicator))
        )
    fixtures = "".join(
        json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n" for document in fixture_documents
    )

    severity_counts = {severity: 0 for severity in _SEVERITY_ORDER}
    for finding in clean_findings:
        severity_counts[_normalize_severity(finding.get("severity"))] += 1

    category_rules: list[dict[str, Any]] = []
    for spec in category_specs:
        category_rules.append(
            {
                "category": spec.key,
                "sigma_selector": spec.sigma_selector,
                "yara_rule": spec.yara_name,
                "suricata_sid": spec.suricata_sid,
                "severity": severities[spec.key],
                "sigma_level": _sigma_level(severities[spec.key]),
                "mitre_attack": list(spec.attack_ids),
            }
        )

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "ScopeScan Detection Studio",
        "generated_at": datetime.now(UTC).isoformat(),
        "severity_mapping": dict(SEVERITY_MAPPING),
        "severity_counts": severity_counts,
        "severity_order": list(_SEVERITY_ORDER),
        "overall_severity": overall_level,
        "overall_sigma_level": overall_sigma_level,
        "mitre_attack": {
            spec.key: list(spec.attack_ids) for spec in category_specs
        },
        "attack_techniques": [
            {
                "id": identifier,
                "name": ATTACK_TECHNIQUE_NAMES.get(identifier, "ATT&CK Technique"),
                "url": f"https://attack.mitre.org/techniques/{identifier.replace('.', '/')}/",
            }
            for identifier in sorted(
                {
                    attack_id
                    for spec in category_specs
                    for attack_id in spec.attack_ids
                }
            )
        ],
        "category_rules": category_rules,
        "generic_indicator": generic_indicator,
        "sigma": sigma_document,
        "inputs": {
            "findings": len(clean_findings),
            "discoveries": len(clean_discoveries),
        },
        "findings": [
            {
                "severity": _normalize_severity(finding.get("severity")),
                "title": _clean_text(finding.get("title"), 200),
                "source": _finding_source(finding),
                "category": _clean_text(finding.get("category"), 120),
                "detection_category": _classify_finding(finding),
            }
            for finding in clean_findings
        ],
        "files": dict(_FILE_NAMES),
        "fixture_count": len(fixture_documents),
    }
    return {
        "sigma_yaml": sigma_yaml,
        "yara_rules": yara_rules,
        "suricata_rules": suricata_rules,
        "bpftrace_script": _build_bpftrace_script(),
        "manifest": manifest,
        "fixtures": fixtures,
    }


def _validate_attack_id(identifier: Any) -> None:
    """Raise if an ATT&CK identifier is malformed or unknown."""

    if not isinstance(identifier, str) or not _ATTACK_ID_RE.fullmatch(identifier):
        raise ValueError(f"Invalid MITRE ATT&CK identifier: {identifier!r}")
    if identifier not in MITRE_ATTACK_IDS:
        raise ValueError(f"Unsupported MITRE ATT&CK identifier: {identifier!r}")


def _validate_sigma_document(document: Any) -> None:
    """Validate the structured Sigma rule in a detection-pack manifest."""

    if not isinstance(document, Mapping):
        raise ValueError("manifest.sigma must be a mapping")
    required = {"title", "id", "status", "description", "references", "author", "tags", "detection", "level"}
    missing = required.difference(document)
    if missing:
        raise ValueError(f"Sigma rule is missing fields: {sorted(missing)}")
    if not isinstance(document["title"], str) or not document["title"].strip():
        raise ValueError("Sigma title must be a non-empty string")
    try:
        uuid.UUID(str(document["id"]))
    except (ValueError, AttributeError) as exc:
        raise ValueError("Sigma id must be a UUID") from exc
    if document["level"] not in set(SEVERITY_MAPPING.values()):
        raise ValueError(f"Invalid Sigma level: {document['level']!r}")
    tags = document["tags"]
    if not isinstance(tags, list) or not tags:
        raise ValueError("Sigma tags must be a non-empty list")
    detection = document["detection"]
    if not isinstance(detection, Mapping):
        raise ValueError("Sigma detection must be a mapping")
    condition = detection.get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError("Sigma detection condition must not be empty")
    selectors = [key for key in detection if key != "condition"]
    if not selectors:
        raise ValueError("Sigma rule must contain at least one selector")
    for selector in selectors:
        fields = detection[selector]
        if not isinstance(fields, Mapping) or not fields:
            raise ValueError(f"Sigma selector {selector!r} must not be empty")
        for field_name, values in fields.items():
            if not isinstance(values, list) or not values:
                raise ValueError(f"Sigma selector {selector!r} field {field_name!r} must not be empty")
            if any(not isinstance(value, str) or not value.strip() for value in values):
                raise ValueError(f"Sigma selector {selector!r} contains an empty keyword")


def _validate_yara_rules(source: Any) -> None:
    """Validate structural properties of generated YARA source."""

    if not isinstance(source, str) or not source.strip():
        raise ValueError("yara_rules must not be empty")
    rule_starts = list(re.finditer(r"(?m)^rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", source))
    if not rule_starts:
        raise ValueError("yara_rules does not contain a rule")
    names: set[str] = set()
    for index, match in enumerate(rule_starts):
        name = match.group(1)
        if name in names:
            raise ValueError(f"Duplicate YARA rule: {name}")
        names.add(name)
        end = rule_starts[index + 1].start() if index + 1 < len(rule_starts) else len(source)
        body = source[match.end() : end]
        for section in ("meta", "strings", "condition"):
            if not re.search(rf"(?m)^\s+{section}:\s*$", body):
                raise ValueError(f"YARA rule {name} is missing {section}")
        condition_match = re.search(r"(?ms)^\s+condition:\s*(.*?)(?=^\s*})", body)
        if condition_match is None or not condition_match.group(1).strip():
            raise ValueError(f"YARA rule {name} has an empty condition")
        if not re.search(r"(?m)^\s+\$[A-Za-z_][A-Za-z0-9_]*\s*=\s*\"", body):
            raise ValueError(f"YARA rule {name} has no string declarations")


def _validate_suricata_rules(source: Any) -> None:
    """Validate structural properties of generated Suricata rules."""

    if not isinstance(source, str) or not source.strip():
        raise ValueError("suricata_rules must not be empty")
    identifiers: set[int] = set()
    for raw_line in source.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not (line.startswith("alert ") or line.startswith("drop ") or line.startswith("reject ")):
            raise ValueError(f"Invalid Suricata rule action: {line[:40]!r}")
        if not line.endswith(")") or "(" not in line or ")" not in line:
            raise ValueError(f"Malformed Suricata rule: {line[:80]!r}")
        sid_match = re.search(r"(?:^|;)\s*sid:(\d+)\s*;", line)
        if sid_match is None:
            raise ValueError("Suricata rule is missing sid")
        sid = int(sid_match.group(1))
        if sid in identifiers:
            raise ValueError(f"Duplicate Suricata sid: {sid}")
        identifiers.add(sid)
        if "msg:" not in line or "content:" not in line:
            raise ValueError("Suricata rule must contain msg and content")


def _parse_fixtures(value: Any) -> list[dict[str, Any]]:
    """Parse and validate JSONL fixture text."""

    if isinstance(value, str):
        lines = [line for line in value.splitlines() if line.strip()]
    elif isinstance(value, list):
        lines = value
    else:
        raise ValueError("fixtures must be JSONL text or a list of fixture objects")
    if not lines:
        raise ValueError("fixtures must not be empty")

    documents: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    for index, line in enumerate(lines, 1):
        try:
            document = json.loads(line) if isinstance(line, str) else line
        except (json.JSONDecodeError, TypeError) as exc:
            raise ValueError(f"Invalid fixture JSON on line {index}") from exc
        if not isinstance(document, dict):
            raise ValueError(f"Fixture on line {index} must be an object")
        fixture_id = document.get("id")
        if not isinstance(fixture_id, str) or not fixture_id.strip():
            raise ValueError(f"Fixture on line {index} is missing id")
        if fixture_id in identifiers:
            raise ValueError(f"Duplicate fixture id: {fixture_id}")
        identifiers.add(fixture_id)
        expected = document.get("expected_detection")
        if not isinstance(expected, bool):
            raise ValueError(f"Fixture {fixture_id} expected_detection must be a boolean")
        category = document.get("category")
        if not isinstance(category, str) or not category.strip():
            raise ValueError(f"Fixture {fixture_id} is missing category")
        sample = document.get("sample")
        if not isinstance(sample, str) or not sample.strip():
            raise ValueError(f"Fixture {fixture_id} sample must not be empty")
        documents.append(document)
    if not any(document["expected_detection"] for document in documents):
        raise ValueError("fixtures must contain at least one positive case")
    if not any(not document["expected_detection"] for document in documents):
        raise ValueError("fixtures must contain at least one negative case")
    return documents


def validate_detection_pack(pack: Mapping[str, Any]) -> bool:
    """Validate a detection pack and return ``True``.

    A :class:`ValueError` is raised for malformed structure, malformed or
    unknown ATT&CK identifiers, empty detection rules, and invalid fixtures.
    """

    if not isinstance(pack, Mapping):
        raise ValueError("detection pack must be a mapping")
    required = {
        "sigma_yaml",
        "yara_rules",
        "suricata_rules",
        "bpftrace_script",
        "manifest",
        "fixtures",
    }
    missing = required.difference(pack)
    if missing:
        raise ValueError(f"Detection pack is missing fields: {sorted(missing)}")

    manifest = pack["manifest"]
    if not isinstance(manifest, Mapping):
        raise ValueError("manifest must be a mapping")
    if manifest.get("severity_mapping") != SEVERITY_MAPPING:
        raise ValueError("manifest severity_mapping is invalid")
    if manifest.get("files") != _FILE_NAMES:
        raise ValueError("manifest files mapping is invalid")

    attack_mapping = manifest.get("mitre_attack")
    if not isinstance(attack_mapping, Mapping) or not attack_mapping:
        raise ValueError("manifest mitre_attack must be a non-empty mapping")
    mapped_ids: set[str] = set()
    for category, identifiers in attack_mapping.items():
        if not isinstance(category, str) or not category.strip():
            raise ValueError("manifest mitre_attack contains an invalid category")
        if not isinstance(identifiers, list) or not identifiers:
            raise ValueError(f"manifest mitre_attack[{category!r}] must not be empty")
        for identifier in identifiers:
            _validate_attack_id(identifier)
            mapped_ids.add(identifier)

    sigma_document = manifest.get("sigma")
    if not isinstance(sigma_document, Mapping):
        raise ValueError("manifest sigma must be a mapping")
    _validate_sigma_document(sigma_document)
    expected_tags = {f"attack.{identifier.lower()}" for identifier in mapped_ids}
    if set(sigma_document["tags"]) != expected_tags:
        raise ValueError("Sigma ATT&CK tags do not match manifest mappings")
    expected_sigma = _emit_yaml(sigma_document) + "\n"
    if pack["sigma_yaml"] != expected_sigma:
        raise ValueError("sigma_yaml does not match the validated manifest rule")
    for selector in (key for key in sigma_document["detection"] if key != "condition"):
        keywords = sigma_document["detection"][selector].get("keywords")
        if isinstance(keywords, list) and keywords:
            for keyword in keywords:
                if not isinstance(keyword, str) or not keyword.strip():
                    raise ValueError(f"Sigma selector {selector!r} contains an empty rule")

    _validate_yara_rules(pack["yara_rules"])
    _validate_suricata_rules(pack["suricata_rules"])
    script = pack["bpftrace_script"]
    if not isinstance(script, str) or not script.strip():
        raise ValueError("bpftrace_script must not be empty")
    if "BEGIN" not in script or "tracepoint:" not in script:
        raise ValueError("bpftrace_script must contain BEGIN and tracepoint probes")

    generic_indicator = manifest.get("generic_indicator")
    if not isinstance(generic_indicator, str) or not generic_indicator.strip():
        raise ValueError("manifest generic_indicator must be a non-empty string")
    if _GENERIC_KEY in attack_mapping:
        expected_yara_indicator = f'$finding_indicator = "{_yara_escape(generic_indicator)}"'
        if expected_yara_indicator not in pack["yara_rules"]:
            raise ValueError("generic YARA indicator does not match the manifest")
        expected_suricata_indicator = f'content:"{_suricata_escape(generic_indicator)}"'
        if expected_suricata_indicator not in pack["suricata_rules"]:
            raise ValueError("generic Suricata indicator does not match the manifest")

    fixtures = _parse_fixtures(pack["fixtures"])
    if manifest.get("fixture_count") != len(fixtures):
        raise ValueError("manifest fixture_count does not match fixtures")
    fixture_categories = {document["category"] for document in fixtures}
    required_categories = set(attack_mapping)
    if not required_categories.issubset(fixture_categories):
        raise ValueError("fixtures do not cover every detection category")
    for document in fixtures:
        identifiers = document.get("mitre_attack")
        if not isinstance(identifiers, list) or not identifiers:
            raise ValueError(f"Fixture {document['id']} is missing MITRE mappings")
        for identifier in identifiers:
            _validate_attack_id(identifier)
        category = document["category"]
        if category in _CATEGORY_BY_KEY:
            spec = _CATEGORY_BY_KEY[category]
            indicators = [value for _, value in spec.yara_strings]
        else:
            indicators = [generic_indicator]
        matches = any(indicator.casefold() in document["sample"].casefold() for indicator in indicators)
        if matches != document["expected_detection"]:
            raise ValueError(f"Fixture {document['id']} expectation does not match its sample")
    return True


def _write_private_atomic(path: Path, content: str) -> None:
    """Atomically write a UTF-8 file with owner-only permissions."""

    temporary = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def write_detection_pack(pack: Mapping[str, Any], output_dir: Path) -> dict[str, Path]:
    """Atomically write a validated detection pack into *output_dir*.

    Every generated file is created with mode ``0600``.  The return value maps
    artifact names to their paths: ``sigma``, ``yara``, ``suricata``,
    ``bpftrace``, ``manifest``, and ``fixtures``.
    """

    validate_detection_pack(pack)
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    manifest = pack["manifest"]
    manifest_text = json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    fixtures = pack["fixtures"]
    if isinstance(fixtures, list):
        fixtures_text = "".join(
            json.dumps(document, ensure_ascii=False, sort_keys=True) + "\n" for document in fixtures
        )
    elif isinstance(fixtures, str):
        fixtures_text = fixtures if fixtures.endswith("\n") else fixtures + "\n"
    else:
        raise ValueError("fixtures must be JSONL text or a list of fixture objects")

    artifacts: tuple[tuple[str, str, str], ...] = (
        ("sigma", _FILE_NAMES["sigma_yaml"], str(pack["sigma_yaml"])),
        ("yara", _FILE_NAMES["yara_rules"], str(pack["yara_rules"])),
        ("suricata", _FILE_NAMES["suricata_rules"], str(pack["suricata_rules"])),
        ("bpftrace", _FILE_NAMES["bpftrace_script"], str(pack["bpftrace_script"])),
        ("manifest", _FILE_NAMES["manifest"], manifest_text),
        ("fixtures", _FILE_NAMES["fixtures"], fixtures_text),
    )
    paths: dict[str, Path] = {}
    for key, filename, content in artifacts:
        path = directory / filename
        _write_private_atomic(path, content)
        paths[key] = path
    return paths
