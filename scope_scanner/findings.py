"""Prioritized finding extraction for ScopeScan module results.

The analyzer is intentionally dependency-free: it only consumes the dictionaries
produced by :meth:`scope_scanner.models.ModuleResult.to_dict` and turns raw
scanner output into a small, deduplicated, severity-ordered list of actionable
findings.

Heuristics implemented here:

* Nuclei findings keep the template severity and expose the matched target and
  template metadata in the evidence.
* Nikto findings are classified from their message: remote code execution is
  critical, authentication/upload problems are high, outdated software is
  medium, missing headers are low and everything else is informational.
* Nmap only produces *exposure* findings for a conservative list of risky
  services.  An open port is never reported as a confirmed vulnerability.
* HTTP probes report missing security headers as low/info findings.  Missing
  headers are deduplicated against equivalent Nikto findings.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any

__all__ = [
    "SEVERITIES",
    "collect_findings",
    "format_live_findings",
    "format_terminal_findings",
    "format_top_findings_spotlight",
    "sanitize_terminal_text",
    "summarize_findings",
]

#: Severity names ordered from most to least urgent.
SEVERITIES: tuple[str, ...] = ("critical", "high", "medium", "low", "info")

_SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITIES)}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ESCAPE = "\x1b"
_SOURCE_PRIORITY: dict[str, int] = {
    "nuclei-http": 0,
    "nuclei-https": 1,
    "nuclei": 2,
    "nikto": 3,
    "nmap": 4,
    "http": 5,
}

_NUCLEI_SEVERITY: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "unknown": "info",
    "none": "info",
}

_NIKTO_CLASSIFICATION: dict[str, tuple[str, str]] = {
    "rce": ("critical", "remote-code-execution"),
    "auth": ("high", "authentication"),
    "upload": ("high", "file-upload"),
    "outdated": ("medium", "outdated-software"),
    "header": ("low", "security-header"),
    "other": ("info", "information"),
}

_NUCLEI_CATEGORY: dict[str, str] = {
    "rce": "remote-code-execution",
    "auth": "authentication",
    "upload": "file-upload",
    "outdated": "outdated-software",
    "header": "security-header",
}

_CATEGORY_RECOMMENDATIONS: dict[str, str] = {
    "remote-code-execution": (
        "Remove attacker-controlled code paths, patch the affected component, "
        "and restrict access until the fix is verified."
    ),
    "authentication": (
        "Fix the authentication logic, rotate any exposed credentials, and require MFA for administrative access."
    ),
    "file-upload": (
        "Restrict uploads to safe file types, store files outside the web root, "
        "and disable execution of uploaded content."
    ),
    "outdated-software": (
        "Upgrade to a supported release, confirm the vendor advisory, and retire obsolete components."
    ),
    "security-header": (
        "Configure the header at the edge or application and confirm it is returned on every response."
    ),
    "service-exposure": (
        "Restrict the service to trusted networks, replace plaintext protocols with SSH/TLS, "
        "and verify access controls."
    ),
}

_RCE_RE = re.compile(
    r"(?:\brce\b|remote\s+code\s+execution|remote\s+command|command\s+(?:injection|execution)|"
    r"code\s+injection|arbitrary\s+code|eval\s+injection|php\s+injection|shell\s+injection)",
    re.IGNORECASE,
)
_AUTH_RE = re.compile(
    r"(authentication\s+bypass|auth\s+bypass|authorization\s+bypass|default\s+(?:password|credential)|"
    r"weak\s+password|passwordless|login\s+bypass|administrator\s+bypass|admin\s+bypass|"
    r"hard[- ]?coded\s+(?:password|credential)|credential\s+leak)",
    re.IGNORECASE,
)
_UPLOAD_RE = re.compile(r"(?:\buploads?\b|file\s+upload|unrestricted\s+upload|multipart)", re.IGNORECASE)
_OUTDATED_RE = re.compile(
    r"(out[- ]?of[- ]?date|outdated|end[- ]of[- ]?life|\beol\b|obsolete|old\s+version|older\s+version|"
    r"unsupported\s+(?:version|release|product)|upgrade\s+(?:to|it))",
    re.IGNORECASE,
)

#: Words that indicate a control is absent rather than merely present.
_MISSING_RE = re.compile(
    r"(missing|not\s+set|not\s+sent|not\s+present|not\s+configured|not\s+enabled|not\s+provided|"
    r"does\s+not\s+send|do\s+not\s+send|does\s+not\s+include|do\s+not\s+include|"
    r"does\s+not\s+provide|do\s+not\s+provide|no\s+\w+|absent|without|lacks?|disabled|removed)",
    re.IGNORECASE,
)

#: Canonical security header names with the patterns used to recognize them.
_HEADER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Strict-Transport-Security",
        re.compile(
            r"(?<![a-z0-9])strict[\s\-_]*transport[\s\-_]*security(?![a-z0-9])|(?<![a-z0-9])hsts(?![a-z0-9])",
            re.IGNORECASE,
        ),
    ),
    (
        "Content-Security-Policy",
        re.compile(
            r"(?<![a-z0-9])content[\s\-_]*security[\s\-_]*policy(?![a-z0-9])|(?<![a-z0-9])csp(?![a-z0-9])",
            re.IGNORECASE,
        ),
    ),
    (
        "X-Content-Type-Options",
        re.compile(
            r"(?<![a-z0-9])x[\s\-_]*content[\s\-_]*type(?:[\s\-_]*options|[\s\-_]*header)?(?![a-z0-9])",
            re.IGNORECASE,
        ),
    ),
    (
        "X-Frame-Options",
        re.compile(
            r"(?<![a-z0-9])x[\s\-_]*frame(?:[\s\-_]*options|[\s\-_]*header)?(?![a-z0-9])",
            re.IGNORECASE,
        ),
    ),
    (
        "Referrer-Policy",
        re.compile(r"(?<![a-z0-9])referrer[\s\-_]*policy(?![a-z0-9])", re.IGNORECASE),
    ),
    (
        "Permissions-Policy",
        re.compile(r"(?<![a-z0-9])permissions[\s\-_]*policy(?![a-z0-9])", re.IGNORECASE),
    ),
    (
        "X-XSS-Protection",
        re.compile(
            r"(?<![a-z0-9])x[\s\-_]*xss(?:[\s\-_]*protection|[\s\-_]*header)?(?![a-z0-9])",
            re.IGNORECASE,
        ),
    ),
)

#: HTTP headers that should normally be present.  ``https_only`` means the
#: header only makes sense on HTTPS endpoints.
_HTTP_HEADER_CHECKS: tuple[tuple[str, str, bool], ...] = (
    ("Strict-Transport-Security", "low", True),
    ("Content-Security-Policy", "low", False),
    ("X-Content-Type-Options", "low", False),
    ("X-Frame-Options", "low", False),
    ("Referrer-Policy", "info", False),
    ("Permissions-Policy", "info", False),
)

#: Services that are worth a conservative exposure finding.
_RISKY_SERVICES: dict[str, str] = {
    "telnet": "medium",
    "rsh": "medium",
    "rlogin": "medium",
    "rexec": "medium",
    "ftp": "low",
    "vnc": "low",
    "redis": "medium",
    "memcached": "medium",
    "mongodb": "medium",
    "docker": "medium",
}

#: Fallback mapping used only when Nmap does not identify the service.
_RISKY_PORTS: dict[int, tuple[str, str]] = {
    21: ("ftp", "low"),
    23: ("telnet", "medium"),
    512: ("rexec", "medium"),
    513: ("rlogin", "medium"),
    514: ("rsh", "medium"),
    2375: ("docker", "medium"),
    2376: ("docker", "medium"),
    5900: ("vnc", "low"),
    6379: ("redis", "medium"),
    11211: ("memcached", "medium"),
    27017: ("mongodb", "medium"),
}


@dataclass(frozen=True, slots=True)
class _Candidate:
    """Internal finding representation carrying a deduplication key."""

    severity: str
    title: str
    source: str
    evidence: str
    recommendation: str
    category: str
    key: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "title": self.title,
            "source": self.source,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "category": self.category,
        }


def _sanitize_text(value: Any, max_length: int = 500) -> str:
    """Return a single-line, control-character free representation of *value*.

    The visible text is preserved (including hostile payloads) while terminal
    control characters -- most importantly ESC -- are removed so scanner output
    cannot inject terminal escape sequences.
    """

    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    # Removing the escape character (and the remaining C0/C1 controls) is
    # enough to neutralise terminal escape injection while keeping every
    # visible character of the original text.
    text = text.replace(_ESCAPE, "")
    text = _CONTROL_RE.sub(" ", text)
    text = "".join(" " if unicodedata.category(char) == "Cf" else char for char in text)
    text = " ".join(text.split())
    limit = max(max_length, 4)
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _normalize_severity(value: Any) -> str:
    """Return a known severity name for *value*, defaulting to ``info``."""

    return _NUCLEI_SEVERITY.get(str(value or "info").strip().lower(), "info")


def _classify_text(text: str) -> str:
    """Classify free-form scanner text into a coarse finding kind."""

    if _RCE_RE.search(text):
        return "rce"
    if _AUTH_RE.search(text):
        return "auth"
    if _UPLOAD_RE.search(text):
        return "upload"
    if _OUTDATED_RE.search(text):
        return "outdated"
    if _MISSING_RE.search(text) and _detect_header_names(text):
        return "header"
    return "other"


def _detect_header_names(text: str) -> list[str]:
    """Return canonical security header names mentioned in *text*."""

    found: list[str] = []
    for canonical, pattern in _HEADER_PATTERNS:
        if pattern.search(text) and canonical not in found:
            found.append(canonical)
    return found


def _recommendation(category: str, severity: str, active: bool = True) -> str:
    """Return a concise, practical recommendation for a finding."""

    specific = _CATEGORY_RECOMMENDATIONS.get(category)
    if specific is not None:
        return specific
    if severity == "critical":
        if active:
            return (
                "Restrict exposure immediately, reproduce the match in the authorized active assessment, "
                "and apply the vendor fix."
            )
        return (
            "Restrict exposure immediately, validate the match non-destructively under your authorization, "
            "and apply the vendor fix."
        )
    if severity == "high":
        if active:
            return (
                "Reproduce the match in the authorized active assessment, patch or mitigate the affected "
                "component, and restrict access meanwhile."
            )
        return (
            "Validate the match non-destructively under your authorization, patch or mitigate the affected "
            "component, and restrict access meanwhile."
        )
    if severity == "medium":
        return (
            "Validate the template match, update the affected component, and apply compensating controls "
            "until the update is complete."
        )
    if severity == "low":
        return "Review the affected endpoint, apply the recommended hardening, and monitor for exploitation attempts."
    return "Review the output for exposure context and retain it as supporting evidence."


def _nuclei_findings(source: str, data: dict[str, Any], active: bool) -> list[_Candidate]:
    """Extract findings from a ``nuclei-http``/``nuclei-https`` result."""

    records = data.get("findings")
    if not isinstance(records, list):
        return []

    candidates: list[_Candidate] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        raw_info = record.get("info")
        info: dict[str, Any] = raw_info if isinstance(raw_info, dict) else {}
        raw_severity = info.get("severity") or record.get("severity") or "info"
        severity = _normalize_severity(raw_severity)

        title = _sanitize_text(info.get("name"), 160)
        template_id = _sanitize_text(record.get("template-id") or record.get("templateID"), 120)
        template = _sanitize_text(record.get("template"), 200)
        template_url = _sanitize_text(record.get("template-url"), 200)
        if not title:
            title = template_id or (template.rsplit("/", 1)[-1] if template else "") or "Nuclei template match"

        matched = ""
        for field_name in ("matched-at", "matched_at", "matchedAt", "url", "host"):
            candidate_value = _sanitize_text(record.get(field_name), 300)
            if candidate_value:
                matched = candidate_value
                break

        matcher = _sanitize_text(record.get("matcher-name"), 120)
        description = _sanitize_text(info.get("description"), 300)
        raw_tags = info.get("tags")
        tags: list[str] = []
        if isinstance(raw_tags, (list, tuple)):
            for tag in raw_tags[:10]:
                tag_text = _sanitize_text(tag, 60)
                if tag_text:
                    tags.append(tag_text)
        tag_text = " ".join(tags)

        classification_text = " ".join(part for part in (title, tag_text, description) if part)
        kind = _classify_text(classification_text)
        category = _NUCLEI_CATEGORY.get(kind)
        if category is None:
            category = {
                "critical": "vulnerability",
                "high": "vulnerability",
                "medium": "exposure",
                "low": "exposure",
                "info": "information",
            }[severity]

        details: list[str] = []
        if matched:
            details.append(f"matched-at: {matched}")
        if template_id:
            details.append(f"template-id: {template_id}")
        if template:
            details.append(f"template: {template}")
        if template_url and template_url != template:
            details.append(f"template-url: {template_url}")
        if matcher:
            details.append(f"matcher-name: {matcher}")
        extracted = _extract_results(record.get("extracted-results"))
        if extracted:
            details.append(f"extracted-results: {extracted}")
        if description and description not in title:
            details.append(f"description: {description}")
        evidence = "; ".join(details) or "Nuclei reported a template match without target details."

        candidates.append(
            _Candidate(
                severity=severity,
                title=title,
                source=source,
                evidence=evidence,
                recommendation=_recommendation(category, severity, active),
                category=category,
                key=("nuclei", (template_id or template or title).lower(), matched.lower().rstrip("/")),
            )
        )
    return candidates


def _extract_results(value: Any) -> str:
    """Return a compact representation of Nuclei ``extracted-results``."""

    if isinstance(value, (list, tuple)):
        parts = [_sanitize_text(item, 120) for item in value[:3]]
        return ", ".join(part for part in parts if part)
    if value:
        return _sanitize_text(value, 240)
    return ""


def _nikto_findings(data: dict[str, Any], active: bool = False) -> list[_Candidate]:
    """Extract findings from a ``nikto`` result."""

    scans = data.get("scans")
    if not isinstance(scans, list):
        return []

    candidates: list[_Candidate] = []
    for scan in scans:
        if not isinstance(scan, dict):
            continue
        vulnerabilities = scan.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            continue
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                continue
            identifier = _sanitize_text(vulnerability.get("id"), 60)
            method = _sanitize_text(vulnerability.get("method"), 20)
            message = _sanitize_text(vulnerability.get("msg"), 400)
            url = _sanitize_text(vulnerability.get("url"), 300)

            references = vulnerability.get("references")
            reference_text = ""
            if isinstance(references, (list, tuple)):
                parts = [_sanitize_text(item, 120) for item in references[:3]]
                reference_text = ", ".join(part for part in parts if part)
            elif references:
                reference_text = _sanitize_text(references, 200)

            kind = _classify_text(" ".join(part for part in (message, identifier) if part))
            severity, category = _NIKTO_CLASSIFICATION[kind]

            details: list[str] = []
            if identifier:
                details.append(f"id: {identifier}")
            if method:
                details.append(f"method: {method}")
            if url:
                details.append(f"url: {url}")
            if message:
                details.append(f"msg: {message}")
            if reference_text:
                details.append(f"references: {reference_text}")
            evidence = "; ".join(details) or "Nikto reported a finding without additional details."

            header_names = _detect_header_names(message) if kind == "header" else []
            if header_names:
                for header in header_names:
                    candidates.append(
                        _Candidate(
                            severity=severity,
                            title=f"Missing security header: {header}",
                            source="nikto",
                            evidence=evidence,
                            recommendation=_recommendation(category, severity, active),
                            category=category,
                            key=("security-header", header),
                        )
                    )
                continue

            title = message or (f"Nikto finding {identifier}" if identifier else "Nikto informational finding")
            candidates.append(
                _Candidate(
                    severity=severity,
                    title=title,
                    source="nikto",
                    evidence=evidence,
                    recommendation=_recommendation(category, severity, active),
                    category=category,
                    key=("nikto", identifier.lower(), url.lower(), message.lower()),
                )
            )
    return candidates


def _service_details(service: Any) -> tuple[str, str]:
    """Return ``(service_name, product_details)`` for an Nmap service entry."""

    if isinstance(service, dict):
        name = _sanitize_text(service.get("name"), 60).lower()
        product = _sanitize_text(service.get("product"), 80)
        version = _sanitize_text(service.get("version"), 60)
        extra = _sanitize_text(service.get("extrainfo"), 80)
        details = " ".join(part for part in (product, version, extra) if part)
        return name, details
    if isinstance(service, str):
        return service.strip().lower(), ""
    return "", ""


def _host_label(host: dict[str, Any]) -> str:
    """Return a short human-readable label for an Nmap host entry."""

    addresses = host.get("addresses")
    parts: list[str] = []
    if isinstance(addresses, (list, tuple)):
        for address in addresses[:2]:
            if isinstance(address, dict):
                value = _sanitize_text(address.get("addr"), 80)
                if value:
                    parts.append(value)
    hostnames = host.get("hostnames")
    if not parts and isinstance(hostnames, (list, tuple)):
        for hostname in hostnames[:2]:
            if isinstance(hostname, dict):
                value = _sanitize_text(hostname.get("name"), 120)
                if value:
                    parts.append(value)
    return ", ".join(parts)


def _nmap_findings(data: dict[str, Any]) -> list[_Candidate]:
    """Extract conservative exposure findings from an ``nmap`` result."""

    hosts = data.get("hosts")
    if not isinstance(hosts, list):
        return []

    candidates: list[_Candidate] = []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        ports = host.get("open_ports")
        if not isinstance(ports, list):
            continue
        host_label = _host_label(host)
        for port_entry in ports:
            if not isinstance(port_entry, dict):
                continue
            raw_port = port_entry.get("port")
            if raw_port is None:
                continue
            try:
                port_number = int(raw_port)
            except (TypeError, ValueError):
                continue
            protocol = _sanitize_text(port_entry.get("protocol") or "tcp", 10).lower()
            service_name, product_details = _service_details(port_entry.get("service"))

            severity = _RISKY_SERVICES.get(service_name)
            identified = True
            if severity is None:
                if service_name and service_name != "unknown":
                    continue
                fallback = _RISKY_PORTS.get(port_number)
                if fallback is None:
                    continue
                service_name, severity = fallback
                identified = False

            if identified:
                evidence = f"Port {port_number}/{protocol} is open and identified as {service_name}"
                if product_details:
                    evidence += f" ({product_details})"
                evidence += "."
            else:
                evidence = f"Port {port_number}/{protocol} is open and matches the default {service_name} service port."
            if host_label:
                evidence += f" Host: {host_label}."
            evidence += (
                " This is an exposure indicator only: it still needs verification and does not confirm a "
                "vulnerability by itself. Review authentication, encryption, and network access restrictions."
            )

            raw_scripts = port_entry.get("scripts")
            script_ids: list[str] = []
            if isinstance(raw_scripts, (list, tuple)):
                for script in raw_scripts[:5]:
                    if isinstance(script, dict):
                        script_id = _sanitize_text(script.get("id"), 80)
                    else:
                        script_id = _sanitize_text(script, 80)
                    if script_id:
                        script_ids.append(script_id)
            if script_ids:
                evidence += f" Nmap scripts: {', '.join(script_ids)}."

            title = f"Potentially risky service exposure: {service_name} ({port_number}/{protocol})"
            candidates.append(
                _Candidate(
                    severity=severity,
                    title=title,
                    source="nmap",
                    evidence=evidence,
                    recommendation=_recommendation("service-exposure", severity),
                    category="service-exposure",
                    key=("service-exposure", f"{service_name}:{port_number}/{protocol}"),
                )
            )
    return candidates


def _http_findings(data: dict[str, Any], active: bool = False) -> list[_Candidate]:
    """Extract missing security header findings from an ``http`` result."""

    probes = data.get("probes")
    if not isinstance(probes, list):
        return []

    # Collect every probe that is missing each header so a single finding can
    # describe all affected endpoints.
    missing: dict[str, list[str]] = {}
    severities: dict[str, str] = {}
    for probe in probes:
        if not isinstance(probe, dict):
            continue
        raw_status = probe.get("status")
        if raw_status is None:
            continue
        try:
            if int(raw_status) >= 400:
                continue
        except (TypeError, ValueError):
            pass
        status = _sanitize_text(raw_status, 20)
        scheme = _sanitize_text(probe.get("scheme"), 20).lower() or "http"
        raw_headers = probe.get("headers")
        headers: dict[str, str] = {}
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                headers[str(key).strip().lower()] = _sanitize_text(value, 300)

        location = _sanitize_text(probe.get("url"), 300)
        if not location:
            host = _sanitize_text(probe.get("host"), 200)
            port = _sanitize_text(probe.get("port"), 10)
            if host:
                location = f"{scheme}://{host}" + (f":{port}" if port else "")
            elif port:
                location = f"{scheme} port {port}"
        peer = _sanitize_text(probe.get("peer_address"), 80)

        for header, severity, https_only in _HTTP_HEADER_CHECKS:
            if https_only and scheme != "https":
                continue
            if headers.get(header.lower()):
                continue
            detail = f"{scheme.upper()} response (status {status}) did not include {header}"
            if location:
                detail += f" (target: {location})"
            if peer:
                detail += f" (peer: {peer})"
            missing.setdefault(header, []).append(detail)
            severities[header] = severity

    candidates: list[_Candidate] = []
    for header, severity in severities.items():
        evidence = ". ".join(missing[header]) + "."
        candidates.append(
            _Candidate(
                severity=severity,
                title=f"Missing security header: {header}",
                source="http",
                evidence=evidence,
                recommendation=_recommendation("security-header", severity, active),
                category="security-header",
                key=("security-header", header),
            )
        )
    return candidates


def _mapping_list(value: Any) -> list[dict[str, Any]]:
    """Return the dictionary entries of *value* when it is a list of mappings."""

    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _universal_findings(source: str, data: dict[str, Any], active: bool = False) -> list[_Candidate]:
    """Extract findings from the universal audit modules.

    The payloads come from several different modules, so every value is
    sanitized and every severity is normalized before it is emitted.
    """

    candidates: list[_Candidate] = []

    def records(key: str) -> list[dict[str, Any]]:
        return _mapping_list(data.get(key))

    def text(value: Any, fallback: str = "unknown") -> str:
        return _sanitize_text(value, 300) or fallback

    def add(severity: str, title: str, evidence: str, category: str) -> None:
        clean_title = _sanitize_text(title, 200)
        clean_evidence = _sanitize_text(evidence, 500)
        if not clean_title:
            return
        normalized = _normalize_severity(severity)
        candidates.append(
            _Candidate(
                severity=normalized,
                title=clean_title,
                source=source,
                evidence=clean_evidence,
                recommendation=_recommendation(category, normalized, active),
                category=category,
                # The title carries the distinguishing detail (URL, host, IP), so
                # it has to take part in the key.  Otherwise two different
                # endpoints with identical evidence would collapse into one.
                key=(category, clean_title.lower(), clean_evidence.lower()),
            )
        )

    if source == "dns-audit":
        for item in records("dangling_cname_candidates"):
            if item.get("confirmation") != "unverified":
                add(
                    "high",
                    f"Possible subdomain takeover: {text(item.get('source'), 'unknown source')}",
                    f"{text(item.get('provider'), 'unknown provider')} -> "
                    f"{text(item.get('destination'), 'unknown destination')} "
                    f"({text(item.get('confirmation'), 'unverified')})",
                    "subdomain-takeover",
                )
        for item in records("axfr"):
            if item.get("status") == "success":
                add(
                    "medium",
                    f"Zone transfer succeeded: {text(item.get('server'), 'unknown server')}",
                    f"AXFR output: {text(item.get('output_file'), 'no output file recorded')}",
                    "dns-zone-transfer",
                )
    elif source == "tls-audit":
        for item in records("findings"):
            add(
                str(item.get("severity", "info")),
                f"TLS: {text(item.get('type'))}",
                text(item.get("host"), "unknown host"),
                "tls-configuration",
            )
        for item in records("origin_observations"):
            add(
                "high",
                f"Origin certificate correlation: {text(item.get('ip'))}",
                text(item.get("assessment"), "same-certificate"),
                "origin-correlation",
            )
    elif source == "cloud-audit":
        listings = records("public_listing")
        if not listings:
            listings = [item for item in records("targets") if item.get("classification") == "public_listing"]
        for item in listings:
            add(
                "critical",
                f"Public bucket listing: {text(item.get('bucket'), 'unknown bucket')}",
                f"{text(item.get('provider'), 'unknown provider')} / {text(item.get('host', item.get('url')))}",
                "public-cloud-bucket",
            )
    elif source == "web-audit":
        for item in records("security_posture"):
            add(
                str(item.get("severity", "info")),
                f"Web posture: {text(item.get('type'))}",
                text(item.get("url"), "unknown url"),
                "web-posture",
            )
        if data.get("waf_blocked"):
            add(
                "medium",
                "WAF throttling activated",
                "Repeated 403/429 responses triggered adaptive circuit breaker",
                "waf-throttling",
            )
        for script in records("js_analysis"):
            for secret in _mapping_list(script.get("secret_candidates")):
                add(
                    "high",
                    f"Possible secret in JavaScript: {text(secret.get('type'))}",
                    f"{text(script.get('url'), 'unknown url')} sha256={text(secret.get('sha256'))}",
                    "js-secret",
                )
    elif source == "waf-assessment":
        for item in records("assessments"):
            if item.get("severity") == "high":
                add(
                    "high",
                    f"Potential WAF detection gap: {text(item.get('probe'))}",
                    f"HTTP {text(item.get('status'), 'unknown')} — {text(item.get('assessment'))}",
                    "waf-detection-gap",
                )
    elif source == "waf-variants":
        for item in records("assessments"):
            if item.get("severity") == "high":
                add(
                    "high",
                    f"WAF normalization gap: {text(item.get('technique'))}",
                    f"{text(item.get('probe'))} returned HTTP {text(item.get('status'), 'unknown')}",
                    "waf-normalization-gap",
                )
    elif source == "network-assessment":
        comparison = data.get("comparison", {})
        if comparison.get("severity") == "high":
            add(
                "high",
                "Inconsistent anonymity-network enforcement",
                f"Direct HTTP {text(data.get('direct', {}).get('status'))}, "
                f"oniux HTTP {text(data.get('onion', {}).get('status'))} — {text(comparison.get('assessment'))}",
                "network-enforcement-gap",
            )
    elif source == "apt-simulation":
        for observation in records("observations"):
            metrics = observation.get("metrics", {})
            statuses = observation.get("statuses")
            responses_succeeded = (
                bool(statuses)
                and isinstance(statuses, list)
                and all(type(status) is int and 200 <= status < 300 for status in statuses)
            )
            if (
                observation.get("profile") == "periodic"
                and observation.get("blocked", 0) == 0
                and responses_succeeded
                and metrics.get("cv", 1) < 0.2
            ):
                add(
                    "medium",
                    "Periodic beacon pattern was not challenged",
                    f"CV={text(metrics.get('cv'))}, lag1={text(metrics.get('lag1'))}, p95={text(metrics.get('p95'))}",
                    "temporal-detection-gap",
                )
    elif source == "fuzzing":
        for item in records("directories"):
            add(
                str(item.get("severity", "info")),
                f"Discovered content: {text(item.get('url'), 'unknown url')}",
                f"HTTP {text(item.get('status'), 'unknown')} / {text(item.get('length'), 'unknown')} bytes",
                "sensitive-content",
            )
        for item in records("vhost"):
            add(
                "medium",
                f"Hidden VHost: {text(item.get('host'), 'unknown host')}",
                f"{text(item.get('ip'))} returned HTTP {text(item.get('status'), 'unknown')}",
                "hidden-vhost",
            )
    return candidates


def _more_urgent(first: str, second: str) -> str:
    """Return the more urgent of two severity names."""

    first_rank = _SEVERITY_RANK.get(first, len(SEVERITIES))
    second_rank = _SEVERITY_RANK.get(second, len(SEVERITIES))
    return first if first_rank <= second_rank else second


def _is_better(candidate: _Candidate, current: _Candidate) -> bool:
    """Return ``True`` when *candidate* should replace *current* in a group."""

    if candidate.category == "security-header" and current.category == "security-header":
        # Live HTTP observations are more actionable than scanner text, but the
        # most urgent severity of the group is retained.
        if candidate.source == "http" and current.source != "http":
            return True
        if current.source == "http" and candidate.source != "http":
            return False
    candidate_rank = _SEVERITY_RANK.get(candidate.severity, len(SEVERITIES))
    current_rank = _SEVERITY_RANK.get(current.severity, len(SEVERITIES))
    if candidate_rank != current_rank:
        return candidate_rank < current_rank
    candidate_source = _SOURCE_PRIORITY.get(candidate.source, len(_SOURCE_PRIORITY))
    current_source = _SOURCE_PRIORITY.get(current.source, len(_SOURCE_PRIORITY))
    if candidate_source != current_source:
        return candidate_source < current_source
    return len(candidate.evidence) > len(current.evidence)


def _merge(current: _Candidate, candidate: _Candidate) -> _Candidate:
    """Merge two equivalent candidates into a single finding."""

    if current.category == "security-header" and candidate.category == "security-header":
        severity = _more_urgent(current.severity, candidate.severity)
        if current.source == "http" or candidate.source == "http":
            source = "http"
            evidence = current.evidence if current.source == "http" else candidate.evidence
        else:
            source = current.source
            evidence = current.evidence
        return _Candidate(
            severity=severity,
            title=current.title,
            source=source,
            evidence=evidence,
            recommendation=_recommendation(current.category, severity),
            category=current.category,
            key=current.key,
        )
    return candidate if _is_better(candidate, current) else current


def collect_findings(
    results: list[dict[str, Any]],
    active: bool = False,
    limit: int | None = 12,
) -> list[dict[str, Any]]:
    """Collect prioritized findings from ScopeScan module results.

    Args:
        results: Dictionaries produced by ``ModuleResult.to_dict()``.
        active: Whether the scan ran with active checking enabled.  It only
            tunes the wording of validation advice; findings present in
            *results* are analyzed either way.
        limit: Maximum number of findings to return.  The highest priority
            findings are preserved.  ``0`` or a negative value returns no
            findings; ``None`` returns every finding.

    Returns:
        Deduplicated findings sorted by severity and then source/title.  Every
        finding contains exactly the keys ``severity``, ``title``, ``source``,
        ``evidence``, ``recommendation`` and ``category``.
    """

    candidates: list[_Candidate] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        if result.get("status") == "skipped":
            continue
        name = str(result.get("name") or "")
        data = result.get("data")
        if not isinstance(data, dict):
            continue
        if name in {"nuclei-http", "nuclei-https", "nuclei"}:
            candidates.extend(_nuclei_findings(name, data, active))
        elif name == "nikto":
            candidates.extend(_nikto_findings(data, active))
        elif name == "nmap":
            candidates.extend(_nmap_findings(data))
        elif name == "http":
            candidates.extend(_http_findings(data, active))
        elif name in {
            "dns-audit",
            "tls-audit",
            "cloud-audit",
            "web-audit",
            "waf-assessment",
            "waf-variants",
            "network-assessment",
            "apt-simulation",
            "fuzzing",
        }:
            candidates.extend(_universal_findings(name, data, active))

    grouped: dict[tuple[str, ...], _Candidate] = {}
    for candidate in candidates:
        current = grouped.get(candidate.key)
        if current is None:
            grouped[candidate.key] = candidate
        else:
            grouped[candidate.key] = _merge(current, candidate)

    ordered = sorted(
        grouped.values(),
        key=lambda candidate: (
            _SEVERITY_RANK.get(candidate.severity, len(SEVERITIES)),
            candidate.source,
            candidate.title,
        ),
    )
    if limit is not None and limit <= 0:
        return []
    ordered_dicts = [candidate.to_dict() for candidate in ordered]
    if limit is None:
        return ordered_dicts
    return ordered_dicts[:limit]


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Return the number of findings for every severity, including zeros."""

    counts: dict[str, int] = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity") or "").strip().lower()
        if severity in counts:
            counts[severity] += 1
    return counts


_ANSI_SEVERITY_COLORS: dict[str, str] = {
    "critical": "\x1b[1;31m",
    "high": "\x1b[31m",
    "medium": "\x1b[33m",
    "low": "\x1b[34m",
    "info": "\x1b[36m",
}
_ANSI_RESET = "\x1b[0m"


def sanitize_terminal_text(value: Any, max_length: int = 300) -> str:
    """Return *value* stripped of terminal escape sequences and control characters."""

    return _sanitize_text(value, max_length)


def _severity_badge(severity: str, use_color: bool) -> str:
    label = severity.upper()
    if not use_color:
        return label
    return f"{_ANSI_SEVERITY_COLORS.get(severity, _ANSI_SEVERITY_COLORS['info'])}{label}{_ANSI_RESET}"


def _spotlight_sort_key(finding: dict[str, Any]) -> tuple[int, int, str, str]:
    severity = str(finding.get("severity") or "info").strip().lower()
    category = str(finding.get("category") or "").strip().lower()
    is_header = 1 if category == "security-header" else 0
    return (
        _SEVERITY_RANK.get(severity, len(SEVERITIES)),
        is_header,
        str(finding.get("source") or ""),
        str(finding.get("title") or ""),
    )


def format_live_findings(
    findings: list[dict[str, Any]],
    use_color: bool = True,
    max_items: int = 3,
) -> list[str]:
    """Return compact real-time alert lines for the juiciest hits from a module."""

    valid = [item for item in findings if isinstance(item, dict)]
    if not valid:
        return []
    ordered = sorted(valid, key=_spotlight_sort_key)
    juicy = [
        item
        for item in ordered
        if str(item.get("severity") or "").lower() in {"critical", "high", "medium"}
        or str(item.get("category") or "").lower() != "security-header"
    ]
    lines: list[str] = []
    if juicy:
        for item in juicy[:max_items]:
            severity = _sanitize_text(item.get("severity"), 20).lower() or "info"
            title = _sanitize_text(item.get("title"), 160) or "Untitled finding"
            evidence = _sanitize_text(item.get("evidence"), 160)
            badge = _severity_badge(severity, use_color)
            lines.append(f"    >>> [{badge}] {title}")
            if evidence:
                lines.append(f"        {evidence}")
        remaining = len(valid) - min(len(juicy), max_items)
        if remaining > 0:
            lines.append(f"    >>> (+{remaining} more finding(s) from this module)")
        return lines

    counts = summarize_findings(valid)
    nonzero = ", ".join(f"{name}={counts[name]}" for name in SEVERITIES if counts[name])
    top_title = _sanitize_text(ordered[0].get("title"), 140) or "Untitled finding"
    lines.append(f"    >>> +{len(valid)} finding(s) ({nonzero}) — top: {top_title}")
    return lines


def format_top_findings_spotlight(
    findings: list[dict[str, Any]],
    use_color: bool = True,
    limit: int = 5,
) -> str:
    """Render the highest-impact findings with concrete remediation guidance."""

    valid = [item for item in findings if isinstance(item, dict)]
    if not valid:
        return "Top findings: none"
    ordered = sorted(valid, key=_spotlight_sort_key)
    shown = ordered[: max(1, limit)]
    counts = summarize_findings(valid)
    urgent = counts["critical"] + counts["high"] + counts["medium"]
    title_line = (
        f"Top {len(shown)} juiciest finding(s) ({urgent} critical/high/medium of {len(valid)} total):"
        if urgent
        else f"Top {len(shown)} finding(s) ({len(valid)} total; no critical/high/medium):"
    )
    lines = [title_line]
    for index, item in enumerate(shown, 1):
        severity = _sanitize_text(item.get("severity"), 20).lower() or "info"
        title = _sanitize_text(item.get("title"), 200) or "Untitled finding"
        source = _sanitize_text(item.get("source"), 60) or "unknown"
        evidence = _sanitize_text(item.get("evidence"), 320)
        recommendation = _sanitize_text(item.get("recommendation"), 320)
        badge = _severity_badge(severity, use_color)
        lines.append(f"  {index}. [{badge}] {title} [{source}]")
        if evidence:
            lines.append(f"     Evidence: {evidence}")
        if recommendation:
            lines.append(f"     Fix:      {recommendation}")
    return "\n".join(lines)


def format_terminal_findings(findings: list[dict[str, Any]], use_color: bool = True) -> str:
    """Render findings as a concise terminal block.

    The output contains one line per finding with the severity, title and
    source, followed by an indented evidence line.  Hostile control characters
    are removed so scanner output cannot inject terminal escape sequences.
    """

    if not findings:
        return "No prioritized findings"

    counts = summarize_findings(findings)
    breakdown = ", ".join(f"{severity}={counts[severity]}" for severity in SEVERITIES)
    header = f"Prioritized findings ({len(findings)}): {breakdown}"

    lines: list[str] = [header]
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = _sanitize_text(finding.get("severity"), 20).lower() or "info"
        title = _sanitize_text(finding.get("title"), 200) or "Untitled finding"
        source = _sanitize_text(finding.get("source"), 60) or "unknown"
        evidence = _sanitize_text(finding.get("evidence"), 600)
        label = _severity_badge(severity, use_color)
        lines.append(f"  {label}  {title}  [{source}]")
        if evidence:
            lines.append(f"      {evidence}")
    return "\n".join(lines)
