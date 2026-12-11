"""Evidence graph construction for ScopeScan.

The graph links an in-scope target to relevant discoveries and report findings.
It is intentionally conservative: host-bearing discoveries are admitted only
when they are the target or a subdomain of the target domain, while other
discovery kinds must carry an explicit ``in_scope`` flag when their scope
cannot be inferred.

The output contains structured nodes and edges, a deterministic breadth-first
search path to a critical/high finding, Mermaid source, and Graphviz DOT
source.  Labels are escaped before rendering so assessment content cannot
inject graph syntax.
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

__all__ = ["build_evidence_graph"]


_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(_SEVERITY_ORDER)}
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WHITESPACE_RE = re.compile(r"\s+")
_URL_RE = re.compile(r"https?://([^/\s:?#]+)", re.IGNORECASE)
_CLOUD_PROVIDER_SUFFIXES: tuple[str, ...] = (
    ".amazonaws.com",
    ".googleapis.com",
    ".windows.net",
    ".digitaloceanspaces.com",
    ".r2.dev",
    ".r2.cloudflarestorage.com",
)

_KNOWN_DISCOVERY_KINDS: frozenset[str] = frozenset(
    {
        "domain",
        "ip",
        "origin-candidate",
        "url",
        "bucket",
        "api-route",
        "wordlist-entry",
        "waf-signal",
    }
)

_DEFAULT_CONFIDENCE: dict[str, float] = {
    "domain": 0.90,
    "ip": 0.80,
    "origin-candidate": 0.60,
    "url": 0.90,
    "bucket": 0.80,
    "api-route": 0.75,
    "wordlist-entry": 0.60,
    "waf-signal": 0.70,
    "finding": 0.50,
}


@dataclass(frozen=True, slots=True)
class _ScopeContext:
    """Scope facts inferred from the target supplied by the caller."""

    kind: str
    host: str
    valid: bool


def _clean_text(value: Any, limit: int = 500) -> str:
    """Return a bounded, single-line text representation."""

    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = _CONTROL_RE.sub(" ", text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if len(text) > limit:
        text = text[: max(1, limit - 3)].rstrip() + "..."
    return text


def _normalized_kind(value: Any) -> str:
    """Normalize a discovery kind for comparisons."""

    return _clean_text(value, 80).strip().lower().replace("_", "-")


def _normalized_severity(value: Any) -> str:
    """Return a canonical ScopeScan severity."""

    severity = _clean_text(value, 40).strip().lower()
    if severity == "informational":
        return "info"
    return severity if severity in _SEVERITY_RANK else "info"


def _scope_context(target: Any) -> _ScopeContext:
    """Infer the permitted scope from *target*."""

    raw = _clean_text(target, 2048)
    if not raw:
        return _ScopeContext("unknown", "", False)

    host = raw
    if "://" in raw:
        parsed = urlsplit(raw)
        host = parsed.hostname or ""
    elif raw.startswith("//"):
        parsed = urlsplit(f"http:{raw}")
        host = parsed.hostname or ""
    host = host.strip().rstrip(".").lower()
    if host.startswith("*."):
        host = host[2:]
    elif host.startswith("."):
        host = host[1:]

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host and " " not in host and "/" not in host and "@" not in host:
            return _ScopeContext("domain", host, True)
        return _ScopeContext("unknown", "", False)
    return _ScopeContext("ip", address.compressed, True)


def _host_from_url(value: str) -> str:
    """Return a normalized hostname from an absolute HTTP(S) URL."""

    try:
        parsed = urlsplit(value)
    except ValueError:
        return ""
    if parsed.scheme.lower() not in {"http", "https"}:
        return ""
    try:
        host = parsed.hostname
    except ValueError:
        return ""
    return host.rstrip(".").lower() if host else ""


def _host_is_allowed(host: str, scope: _ScopeContext) -> bool:
    """Return whether *host* belongs to the inferred scope."""

    if not scope.valid or not host:
        return False
    if scope.kind == "ip":
        try:
            return ipaddress.ip_address(host) == ipaddress.ip_address(scope.host)
        except ValueError:
            return False
    return host == scope.host or host.endswith(f".{scope.host}")


def _metadata_flag(metadata: Mapping[str, Any], name: str) -> bool | None:
    """Read a tri-state boolean metadata flag."""

    value = metadata.get(name)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1"}:
            return True
        if lowered in {"false", "no", "0"}:
            return False
    return None


def _discovery_allowed(
    kind: str,
    value: str,
    metadata: Mapping[str, Any],
    scope: _ScopeContext,
) -> bool:
    """Apply conservative scope checks to a discovery."""

    if kind not in _KNOWN_DISCOVERY_KINDS:
        return False
    explicit_in_scope = _metadata_flag(metadata, "in_scope")
    explicit_out_of_scope = _metadata_flag(metadata, "out_of_scope")
    if explicit_out_of_scope is True or explicit_in_scope is False:
        return False

    if kind in {"domain", "url"}:
        host = value.lower() if kind == "domain" else _host_from_url(value)
        if not _host_is_allowed(host, scope):
            return False
        return True

    if kind in {"ip", "origin-candidate"}:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if scope.kind == "ip":
            return address == ipaddress.ip_address(scope.host)
        # A domain target alone cannot prove that an arbitrary IP is in scope.
        # Require an explicit decision from the scope-enforcing discovery layer.
        return explicit_in_scope is True

    if kind == "bucket":
        metadata_host = _clean_text(metadata.get("domain") or metadata.get("host"), 253).lower()
        if metadata_host and not _host_is_allowed(metadata_host, scope):
            return False
        return True

    if kind == "api-route":
        metadata_url = _clean_text(metadata.get("url"), 2048)
        metadata_host = _clean_text(metadata.get("host"), 253).lower()
        if metadata_url:
            host = _host_from_url(metadata_url)
            if host and not _host_is_allowed(host, scope):
                return False
        if metadata_host and not _host_is_allowed(metadata_host, scope):
            return False
        return True

    # Wordlist and WAF-signal records are observations derived from the
    # already-scoped target rather than independently contacted destinations.
    return True


def _json_safe(value: Any, depth: int = 0) -> Any:
    """Convert metadata into bounded JSON-compatible values."""

    if depth >= 6:
        return _clean_text(value, 200)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {_clean_text(key, 120): _json_safe(item, depth + 1) for key, item in list(value.items())[:100]}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = sorted(value, key=lambda item: str(item)) if isinstance(value, (set, frozenset)) else value
        return [_json_safe(item, depth + 1) for item in list(items)[:100]]
    return _clean_text(value, 500)


def _explicit_confidence(metadata: Mapping[str, Any]) -> float | None:
    """Return a validated confidence value from metadata, if present."""

    value = metadata.get("confidence")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    confidence = float(value)
    if confidence > 1.0 and confidence <= 100.0:
        confidence /= 100.0
    if not 0.0 <= confidence <= 1.0:
        return None
    return confidence


def _canonical_discovery_value(kind: str, value: str) -> str:
    """Return the deduplication key for a discovery value."""

    normalized = value.strip()
    if kind == "domain":
        return normalized.rstrip(".").lower()
    if kind == "url":
        host = _host_from_url(normalized)
        if host:
            return normalized.lower() if normalized.lower().startswith(("http://", "https://")) else normalized
    if kind == "bucket":
        return normalized.lower()
    return normalized


def _stable_id(prefix: str, *parts: str) -> str:
    """Return a short deterministic identifier that is safe in graph syntax."""

    digest = hashlib.sha256("\0".join(parts).encode("utf-8", errors="replace")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _finding_scope_allowed(finding: Mapping[str, Any], scope: _ScopeContext) -> bool:
    """Reject findings that explicitly point at an out-of-scope HTTP host."""

    if not scope.valid:
        return True
    category = _clean_text(finding.get("category"), 120).lower()
    if "public" in category and "bucket" in category:
        # Public object stores are third-party services by definition.  Their
        # provider hostname must not be mistaken for an out-of-scope target.
        return True
    text = " ".join((_clean_text(finding.get("title"), 500), _clean_text(finding.get("evidence"), 1000)))
    for host in _URL_RE.findall(text):
        normalized = host.rstrip(".").lower()
        if _host_is_allowed(normalized, scope):
            continue
        if any(normalized.endswith(suffix) for suffix in _CLOUD_PROVIDER_SUFFIXES):
            continue
        return False
    return True


def _finding_matches_discovery(
    finding: Mapping[str, Any],
    discovery_kind: str,
    discovery_value: str,
    metadata: Mapping[str, Any],
) -> bool:
    """Return whether a finding contains a concrete discovery indicator."""

    text = " ".join(
        (
            _clean_text(finding.get("title"), 1000),
            _clean_text(finding.get("evidence"), 2000),
        )
    ).casefold()
    if not text:
        return False

    candidates: list[str] = []
    if discovery_kind == "url":
        candidates.extend((discovery_value, _host_from_url(discovery_value)))
    elif discovery_kind == "domain":
        candidates.append(discovery_value)
    else:
        candidates.append(discovery_value)
    for key in ("url", "host", "domain", "target", "path"):
        metadata_value = _clean_text(metadata.get(key), 2048)
        if metadata_value:
            candidates.append(metadata_value)
    for candidate in candidates:
        normalized = candidate.strip().casefold()
        if len(normalized) >= 3 and normalized in text:
            return True
    return False


def _finding_node_value(finding: Mapping[str, Any]) -> str:
    """Return the de-duplication value used for a finding node."""

    return _clean_text(finding.get("title"), 240) or "Untitled finding"


def _build_discovery_nodes(
    discoveries: Sequence[Mapping[str, Any]],
    scope: _ScopeContext,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Build de-duplicated, in-scope discovery nodes."""

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    order: list[tuple[str, str]] = []
    for discovery in discoveries:
        if not isinstance(discovery, Mapping):
            continue
        kind = _normalized_kind(discovery.get("kind"))
        value = _clean_text(discovery.get("value"), 4096)
        metadata_raw = discovery.get("metadata")
        metadata: dict[str, Any] = dict(metadata_raw) if isinstance(metadata_raw, Mapping) else {}
        if not kind or not value:
            continue
        if not _discovery_allowed(kind, value, metadata, scope):
            continue
        key = (kind, _canonical_discovery_value(kind, value))
        source = _clean_text(discovery.get("source"), 120) or "unknown"
        explicit_confidence = _explicit_confidence(metadata)
        confidence = explicit_confidence if explicit_confidence is not None else _DEFAULT_CONFIDENCE.get(kind, 0.5)
        if key not in merged:
            merged[key] = {
                "kind": kind,
                "value": value,
                "sources": {source},
                "confidence": confidence,
                "metadata": dict(metadata),
            }
            order.append(key)
            continue
        merged_node = merged[key]
        merged_node["sources"].add(source)
        merged_node["confidence"] = max(float(merged_node["confidence"]), confidence)
        for metadata_key, metadata_value in metadata.items():
            if metadata_key not in merged_node["metadata"] or merged_node["metadata"][metadata_key] in {None, ""}:
                merged_node["metadata"][metadata_key] = metadata_value

    nodes: list[dict[str, Any]] = []
    records: dict[str, dict[str, Any]] = {}
    for key in order:
        record = merged[key]
        kind, canonical_value = key
        node_id = _stable_id("d", kind, canonical_value)
        sources = sorted(record["sources"])
        confidence = round(float(record["confidence"]), 3)
        metadata = _json_safe(record["metadata"])
        if not isinstance(metadata, dict):
            metadata = {}
        metadata["sources"] = sources
        metadata["confidence"] = confidence
        node: dict[str, Any] = {
            "id": node_id,
            "kind": kind,
            "value": record["value"],
            "label": f"{kind}: {record['value']}",
            "source": sources[0],
            "sources": sources,
            "confidence": confidence,
            "metadata": metadata,
        }
        nodes.append(node)
        records[node_id] = record
    return nodes, records


def _build_finding_nodes(findings: Sequence[Mapping[str, Any]], scope: _ScopeContext) -> list[dict[str, Any]]:
    """Build de-duplicated finding nodes in deterministic severity order."""

    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for finding in findings:
        if not isinstance(finding, Mapping) or not _finding_scope_allowed(finding, scope):
            continue
        value = _finding_node_value(finding)
        severity = _normalized_severity(finding.get("severity"))
        source = _clean_text(finding.get("source"), 120) or "unknown"
        category = _clean_text(finding.get("category"), 120) or "uncategorized"
        if value not in grouped:
            confidence = max(0.35, 1.0 - (_SEVERITY_RANK[severity] * 0.15))
            grouped[value] = {
                "value": value,
                "severity": severity,
                "sources": {source},
                "confidence": confidence,
                "category": category,
                "evidence": [_clean_text(finding.get("evidence"), 2000)],
                "recommendation": _clean_text(finding.get("recommendation"), 2000),
            }
            order.append(value)
            continue
        record = grouped[value]
        if _SEVERITY_RANK[severity] < _SEVERITY_RANK[record["severity"]]:
            record["severity"] = severity
        record["sources"].add(source)
        record["confidence"] = max(float(record["confidence"]), max(0.35, 1.0 - (_SEVERITY_RANK[severity] * 0.15)))
        evidence = _clean_text(finding.get("evidence"), 2000)
        if evidence and evidence not in record["evidence"]:
            record["evidence"].append(evidence)

    nodes: list[dict[str, Any]] = []
    for value in order:
        record = grouped[value]
        severity = record["severity"]
        sources = sorted(record["sources"])
        confidence = round(float(record["confidence"]), 3)
        node_id = _stable_id("f", record["category"], value)
        metadata = {
            "severity": severity,
            "category": record["category"],
            "evidence": list(record["evidence"]),
            "recommendation": record["recommendation"],
            "sources": sources,
            "confidence": confidence,
        }
        nodes.append(
            {
                "id": node_id,
                "kind": "finding",
                "value": value,
                "label": f"{severity}: {value}",
                "severity": severity,
                "category": record["category"],
                "source": sources[0],
                "sources": sources,
                "confidence": confidence,
                "metadata": metadata,
            }
        )
    nodes.sort(key=lambda node: (_SEVERITY_RANK.get(node["severity"], 99), node["id"]))
    return nodes


def _edge(source: str, target: str, relation: str) -> dict[str, str]:
    """Return a structured graph edge."""

    return {"source": source, "target": target, "relation": relation}


def _build_edges(
    target_id: str,
    discovery_nodes: Sequence[dict[str, Any]],
    discovery_records: Mapping[str, dict[str, Any]],
    finding_nodes: Sequence[dict[str, Any]],
    findings: Sequence[Mapping[str, Any]],
) -> list[dict[str, str]]:
    """Build target, discovery, and finding edges without duplicates."""

    edges: dict[tuple[str, str, str], dict[str, str]] = {}
    for node in discovery_nodes:
        edges[(target_id, node["id"], "discovered")] = _edge(target_id, node["id"], "discovered")

    for finding_node in finding_nodes:
        matched_discovery = False
        for discovery_node in discovery_nodes:
            record = discovery_records[discovery_node["id"]]
            candidates = [finding for finding in findings if _finding_node_value(finding) == finding_node["value"]]
            if any(
                _finding_matches_discovery(
                    finding,
                    record["kind"],
                    record["value"],
                    record["metadata"],
                )
                for finding in candidates
            ):
                matched_discovery = True
                key = (discovery_node["id"], finding_node["id"], "enables")
                edges[key] = _edge(*key)
        if not matched_discovery:
            key = (target_id, finding_node["id"], "affects")
            edges[key] = _edge(*key)
    return [edges[key] for key in sorted(edges)]


def _bfs_path(
    adjacency: Mapping[str, Sequence[str]],
    start: str,
    goal: str,
) -> list[str]:
    """Return the deterministic shortest path from *start* to *goal*."""

    if start == goal:
        return [start]
    queue: deque[str] = deque([start])
    parents: dict[str, str | None] = {start: None}
    while queue:
        current = queue.popleft()
        for neighbor in adjacency.get(current, ()):
            if neighbor in parents:
                continue
            parents[neighbor] = current
            if neighbor == goal:
                path = [goal]
                cursor: str | None = current
                while cursor is not None:
                    path.append(cursor)
                    cursor = parents[cursor]
                path.reverse()
                return path
            queue.append(neighbor)
    return []


def _mermaid_escape(value: Any) -> str:
    """Escape text embedded in a quoted Mermaid node label."""

    text = _clean_text(value, 1000)
    text = html.escape(text, quote=True)
    text = text.replace("\\", "&#92;")
    text = text.replace("`", "&#96;").replace("|", "&#124;").replace(";", "&#59;")
    text = text.replace("[", "&#91;").replace("]", "&#93;").replace("{", "&#123;").replace("}", "&#125;")
    return text


def _dot_quote(value: Any) -> str:
    """Return a safely quoted Graphviz string."""

    return json.dumps(_clean_text(value, 1000), ensure_ascii=False)


def _dot_label(value: Any) -> str:
    """Return text suitable for a Graphviz quoted label."""

    return html.escape(_clean_text(value, 1000), quote=True)


def _render_mermaid(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    critical_path: Sequence[str],
) -> str:
    """Render Mermaid flowchart source with escaped labels."""

    lines = ["flowchart LR"]
    critical_ids = set(critical_path)
    for node in nodes:
        label = _mermaid_escape(node.get("label", node.get("value", "")))
        lines.append(f'    {node["id"]}["{label}"]')
    for edge in edges:
        lines.append(f'    {edge["source"]} -->|"{edge["relation"]}"| {edge["target"]}')
    if nodes:
        lines.extend(
            (
                "    classDef target fill:#e8f1ff,stroke:#336699,color:#102a43",
                "    classDef discovery fill:#eef7ee,stroke:#43853d,color:#173b17",
                "    classDef finding fill:#fff4e5,stroke:#b36b00,color:#4a2b00",
                "    classDef critical stroke:#cc0000,stroke-width:3px",
            )
        )
        for node in nodes:
            class_name = (
                "target"
                if node.get("kind") == "target"
                else ("discovery" if node.get("kind") != "finding" else "finding")
            )
            lines.append(f"    class {node['id']} {class_name};")
        for node_id in sorted(critical_ids):
            lines.append(f"    class {node_id} critical;")
    else:
        lines.append("    %% No in-scope evidence nodes")
    return "\n".join(lines) + "\n"


def _render_dot(
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
) -> str:
    """Render Graphviz DOT source with escaped labels."""

    lines = [
        "digraph ScopeScanEvidence {",
        '    graph [rankdir="LR", label="ScopeScan Evidence Graph"];',
        '    node [shape="box"];',
    ]
    for node in nodes:
        label = _dot_label(node.get("label", node.get("value", "")))
        lines.append(f'    "{node["id"]}" [label={_dot_quote(label)}];')
    for edge in edges:
        lines.append(f'    "{edge["source"]}" -> "{edge["target"]}" [label="{edge["relation"]}"];')
    lines.append("}")
    return "\n".join(lines) + "\n"


def build_evidence_graph(
    target: str,
    findings: Sequence[Mapping[str, Any]],
    discoveries: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Build a scoped evidence graph for *target*.

    Args:
        target: The assessed domain, IP address, or URL.  Domain scope includes
            the target and its subdomains.
        findings: Report finding dictionaries.
        discoveries: Discovery dictionaries.

    Returns:
        A dictionary with ``nodes``, ``edges``, and ``critical_path`` plus
        Mermaid, Graphviz DOT, and attack-path representations.
    """

    clean_findings = [finding for finding in findings if isinstance(finding, Mapping)]
    clean_discoveries = [discovery for discovery in discoveries if isinstance(discovery, Mapping)]
    scope = _scope_context(target)
    target_value = _clean_text(target, 2048)

    nodes: list[dict[str, Any]] = []
    if target_value:
        nodes.append(
            {
                "id": "target",
                "kind": "target",
                "value": target_value,
                "label": f"Target: {target_value}",
                "source": "scope",
                "sources": ["scope"],
                "confidence": 1.0,
                "metadata": {"in_scope": True, "source": "scope", "confidence": 1.0},
            }
        )

    discovery_nodes, discovery_records = _build_discovery_nodes(clean_discoveries, scope)
    finding_nodes = _build_finding_nodes(clean_findings, scope)
    nodes.extend(discovery_nodes)
    nodes.extend(finding_nodes)

    edges = (
        _build_edges(
            "target",
            discovery_nodes,
            discovery_records,
            finding_nodes,
            clean_findings,
        )
        if target_value
        else []
    )

    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        adjacency.setdefault(edge["source"], []).append(edge["target"])
    for neighbors in adjacency.values():
        neighbors.sort()

    critical_findings = [node for node in finding_nodes if node.get("severity") in {"critical", "high"}]
    critical_findings.sort(key=lambda node: (_SEVERITY_RANK[node["severity"]], node["id"]))
    candidate_paths: list[tuple[int, int, str, list[str]]] = []
    for finding in critical_findings:
        path = _bfs_path(adjacency, "target", finding["id"])
        if path:
            candidate_paths.append(
                (
                    _SEVERITY_RANK[finding["severity"]],
                    len(path),
                    finding["id"],
                    path,
                )
            )
    critical_path = min(candidate_paths, key=lambda item: (item[0], item[1], item[2]))[3] if candidate_paths else []

    critical_path_detail: dict[str, Any] = {}
    if critical_path:
        node_by_id = {node["id"]: node for node in nodes}
        path_nodes = [node_by_id[node_id] for node_id in critical_path if node_id in node_by_id]
        final_node = path_nodes[-1] if path_nodes else {}
        critical_path_detail = {
            "finding_id": final_node.get("id"),
            "finding_title": final_node.get("value"),
            "severity": final_node.get("severity"),
            "node_ids": list(critical_path),
            "steps": path_nodes,
            "length": len(critical_path),
        }

    return {
        "target": target_value,
        "scope": {
            "kind": scope.kind,
            "host": scope.host,
            "domain_rule": "target and subdomains" if scope.kind == "domain" else "exact target",
        },
        "nodes": nodes,
        "edges": edges,
        "critical_path": list(critical_path),
        "critical_path_detail": critical_path_detail,
        "attack_path": list(critical_path),
        "critical_high_paths": {
            finding["id"]: path
            for finding, path in (
                (finding, _bfs_path(adjacency, "target", finding["id"])) for finding in critical_findings
            )
            if path
        },
        "mermaid": _render_mermaid(nodes, edges, critical_path),
        "dot": _render_dot(nodes, edges),
    }
