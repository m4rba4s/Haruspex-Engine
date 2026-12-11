from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .confidence import assess_findings
from .detection_studio import build_detection_pack, validate_detection_pack, write_detection_pack
from .evidence_graph import build_evidence_graph
from .report import _write_private_atomic


def generate_analysis(
    target: str,
    findings: list[dict[str, Any]],
    discoveries: list[dict[str, Any]],
    output_dir: Path,
    *,
    team: str = "purple",
) -> dict[str, Any]:
    detection_pack: dict[str, Any] | None = None
    detection_paths: dict[str, Path] = {}
    if team in {"blue", "purple"}:
        detection_pack = build_detection_pack(findings, discoveries)
        validate_detection_pack(detection_pack)
        detection_paths = write_detection_pack(detection_pack, output_dir / "detection")
    graph = build_evidence_graph(target, findings, discoveries)
    graph_json = output_dir / "evidence_graph.json"
    graph_mermaid = output_dir / "evidence_graph.mmd"
    graph_dot = output_dir / "evidence_graph.dot"
    _write_private_atomic(graph_json, json.dumps(graph, ensure_ascii=False, indent=2) + "\n")
    _write_private_atomic(graph_mermaid, str(graph.get("mermaid", "")))
    _write_private_atomic(graph_dot, str(graph.get("dot", "")))
    confidence = assess_findings(findings)
    return {
        "detection_manifest": detection_pack["manifest"] if detection_pack else None,
        "detection_files": {name: str(path.relative_to(output_dir)) for name, path in detection_paths.items()},
        "evidence_graph": graph,
        "evidence_graph_files": {
            "json": graph_json.name,
            "mermaid": graph_mermaid.name,
            "dot": graph_dot.name,
        },
        "confidence": {key: assessment.to_dict() for key, assessment in confidence.items()},
    }
