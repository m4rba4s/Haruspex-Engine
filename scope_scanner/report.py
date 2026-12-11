"""Report generation for the scope-limited scanner.

This module turns the in-memory scan report into two artefacts:

* ``report.json`` -- a machine readable, pretty printed JSON document.
* ``report.html`` -- a self-contained, responsive HTML page (inline CSS only,
  no external resources such as fonts, scripts or stylesheets).

Only the Python standard library is used.  Every value that can originate from
the scanned target is treated as untrusted: it is escaped with
:func:`html.escape` before it is embedded into the HTML document, and it is
passed through a JSON encoder that degrades gracefully for values that are not
natively JSON serialisable (for example :class:`pathlib.Path`).
"""

from __future__ import annotations

import html
import json
import os
import re
import secrets
import shlex
from collections.abc import Mapping, Sequence
from datetime import date, datetime, time
from pathlib import Path, PurePath
from typing import Any
from urllib.parse import quote

__all__ = ["render_html", "write_reports"]

#: Statuses that receive a dedicated badge style.
KNOWN_STATUSES: tuple[str, ...] = ("success", "error", "timeout", "skipped", "running")

#: Preferred rendering order for the metadata block.
_METADATA_ORDER: tuple[str, ...] = (
    "tool",
    "version",
    "target",
    "started_at",
    "finished_at",
    "duration_seconds",
    "profile",
    "transport",
    "scope_file",
)

#: Placeholder used whenever a value is not available.
_EMPTY = "—"
_REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = {
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "cookie",
    "set-cookie",
    "api_key",
    "apikey",
    "api-key",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "client-secret",
    "token",
    "access_token",
    "refresh_token",
}
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"\bnvapi-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
)


def _redact(value: Any, key: str | None = None) -> Any:
    if key and key.lower() in _SENSITIVE_KEYS:
        return _REDACTED
    if isinstance(value, Mapping):
        return {item_key: _redact(item_value, _text(item_key)) for item_key, item_value in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact(item) for item in value)
    if isinstance(value, set):
        return {_redact(item) for item in value}
    if isinstance(value, str):
        redacted = value
        for pattern in _SECRET_PATTERNS:
            redacted = pattern.sub(lambda match: (match.group(1) if match.lastindex else "") + _REDACTED, redacted)
        return redacted
    return value


_CSS = """
:root {
  --bg: #f4f6fa;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --border: #dde3ec;
  --text: #16202c;
  --muted: #5d6c7d;
  --accent: #1f5fa9;
  --accent-dark: #12395f;
  --success-bg: #e5f6eb; --success-fg: #14663a; --success-br: #a3d9b9;
  --error-bg: #fdeaea; --error-fg: #a32020; --error-br: #f2b3b3;
  --timeout-bg: #fff2df; --timeout-fg: #8a5200; --timeout-br: #efc489;
  --skipped-bg: #edf1f6; --skipped-fg: #495867; --skipped-br: #ccd4df;
  --running-bg: #e7effd; --running-fg: #1a4f9c; --running-br: #a8c5f1;
  --unknown-bg: #f0eafb; --unknown-fg: #4b3486; --unknown-br: #cdbdeb;
}

* { box-sizing: border-box; }

html { -webkit-text-size-adjust: 100%; }

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
    "Helvetica Neue", Arial, "Noto Sans", sans-serif;
  font-size: 15px;
  line-height: 1.55;
}

.page { max-width: 1100px; margin: 0 auto; padding: 24px 20px 56px; }

.masthead {
  background: linear-gradient(135deg, var(--accent-dark), var(--accent));
  color: #ffffff;
  border-radius: 14px;
  padding: 28px;
  box-shadow: 0 10px 26px rgba(16, 42, 67, 0.20);
}

.eyebrow {
  margin: 0 0 6px;
  font-size: 12px;
  letter-spacing: 0.14em;
  text-transform: uppercase;
  opacity: 0.82;
}

.masthead h1 { margin: 0; font-size: 26px; line-height: 1.25; word-break: break-word; }

.masthead .target {
  margin: 8px 0 0;
  font-size: 17px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  word-break: break-all;
}

.masthead-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-top: 18px;
  padding-top: 16px;
  border-top: 1px solid rgba(255, 255, 255, 0.22);
}

.masthead-meta .meta-item { font-size: 13px; opacity: 0.92; }
.masthead-meta .meta-item strong { font-weight: 600; }

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px 22px;
  margin-top: 20px;
  box-shadow: 0 1px 2px rgba(16, 42, 67, 0.05);
}

.card > h2 {
  margin: 0 0 14px;
  font-size: 17px;
  letter-spacing: 0.01em;
}

.kv {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
  gap: 12px 20px;
  margin: 0;
}

.kv-item { min-width: 0; }

.kv-item dt {
  margin: 0;
  font-size: 12px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
}

.kv-item dd {
  margin: 3px 0 0;
  word-break: break-word;
  overflow-wrap: anywhere;
}

.metrics {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 12px;
}

.metric {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
  background: var(--surface-alt);
}

.metric-label {
  display: block;
  font-size: 12px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--muted);
}

.metric-value {
  display: block;
  margin-top: 2px;
  font-size: 24px;
  font-weight: 600;
  font-variant-numeric: tabular-nums;
}

.badge {
  display: inline-block;
  padding: 3px 10px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  border: 1px solid transparent;
  white-space: nowrap;
}

.badge-success { background: var(--success-bg); color: var(--success-fg); border-color: var(--success-br); }
.badge-error { background: var(--error-bg); color: var(--error-fg); border-color: var(--error-br); }
.badge-timeout { background: var(--timeout-bg); color: var(--timeout-fg); border-color: var(--timeout-br); }
.badge-skipped { background: var(--skipped-bg); color: var(--skipped-fg); border-color: var(--skipped-br); }
.badge-running { background: var(--running-bg); color: var(--running-fg); border-color: var(--running-br); }
.badge-unknown { background: var(--unknown-bg); color: var(--unknown-fg); border-color: var(--unknown-br); }
.badge-critical { background: #5f1118; color: #ffffff; border-color: #8f202c; }
.badge-high { background: #fde2e1; color: #a31521; border-color: #f19a9e; }
.badge-medium { background: #fff1cc; color: #855d00; border-color: #e7c55c; }
.badge-low { background: #e5efff; color: #2059a6; border-color: #a9c5ef; }
.badge-info { background: #e2f5f6; color: #17656b; border-color: #a0d5da; }

.findings { display: grid; gap: 10px; }
.finding {
  border-left: 4px solid var(--border);
  background: var(--surface-alt);
  border-radius: 8px;
  padding: 12px 14px;
}
.finding-critical { border-left-color: #8f202c; }
.finding-high { border-left-color: #d94a54; }
.finding-medium { border-left-color: #d5a721; }
.finding-low { border-left-color: #4d83c5; }
.finding-info { border-left-color: #45a5ad; }
.finding h3 { display: inline; font-size: 15px; margin-left: 8px; overflow-wrap: anywhere; }
.finding-source { color: var(--muted); font-size: 12px; margin-left: 8px; }
.finding p { margin: 6px 0 0; overflow-wrap: anywhere; }
.finding-recommendation { color: var(--muted); }
.finding-confidence { color: var(--accent); font-size: 12px; font-weight: 600; }

.modules { display: grid; gap: 16px; }

.module {
  border: 1px solid var(--border);
  border-left: 4px solid var(--skipped-br);
  border-radius: 10px;
  background: var(--surface);
  padding: 16px 18px;
}

.module-status-success { border-left-color: var(--success-br); }
.module-status-error { border-left-color: var(--error-br); }
.module-status-timeout { border-left-color: var(--timeout-br); }
.module-status-skipped { border-left-color: var(--skipped-br); }
.module-status-running { border-left-color: var(--running-br); }
.module-status-unknown { border-left-color: var(--unknown-br); }

.module-head {
  display: flex;
  flex-wrap: wrap;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.module-name {
  margin: 0;
  font-size: 16px;
  word-break: break-word;
  overflow-wrap: anywhere;
}

.module-meta {
  margin: 4px 0 0;
  font-size: 13px;
  color: var(--muted);
}

.module-meta span + span::before { content: " · "; }

.block { margin-top: 14px; }

.block > h4 {
  margin: 0 0 6px;
  font-size: 12px;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--muted);
}

pre {
  margin: 0;
  padding: 11px 13px;
  background: #101722;
  color: #e7edf5;
  border-radius: 8px;
  overflow-x: auto;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  font-size: 13px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}

pre code { font-family: inherit; }

.error-text {
  margin: 0;
  padding: 11px 13px;
  border-radius: 8px;
  background: var(--error-bg);
  color: var(--error-fg);
  border: 1px solid var(--error-br);
  white-space: pre-wrap;
  word-break: break-word;
}

.file-links { margin: 0; display: flex; flex-wrap: wrap; gap: 10px; }

.file-link {
  display: inline-block;
  padding: 5px 11px;
  border-radius: 7px;
  border: 1px solid var(--border);
  background: var(--surface-alt);
  color: var(--accent);
  text-decoration: none;
  font-size: 13px;
  font-weight: 500;
}

.file-link:hover { border-color: var(--accent); background: #eef4fc; }

.file-link-disabled { color: var(--muted); }

.file-list { margin: 0; padding-left: 20px; }
.file-list li { margin: 3px 0; word-break: break-all; }

.summary-text { margin: 0; }

.muted { color: var(--muted); }

.empty {
  margin: 0;
  color: var(--muted);
  font-style: italic;
}

details.data-block summary {
  cursor: pointer;
  font-size: 12px;
  letter-spacing: 0.07em;
  text-transform: uppercase;
  color: var(--muted);
}

details.data-block summary:hover { color: var(--accent); }

details.data-block pre { margin-top: 8px; }

footer {
  margin-top: 26px;
  color: var(--muted);
  font-size: 12px;
  text-align: center;
}

@media (max-width: 640px) {
  .page { padding: 14px 12px 40px; }
  .masthead { padding: 20px; border-radius: 11px; }
  .masthead h1 { font-size: 21px; }
  .card { padding: 16px 14px; }
  .module { padding: 14px; }
}

@media print {
  body { background: #ffffff; }
  .page { max-width: none; padding: 0; }
  .masthead { box-shadow: none; color: #000000; background: #ffffff; border: 2px solid #000000; }
  .masthead-meta { border-top-color: #999999; }
  .card { box-shadow: none; break-inside: avoid; }
}
"""


def _json_default(value: Any) -> Any:
    """Return a JSON friendly representation for otherwise unsupported values.

    ``Path`` objects (the most common offender in this project) become plain
    strings, which keeps the JSON document portable across platforms.
    """

    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=lambda item: repr(item))
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _text(value: Any) -> str:
    """Convert ``value`` into a display string without ever raising."""

    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, PurePath):
        return str(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _escape(value: Any) -> str:
    """Escape any value for safe inclusion in HTML text or attributes."""

    return html.escape(_text(value), quote=True)


def _duration(value: Any) -> str:
    """Format a duration value for display."""

    if value is None or value == "":
        return _EMPTY
    if isinstance(value, bool):
        return _text(value)
    if isinstance(value, (int, float)):
        return f"{value:.2f} s"
    return _text(value)


def _status_class(status: Any) -> str:
    """Return the CSS modifier for a status value."""

    normalized = _text(status).strip().lower()
    if normalized in KNOWN_STATUSES:
        return normalized
    return "unknown"


def _badge(status: Any) -> str:
    """Render a status badge."""

    label = _text(status).strip() or "unknown"
    return f'<span class="badge badge-{_status_class(status)}">{_escape(label)}</span>'


def _safe_link_target(value: Any) -> str | None:
    """Return a safe relative URL for a local file reference.

    Absolute paths, parent-directory traversal and URL schemes are rejected so
    that a malicious report cannot turn a link into a local-file disclosure or
    a ``javascript:`` execution vector.
    """

    raw = _text(value).strip()
    if not raw:
        return None

    normalized = raw.replace("\\", "/")
    if normalized.startswith("/"):
        return None

    parts: list[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)

    if not parts:
        return None

    # ``quote`` also escapes ':' so a part can never be interpreted as a URL
    # scheme by the browser.
    return "/".join(quote(part, safe="") for part in parts)


def _file_link(label: str, value: Any) -> str:
    """Render a link to a raw output file, or plain text when unsafe."""

    target = _safe_link_target(value)
    name = _text(value)
    if target is None:
        return f'<span class="file-link file-link-disabled">{_escape(label)} ({_escape(name)})</span>'
    title = f' title="{_escape(name)}"' if name else ""
    return f'<a class="file-link" href="{_escape(target)}"{title} download>{_escape(label)}</a>'


def _render_json_value(value: Any) -> str:
    """Render an arbitrary JSON-safe value as an escaped code block."""

    if isinstance(value, str):
        payload = value
    else:
        payload = json.dumps(value, indent=2, ensure_ascii=False, default=_json_default)
    return f'<pre class="json"><code>{_escape(payload)}</code></pre>'


def _render_metadata_value(value: Any) -> str:
    """Render one metadata value safely."""

    if value is None:
        return f'<span class="muted">{_EMPTY}</span>'
    if isinstance(value, (str, int, float, bool, PurePath)):
        return _escape(value)
    return _render_json_value(value)


def _render_metadata(metadata: Mapping[str, Any]) -> str:
    """Render the metadata block as a responsive definition list."""

    if not metadata:
        return '<p class="empty">No metadata was recorded.</p>'

    ordered = [key for key in _METADATA_ORDER if key in metadata]
    extras = sorted(
        (key for key in metadata if key not in _METADATA_ORDER),
        key=lambda key: _text(key),
    )

    items: list[str] = []
    for key in ordered:
        label = _text(key).replace("_", " ").strip().capitalize() or "Value"
        if key == "duration_seconds":
            rendered = _escape(_duration(metadata[key]))
        else:
            rendered = _render_metadata_value(metadata[key])
        items.append(f'<div class="kv-item"><dt>{_escape(label)}</dt><dd>{rendered}</dd></div>')
    for key in extras:
        label = _text(key).replace("_", " ").strip().capitalize() or "Value"
        items.append(
            f'<div class="kv-item"><dt>{_escape(label)}</dt><dd>{_render_metadata_value(metadata[key])}</dd></div>'
        )

    return '<dl class="kv">' + "".join(items) + "</dl>"


def _summary_counts(summary: Mapping[str, Any], results: Sequence[Any]) -> dict[str, int]:
    """Return status counts, preferring the supplied summary over derived data."""

    counts: dict[str, int] = {}
    for status in KNOWN_STATUSES:
        value = summary.get(status)
        if isinstance(value, bool):
            value = int(value)
        if isinstance(value, (int, float)):
            counts[status] = int(value)

    if counts:
        return counts

    derived: dict[str, int] = {}
    for module in results:
        if not isinstance(module, Mapping):
            continue
        status = _text(module.get("status")).strip().lower() or "unknown"
        derived[status] = derived.get(status, 0) + 1
    return derived


def _overall_status(counts: Mapping[str, int]) -> str:
    """Derive a single headline status from the per-status counts."""

    for status in ("error", "timeout", "running", "success", "skipped"):
        if counts.get(status):
            return status
    return "unknown"


def _render_summary(summary: Mapping[str, Any], counts: Mapping[str, int], total_modules: int) -> str:
    """Render the summary block as status metric tiles."""

    tiles: list[str] = []
    for status in KNOWN_STATUSES:
        count = counts.get(status, 0)
        tiles.append(
            f'<div class="metric metric-{status}">'
            f'<span class="metric-label">{_escape(status.capitalize())}</span>'
            f'<span class="metric-value">{_escape(count)}</span></div>'
        )

    for key, value in summary.items():
        if _text(key).strip().lower() in KNOWN_STATUSES:
            continue
        label = _text(key).replace("_", " ").strip().capitalize() or "Value"
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            rendered = _escape(int(value))
        else:
            rendered = _render_metadata_value(value)
        tiles.append(
            f'<div class="metric"><span class="metric-label">{_escape(label)}</span>'
            f'<span class="metric-value">{rendered}</span></div>'
        )

    tiles.append(
        '<div class="metric"><span class="metric-label">Modules</span>'
        f'<span class="metric-value">{_escape(total_modules)}</span></div>'
    )

    return '<div class="metrics">' + "".join(tiles) + "</div>"


def _render_command(command: Any) -> str:
    """Render the executed command as an escaped, copy-pasteable block."""

    if command is None:
        return ""

    if isinstance(command, str):
        text = command
    elif isinstance(command, Sequence) and not isinstance(command, (bytes, bytearray)):
        parts = [_text(item) for item in command]
        try:
            text = shlex.join(parts)
        except ValueError:  # pragma: no cover - defensive, shlex.join is total
            text = " ".join(parts)
    else:
        text = _text(command)

    if not text.strip():
        return ""
    return f'<pre class="command"><code>{_escape(text)}</code></pre>'


def _render_module(module: Any, index: int) -> str:
    """Render a single module result card."""

    if not isinstance(module, Mapping):
        return (
            '<article class="module module-status-unknown">'
            '<header class="module-head"><div><h3 class="module-name">'
            f"Module {index}</h3></div></header>"
            f'<div class="block"><p class="error-text">{_escape(_text(module))}</p></div>'
            "</article>"
        )

    name = _text(module.get("name")).strip() or f"module-{index}"
    status = module.get("status")
    status_class = _status_class(status)

    started_at = module.get("started_at")
    duration = module.get("duration_seconds")
    return_code = module.get("return_code")

    meta_parts = []
    if started_at not in (None, ""):
        meta_parts.append(f"<span>Started {_escape(started_at)}</span>")
    if duration not in (None, ""):
        meta_parts.append(f"<span>Duration {_escape(_duration(duration))}</span>")
    meta_parts.append(f"<span>Exit code {_escape(return_code if return_code is not None else _EMPTY)}</span>")

    blocks: list[str] = []

    command = _render_command(module.get("command"))
    if command:
        blocks.append('<div class="block"><h4>Command</h4>' + command + "</div>")

    summary = module.get("summary")
    if summary not in (None, ""):
        blocks.append(f'<div class="block"><h4>Summary</h4><p class="summary-text">{_escape(summary)}</p></div>')

    error = module.get("error")
    if error not in (None, ""):
        blocks.append(f'<div class="block"><h4>Error</h4><p class="error-text">{_escape(error)}</p></div>')

    links: list[str] = []
    stdout_file = module.get("stdout_file")
    if stdout_file not in (None, ""):
        links.append(_file_link("stdout", stdout_file))
    stderr_file = module.get("stderr_file")
    if stderr_file not in (None, ""):
        links.append(_file_link("stderr", stderr_file))
    if links:
        blocks.append('<div class="block"><h4>Raw output</h4><p class="file-links">' + "".join(links) + "</p></div>")

    data = module.get("data")
    if data is not None:
        blocks.append(
            '<details class="block data-block"><summary>Data</summary>' + _render_json_value(data) + "</details>"
        )

    return (
        f'<article class="module module-status-{status_class}">'
        '<header class="module-head">'
        f'<div><h3 class="module-name">{_escape(name)}</h3>'
        f'<p class="module-meta">{"".join(meta_parts)}</p></div>'
        f"<div>{_badge(status)}</div>"
        "</header>" + "".join(blocks) + "</article>"
    )


def _render_modules(results: Sequence[Any]) -> str:
    """Render every module result."""

    if not results:
        return '<p class="empty">No modules were executed.</p>'
    return (
        '<div class="modules">'
        + "".join(_render_module(module, index) for index, module in enumerate(results, start=1))
        + "</div>"
    )


def _confidence_key(finding: Mapping[str, Any]) -> str:
    import unicodedata

    category = _text(finding.get("category"))
    title = _text(finding.get("title"))
    normalized_category = " ".join(unicodedata.normalize("NFKC", category).casefold().split()) or "general"
    normalized_title = " ".join(unicodedata.normalize("NFKC", title).casefold().split())
    return f"{normalized_category}::{normalized_title}"


def _render_findings(findings: Any, confidence: Any = None) -> str:
    if not isinstance(findings, Sequence) or isinstance(findings, (str, bytes, bytearray)):
        findings = []
    if not findings:
        return (
            '<section class="card" id="findings"><h2>Prioritized findings</h2>'
            '<p class="empty">No prioritized findings.</p></section>'
        )
    cards: list[str] = []
    allowed_severities = {"critical", "high", "medium", "low", "info"}
    for finding in findings:
        if not isinstance(finding, Mapping):
            continue
        severity = _text(finding.get("severity")).lower()
        if severity not in allowed_severities:
            severity = "info"
        title = _escape(finding.get("title") or "Untitled finding")
        source = _escape(finding.get("source") or "unknown")
        evidence = _escape(finding.get("evidence") or "No evidence supplied")
        recommendation = _escape(finding.get("recommendation") or "Review the evidence")
        category = _escape(finding.get("category") or "general")
        confidence_html = ""
        if isinstance(confidence, Mapping):
            assessment = confidence.get(_confidence_key(finding))
            if isinstance(assessment, Mapping):
                score = assessment.get("score")
                level = assessment.get("level")
                confidence_html = f'<p class="finding-confidence">Confidence: {_escape(score)} ({_escape(level)})</p>'
        cards.append(
            f'<article class="finding finding-{severity}">'
            f'<span class="badge badge-{severity}">{_escape(severity)}</span>'
            f'<h3>{title}</h3><span class="finding-source">{source} · {category}</span>'
            f'<p>{evidence}</p><p class="finding-recommendation">{recommendation}</p>{confidence_html}</article>'
        )
    return (
        '<section class="card" id="findings"><h2>Prioritized findings</h2>'
        '<div class="findings">' + "".join(cards) + "</div></section>"
    )


def _render_evidence_graph(graph: Any) -> str:
    if not isinstance(graph, Mapping):
        return ""
    detail = graph.get("critical_path_detail")
    steps_html = "<p>No critical/high attack path identified.</p>"
    if isinstance(detail, Mapping) and detail.get("steps"):
        labels = []
        for step in detail.get("steps", []):
            if isinstance(step, Mapping):
                labels.append(_escape(step.get("label") or step.get("value") or step.get("id")))
        if labels:
            steps_html = '<p class="attack-path">' + " &rarr; ".join(labels) + "</p>"
    mermaid = _escape(graph.get("mermaid") or "")
    return (
        '<section class="card" id="evidence-graph"><h2>Evidence graph</h2>'
        f'{steps_html}<details class="block"><summary>Mermaid and Graphviz source</summary>'
        f"<pre>{mermaid}</pre><pre>{_escape(graph.get('dot') or '')}</pre></details></section>"
    )


def _render_regression(regression: Any) -> str:
    if not isinstance(regression, Mapping):
        return ""
    counts = regression.get("counts", {})
    summary = " · ".join(f"{_escape(key)}: {_escape(value)}" for key, value in counts.items())
    return f'<section class="card" id="regression"><h2>Regression</h2><p>{summary}</p></section>'


def _render_generated_files(value: Any) -> str:
    """Render the optional ``generated_files`` section."""

    if value is None:
        return ""

    entries: list[tuple[str, Any]] = []
    if isinstance(value, Mapping):
        entries = [(_text(key), item) for key, item in value.items()]
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        entries = [(_text(item), item) for item in value]
    else:
        entries = [(_text(value), value)]

    if not entries:
        return ""

    items: list[str] = []
    for label, target in entries:
        link = _safe_link_target(target)
        if link is None:
            items.append(f'<li><span class="muted">{_escape(label)}</span></li>')
        else:
            items.append(f'<li><a href="{_escape(link)}" download>{_escape(label)}</a></li>')

    return (
        '<section class="card" id="generated-files"><h2>Generated files</h2>'
        '<ul class="file-list">' + "".join(items) + "</ul></section>"
    )


def render_html(report: Mapping[str, Any]) -> str:
    """Render ``report`` as a self-contained HTML document.

    The report is never mutated.  Every value taken from the report is escaped
    before it is written into the document.
    """

    if not isinstance(report, Mapping):
        report = {}

    metadata_raw = report.get("metadata")
    metadata: Mapping[str, Any] = metadata_raw if isinstance(metadata_raw, Mapping) else {}

    results_raw = report.get("results")
    if isinstance(results_raw, Sequence) and not isinstance(results_raw, (str, bytes, bytearray)):
        results = list(results_raw)
    else:
        results = []

    summary_raw = report.get("summary")
    summary: Mapping[str, Any] = summary_raw if isinstance(summary_raw, Mapping) else {}

    counts = _summary_counts(summary, results)
    overall = _overall_status(counts)

    tool = _text(metadata.get("tool")).strip() or "Scope Scanner"
    version = _text(metadata.get("version")).strip()
    target = _text(metadata.get("target")).strip()
    finished_at = _text(metadata.get("finished_at")).strip()

    title = f"{tool} report"
    if target:
        title = f"{tool} report — {target}"

    target_html = _escape(target) if target else "No target recorded"

    masthead_meta: list[str] = []
    if version:
        masthead_meta.append(f'<span class="meta-item">Version <strong>{_escape(version)}</strong></span>')
    if finished_at:
        masthead_meta.append(f'<span class="meta-item">Finished <strong>{_escape(finished_at)}</strong></span>')
    profile = metadata.get("profile")
    if profile not in (None, ""):
        masthead_meta.append(f'<span class="meta-item">Profile <strong>{_escape(profile)}</strong></span>')
    transport = metadata.get("transport")
    if transport not in (None, ""):
        masthead_meta.append(f'<span class="meta-item">Transport <strong>{_escape(transport)}</strong></span>')

    masthead_meta_html = "".join(masthead_meta)
    metadata_html = _render_metadata(metadata)
    summary_html = _render_summary(summary, counts, len(results))
    findings_html = _render_findings(report.get("findings"), report.get("confidence"))
    evidence_graph_html = _render_evidence_graph(report.get("evidence_graph"))
    regression_html = _render_regression(report.get("regression"))
    modules_html = _render_modules(results)
    generated_files_html = _render_generated_files(report.get("generated_files"))
    module_count_html = _escape(len(results))
    version_html = (" " + _escape(version)) if version else ""
    generated_at_html = _escape(finished_at) if finished_at else "at an unspecified time"

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="{_escape(tool)}">
<title>{_escape(title)}</title>
<style>
{_CSS}
</style>
</head>
<body>
<div class="page">
<header class="masthead">
  <p class="eyebrow">Scope-limited authorized scan</p>
  <h1>{_escape(tool)}</h1>
  <p class="target">{target_html}</p>
  <div class="masthead-meta">
    {_badge(overall)}
    {masthead_meta_html}
  </div>
</header>
<main>
<section class="card" id="metadata">
  <h2>Metadata</h2>
  {metadata_html}
</section>
<section class="card" id="summary">
  <h2>Summary</h2>
  {summary_html}
</section>
{findings_html}
{evidence_graph_html}
{regression_html}
<section class="card" id="modules">
  <h2>Modules ({module_count_html})</h2>
  {modules_html}
</section>
{generated_files_html}
</main>
<footer>{_escape(tool)}{version_html} &middot; generated {generated_at_html}</footer>
</div>
</body>
</html>
"""
    return document


def _write_private_atomic(path: Path, content: str) -> None:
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


def write_reports(report: dict[str, Any], output_dir: Path) -> dict[str, Path]:
    """Write ``report.json`` and ``report.html`` into ``output_dir``.

    The directory (including missing parents) is created when needed.  The
    JSON document is pretty printed and encoded as UTF-8; values that are not
    natively JSON serialisable -- most notably :class:`pathlib.Path` -- are
    converted to strings instead of raising.

    Returns a mapping with the keys ``"json"`` and ``"html"`` pointing at the
    written files.
    """

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    json_path = directory / "report.json"
    html_path = directory / "report.html"
    redacted_report = _redact(report)

    payload = json.dumps(
        redacted_report,
        indent=2,
        ensure_ascii=False,
        default=_json_default,
    )
    _write_private_atomic(json_path, payload + "\n")
    _write_private_atomic(html_path, render_html(redacted_report))

    return {"json": json_path, "html": html_path}
