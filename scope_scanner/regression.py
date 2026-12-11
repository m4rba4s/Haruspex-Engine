"""Finding regression comparison and standalone report generation.

Reports are compared by a normalized ``category::title`` key.  A finding that
is absent from the current report is fixed, one absent from the baseline is
new, and an issue that becomes active again or increases in severity is
regressed.  Explicitly resolved findings are fixed; findings that remain active
at the same severity are unchanged.

The comparison output has two top-level members:

``counts``
    Counts for ``fixed``, ``new``, ``regressed``, and ``unchanged``.
``entries``
    The same four buckets, each mapping a normalized key to an entry.  Entry
    order is deterministic (sorted by key), and original baseline/current
    finding dictionaries, including their evidence links, are retained.
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import secrets
import unicodedata
from collections.abc import Mapping, Sequence
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

__all__ = [
    "STATUSES",
    "compare_reports",
    "normalize_finding_key",
    "render_regression_html",
    "write_regression_report",
]


#: Stable order used for counts and HTML sections.
STATUSES: tuple[str, ...] = ("fixed", "new", "regressed", "unchanged")

_SEVERITY_RANK: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
    "informational": 1,
    "unknown": 0,
}
_SEVERITY_ALIASES = {
    "informational": "info",
    "information": "info",
    "warning": "medium",
    "moderate": "medium",
}
_CLOSED_STATUSES = {
    "fixed",
    "resolved",
    "closed",
    "remediated",
    "mitigated",
    "false-positive",
    "false_positive",
    "not-reproducible",
    "not_reproducible",
    "not-found",
    "not_found",
    "absent",
}
_LINK_FIELDS = (
    "evidence_links",
    "evidence_urls",
    "evidence_url",
    "source_url",
    "links",
    "references",
    "urls",
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)


_CSS = """
:root {
  --bg: #f4f6fa; --surface: #ffffff; --surface-alt: #f8fafc; --border: #d8e0ea;
  --text: #172231; --muted: #5d6c7d; --accent: #245fa8; --accent-dark: #163d6b;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--bg); color: var(--text); font-size: 15px; line-height: 1.5;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
}
.page { max-width: 1120px; margin: 0 auto; padding: 24px 20px 56px; }
.masthead {
  background: linear-gradient(135deg, var(--accent-dark), var(--accent)); color: #fff;
  border-radius: 14px; padding: 26px 28px;
}
.masthead h1 { margin: 0; font-size: 26px; }
.masthead p { margin: 6px 0 0; opacity: .9; }
.card {
  margin-top: 20px; padding: 20px 22px; background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px;
}
.card h2 { margin: 0 0 14px; font-size: 17px; }
.counts { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.count { background: var(--surface-alt); border: 1px solid var(--border); border-radius: 9px; padding: 12px; }
.count strong { display: block; font-size: 25px; }
.count span { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .06em; }
.entries { display: grid; gap: 12px; }
.entry {
  border: 1px solid var(--border);
  border-left: 4px solid var(--border);
  border-radius: 9px;
  padding: 13px 15px;
}
.entry h3 { display: inline; margin: 0 8px 0 0; font-size: 15px; }
.entry-key { color: var(--muted); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
.entry dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 10px 0 0; }
.entry dt { color: var(--muted); font-weight: 600; }
.entry dd { margin: 0; overflow-wrap: anywhere; }
.links { margin: 9px 0 0; padding-left: 20px; }
a { color: var(--accent); overflow-wrap: anywhere; }
.empty { color: var(--muted); }
.badge {
  display: inline-block; border: 1px solid transparent; border-radius: 999px; padding: 2px 9px;
  font-size: 11px; font-weight: 700; letter-spacing: .05em; text-transform: uppercase;
}
.badge-fixed { background: #dff5e6; color: #166534; border-color: #9bd4ae; }
.badge-new { background: #dfecff; color: #1d4ed8; border-color: #a9c6f2; }
.badge-regressed { background: #fde2e2; color: #991b1b; border-color: #efaaaa; }
.badge-unchanged { background: #e9eef4; color: #475569; border-color: #c3ceda; }
"""


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (Mapping, Sequence)) and not isinstance(value, (str, bytes, bytearray)):
        return ""
    return str(value).strip()


def _normalized_text(value: Any, default: str = "") -> str:
    text = _text(value)
    if not text:
        return default
    return " ".join(unicodedata.normalize("NFKC", text).split()).casefold()


def _severity(value: Any) -> str:
    normalized = _normalized_text(value, "unknown").replace("_", "-")
    normalized = _SEVERITY_ALIASES.get(normalized, normalized)
    return normalized if normalized in _SEVERITY_RANK else "unknown"


def _status(value: Any) -> str:
    normalized = _normalized_text(value, "open").replace("_", "-").replace(" ", "-")
    return normalized or "open"


def _is_closed(value: Any) -> bool:
    return _status(value) in _CLOSED_STATUSES


def _looks_like_finding(value: Mapping[str, Any]) -> bool:
    return "title" in value and any(key in value for key in ("category", "severity", "status", "evidence"))


def _records(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, Mapping):
        if _looks_like_finding(value):
            return [dict(value)]
        records: list[dict[str, Any]] = []
        for key, item in sorted(value.items(), key=lambda pair: str(pair[0])):
            if isinstance(item, Mapping):
                record = dict(item)
                record.setdefault("key", str(key))
                records.append(record)
        return records
    if isinstance(value, (str, bytes, bytearray)):
        return []
    if isinstance(value, Sequence):
        return [dict(item) for item in value if isinstance(item, Mapping)]
    return []


def _report_records(report: Any) -> list[dict[str, Any]]:
    """Extract candidate findings from a report or a sequence of findings."""

    if isinstance(report, Mapping):
        records: list[dict[str, Any]] = []
        records.extend(_records(report.get("findings")))
        results = report.get("results")
        if isinstance(results, Sequence) and not isinstance(results, (str, bytes, bytearray)):
            for result in results:
                if not isinstance(result, Mapping):
                    continue
                records.extend(_records(result.get("findings")))
                data = result.get("data")
                if isinstance(data, Mapping):
                    records.extend(_records(data.get("findings")))
        if not records:
            if _looks_like_finding(report):
                records.append(dict(report))
            else:
                records.extend(_records(report))
        return records
    return _records(report)


def normalize_finding_key(finding: Mapping[str, Any]) -> str | None:
    """Return the normalized category/title key, or ``None`` for a malformed finding."""

    if not isinstance(finding, Mapping):
        return None
    title = _normalized_text(finding.get("title"))
    if not title:
        return None
    category = _normalized_text(finding.get("category"), "general")
    return f"{category}::{title}"


def _collect_links(value: Any, links: list[str], *, direct: bool = False) -> None:
    if value is None:
        return
    if isinstance(value, str):
        text = value.strip()
        if direct and text and not any(character.isspace() for character in text):
            if text not in links:
                links.append(text)
            return
        for match in _URL_RE.findall(value):
            cleaned = match.rstrip(".,;:)]}")
            if cleaned and cleaned not in links:
                links.append(cleaned)
        return
    if isinstance(value, Mapping):
        for key in ("url", "link", "href", "evidence_url", "source_url", "links", "evidence_urls"):
            if key in value:
                _collect_links(value[key], links, direct=True)
        return
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for item in value:
            _collect_links(item, links, direct=direct)


def _evidence_links(finding: Mapping[str, Any] | None) -> list[str]:
    if not finding:
        return []
    links: list[str] = []
    for field_name in _LINK_FIELDS:
        _collect_links(finding.get(field_name), links, direct=True)
    _collect_links(finding.get("evidence"), links)
    for field_name in ("url", "uri", "matched_at", "matched-at"):
        _collect_links(finding.get(field_name), links, direct=True)
    return links


def _merge_records(records: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Merge duplicate keys into one deterministic finding record."""

    grouped: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        key = normalize_finding_key(record)
        if key is None:
            continue
        grouped.setdefault(key, []).append(record)

    merged: dict[str, dict[str, Any]] = {}
    for key in sorted(grouped):
        candidates = grouped[key]
        result: dict[str, Any] = {}
        severity: str | None = None
        severity_rank = -1
        status: str | None = None
        for candidate in candidates:
            for field_name, value in candidate.items():
                if field_name not in result or result[field_name] in (None, "", [], {}):
                    result[field_name] = value
            candidate_severity = _severity(candidate.get("severity"))
            candidate_rank = _SEVERITY_RANK[candidate_severity]
            if candidate_rank > severity_rank:
                severity = _text(candidate.get("severity")) or candidate_severity
                severity_rank = candidate_rank
            candidate_status = _status(candidate.get("status"))
            if status is None or (_is_closed(status) and not _is_closed(candidate_status)):
                status = _text(candidate.get("status")) or candidate_status
        if severity is not None:
            result["severity"] = severity
        if status is not None:
            result["status"] = status
        links = _evidence_links(result)
        for candidate in candidates:
            for link in _evidence_links(candidate):
                if link not in links:
                    links.append(link)
        result["evidence_links"] = links
        merged[key] = result
    return merged


def _entry(
    key: str,
    status: str,
    baseline: Mapping[str, Any] | None,
    current: Mapping[str, Any] | None,
    changes: list[str],
) -> dict[str, Any]:
    baseline_status = _status(baseline.get("status")) if baseline is not None else None
    current_status = _status(current.get("status")) if current is not None else None
    baseline_severity = _severity(baseline.get("severity")) if baseline is not None else None
    current_severity = _severity(current.get("severity")) if current is not None else None

    links: list[str] = []
    for link in _evidence_links(baseline) + _evidence_links(current):
        if link not in links:
            links.append(link)

    category = ""
    title = ""
    if baseline is not None:
        category = _text(baseline.get("category"))
        title = _text(baseline.get("title"))
    if current is not None:
        category = _text(current.get("category")) or category
        title = _text(current.get("title")) or title

    return {
        "key": key,
        "category": category,
        "title": title,
        "status": status,
        "changes": changes,
        "status_change": (
            f"{baseline_status}->{current_status}"
            if baseline is not None and current is not None and baseline_status != current_status
            else None
        ),
        "severity_change": (
            f"{baseline_severity}->{current_severity}"
            if baseline is not None and current is not None and baseline_severity != current_severity
            else None
        ),
        "baseline_status": baseline_status,
        "current_status": current_status,
        "baseline_severity": baseline_severity,
        "current_severity": current_severity,
        "evidence_links": links,
        "baseline": dict(baseline) if baseline is not None else None,
        "current": dict(current) if current is not None else None,
    }


def _classify(
    baseline: Mapping[str, Any] | None,
    current: Mapping[str, Any] | None,
) -> tuple[str, list[str]]:
    if baseline is None:
        return "new", ["added"]
    if current is None:
        return "fixed", ["removed"]

    changes: list[str] = []
    baseline_status = _status(baseline.get("status"))
    current_status = _status(current.get("status"))
    baseline_severity = _severity(baseline.get("severity"))
    current_severity = _severity(current.get("severity"))

    if baseline_status != current_status:
        changes.append("status_changed")
    severity_delta = _SEVERITY_RANK[current_severity] - _SEVERITY_RANK[baseline_severity]
    if severity_delta > 0:
        changes.append("severity_increased")
    elif severity_delta < 0:
        changes.append("severity_decreased")

    if _is_closed(current_status):
        return "fixed", changes
    if _is_closed(baseline_status) and not _is_closed(current_status):
        return "regressed", changes
    if severity_delta > 0:
        return "regressed", changes
    if severity_delta < 0:
        return "fixed", changes
    return "unchanged", changes


def compare_reports(baseline: Any, current: Any) -> dict[str, Any]:
    """Compare findings in two reports.

    Reports may be mappings containing ``findings``, sequences of finding
    mappings, or mappings of normalized keys to finding mappings.  Duplicate
    findings are merged.  Missing baseline/current findings are supported and
    result in ``new``/``fixed`` entries respectively.
    """

    baseline_records = _merge_records(_report_records(baseline))
    current_records = _merge_records(_report_records(current))

    entries: dict[str, dict[str, dict[str, Any]]] = {status: {} for status in STATUSES}
    for key in sorted(set(baseline_records) | set(current_records)):
        baseline_record = baseline_records.get(key)
        current_record = current_records.get(key)
        status, changes = _classify(baseline_record, current_record)
        entries[status][key] = _entry(key, status, baseline_record, current_record, changes)

    counts = {status: len(entries[status]) for status in STATUSES}
    return {"counts": counts, "entries": entries}


def _escape(value: Any) -> str:
    return html.escape(_text(value), quote=True)


def _safe_href(value: Any) -> str | None:
    candidate = _text(value)
    if not candidate or any(ord(character) < 32 for character in candidate):
        return None
    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None
    if parsed.scheme:
        if parsed.scheme.casefold() not in {"http", "https"} or not parsed.netloc:
            return None
        return candidate
    if candidate.startswith("//") or candidate.startswith("/"):
        return None
    if ".." in candidate.replace("\\", "/").split("/"):
        return None
    return candidate


def _entry_items(bucket: Any) -> list[tuple[str, Mapping[str, Any]]]:
    items: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(bucket, Mapping):
        for key in sorted(bucket, key=str):
            value = bucket[key]
            entry = dict(value) if isinstance(value, Mapping) else {"title": key}
            items.append((str(key), entry))
        return items
    if isinstance(bucket, Sequence) and not isinstance(bucket, (str, bytes, bytearray)):
        for index, value in enumerate(bucket):
            if isinstance(value, Mapping):
                entry = dict(value)
                key = _text(entry.get("key")) or f"entry-{index + 1}"
                items.append((key, entry))
    return items


def _render_entry(key: str, entry: Mapping[str, Any]) -> str:
    title = entry.get("title") or key
    category = entry.get("category")
    changes = entry.get("changes")
    if isinstance(changes, Sequence) and not isinstance(changes, (str, bytes, bytearray)):
        change_text = ", ".join(_text(change) for change in changes if _text(change))
    else:
        change_text = _text(changes)

    baseline = entry.get("baseline") if isinstance(entry.get("baseline"), Mapping) else None
    current = entry.get("current") if isinstance(entry.get("current"), Mapping) else None
    baseline_summary = "not present"
    current_summary = "not present"
    if baseline is not None:
        baseline_summary = (
            f"status {_status(baseline.get('status'))}, severity {_severity(baseline.get('severity'))}"
        )
    if current is not None:
        current_summary = f"status {_status(current.get('status'))}, severity {_severity(current.get('severity'))}"

    links_value = entry.get("evidence_links")
    links: list[str] = []
    if isinstance(links_value, Sequence) and not isinstance(links_value, (str, bytes, bytearray)):
        links.extend(_text(link) for link in links_value if _text(link))
    if not links:
        links = _evidence_links(entry)
    link_html = ""
    if links:
        rendered_links: list[str] = []
        for link in links:
            href = _safe_href(link)
            if href is None:
                rendered_links.append(f"<span>{_escape(link)}</span>")
            else:
                rendered_links.append(f'<a href="{_escape(href)}">{_escape(link)}</a>')
        link_html = '<p class="entry-links"><strong>Evidence:</strong> ' + " · ".join(rendered_links) + "</p>"

    category_html = f' <span class="entry-key">{_escape(category)}</span>' if _text(category) else ""
    change_html = f"<dt>Changes</dt><dd>{_escape(change_text or 'none')}</dd>" if change_text else ""
    return (
        '<article class="entry">'
        f"<h3>{_escape(title)}</h3>{category_html}"
        f'<p class="entry-key">{_escape(key)}</p>'
        "<dl>"
        f"<dt>Baseline</dt><dd>{_escape(baseline_summary)}</dd>"
        f"<dt>Current</dt><dd>{_escape(current_summary)}</dd>"
        f"{change_html}"
        "</dl>"
        f"{link_html}"
        "</article>"
    )


def render_regression_html(data: Mapping[str, Any]) -> str:
    """Render regression *data* as a self-contained, escaped HTML document."""

    if not isinstance(data, Mapping):
        data = {}

    counts_value = data.get("counts")
    counts_mapping = counts_value if isinstance(counts_value, Mapping) else {}
    entries_value = data.get("entries")
    entries_mapping = entries_value if isinstance(entries_value, Mapping) else {}

    count_cards: list[str] = []
    for status in STATUSES:
        raw_count = counts_mapping.get(status, 0)
        try:
            count = int(raw_count)
        except (TypeError, ValueError, OverflowError):
            count = 0
        count = max(0, count)
        count_cards.append(
            f'<div class="count"><strong>{count}</strong><span>{_escape(status)}</span></div>'
        )

    sections: list[str] = []
    for status in STATUSES:
        items = _entry_items(entries_mapping.get(status))
        if items:
            rendered = "".join(_render_entry(key, entry) for key, entry in items)
            body = f'<div class="entries">{rendered}</div>'
        else:
            body = '<p class="empty">No entries.</p>'
        sections.append(
            f'<section class="card" id="status-{_escape(status)}">'
            f"<h2><span class=\"badge badge-{_escape(status)}\">{_escape(status)}</span> "
            f"{_escape(status.title())} findings ({len(items)})</h2>{body}</section>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScopeScan regression report</title>
<style>
{_CSS}
</style>
</head>
<body>
<div class="page">
<header class="masthead">
  <h1>ScopeScan regression report</h1>
  <p>Comparison of baseline and current finding sets</p>
</header>
<main>
<section class="card" id="counts">
  <h2>Counts</h2>
  <div class="counts">{''.join(count_cards)}</div>
</section>
{''.join(sections)}
</main>
</div>
</body>
</html>
"""


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        return {_text(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_json_safe(item) for item in sorted(value, key=str)]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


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
        os.chmod(path, 0o600)
    finally:
        if temporary.exists():
            temporary.unlink()


def write_regression_report(data: Mapping[str, Any], output_dir: Path) -> dict[str, Path]:
    """Write ``regression.json`` and a standalone ``regression.html``.

    The output directory is private (mode ``0700``), both files are private
    (mode ``0600``), and each file is written to a temporary file in the same
    directory before an atomic ``os.replace``.
    """

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Owner-only evidence storage is intentional; world-readable modes are forbidden here.
    os.chmod(directory, 0o700)  # nosemgrep

    json_path = directory / "regression.json"
    html_path = directory / "regression.html"
    payload = json.dumps(_json_safe(data), indent=2, ensure_ascii=False, allow_nan=False)
    _write_private_atomic(json_path, payload + "\n")
    _write_private_atomic(html_path, render_regression_html(data))
    return {"json": json_path, "html": html_path}
