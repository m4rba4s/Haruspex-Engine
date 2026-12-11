from __future__ import annotations

import http.client
import json
import shutil
import ssl
import time
from typing import Any
from urllib.parse import quote

from .models import ModuleResult
from .modules import ScanContext
from .runner import run_command
from .scope import ScopeError

_RECORD_TYPES = {"A": 1, "AAAA": 28, "CNAME": 5, "MX": 15, "NS": 2, "TXT": 16}
_PROVIDER_FINGERPRINTS = {
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "amazonaws.com": "AWS/S3",
    "azurewebsites.net": "Azure Web Apps",
    "cloudapp.net": "Azure Cloud Service",
    "myshopify.com": "Shopify",
}


def _query(target: str, record_type: str, timeout: int) -> list[dict[str, Any]]:
    # Default SSL context verifies certificates and hostnames for DoH.
    connection = http.client.HTTPSConnection(  # nosemgrep
        "dns.google", 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request(
            "GET",
            f"/resolve?name={quote(target)}&type={record_type}",
            headers={"Accept": "application/dns-json", "User-Agent": "ScopeScan/2.0 dns-audit"},
        )
        response = connection.getresponse()
        payload = response.read(512 * 1024)
        if response.status != 200:
            raise ScopeError(f"DoH {record_type} returned HTTP {response.status}")
        document = json.loads(payload)
        if not isinstance(document, dict) or not isinstance(document.get("Answer", []), list):
            raise ScopeError(f"Invalid DoH {record_type} response")
        expected = _RECORD_TYPES[record_type]
        return [
            answer
            for answer in document.get("Answer", [])
            if isinstance(answer, dict) and answer.get("type") == expected
        ]
    except (OSError, http.client.HTTPException, json.JSONDecodeError) as exc:
        raise ScopeError(f"DoH {record_type} failed: {type(exc).__name__}: {exc}") from exc
    finally:
        connection.close()


def _discovery(kind: str, value: str, source: str, **metadata: Any) -> dict[str, Any]:
    return {"kind": kind, "value": value, "source": source, "metadata": metadata}


def _dangling_candidates(records: dict[str, list[dict[str, Any]]]) -> list[dict[str, str]]:
    candidates: list[dict[str, str]] = []
    for cname in records.get("CNAME", []):
        source = str(cname.get("name", "")).rstrip(".")
        destination = str(cname.get("data", "")).rstrip(".")
        for suffix, provider in _PROVIDER_FINGERPRINTS.items():
            if destination.endswith(suffix):
                candidates.append({"source": source, "destination": destination, "provider": provider})
    return candidates


def _confirm_dangling(candidate: dict[str, str], timeout: int) -> dict[str, Any]:
    host = candidate["source"]
    result: dict[str, Any] = {**candidate, "confirmation": "unverified"}
    # Default SSL context verifies certificates and hostnames.
    connection = http.client.HTTPSConnection(  # nosemgrep
        host, 443, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        connection.request("GET", "/", headers={"User-Agent": "ScopeScan/2.0 takeover-check", "Host": host})
        response = connection.getresponse()
        body = response.read(131072).decode("utf-8", errors="replace").lower()
        result["http_status"] = response.status
        provider_markers = ("no such app", "there isn't a github pages site", "not found", "domain not configured")
        if response.status in {404, 410} and any(marker in body for marker in provider_markers):
            result["confirmation"] = "provider-confirmed-candidate"
        elif response.status in {404, 410}:
            result["confirmation"] = "http-404-candidate"
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        result["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()
    return result


def run_dns_audit(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="dns-audit")
    started = time.monotonic()
    deadline = started + context.timeout
    if context.target_kind != "domain":
        result.finish("skipped", summary="Deep DNS audit requires a domain target")
        return result
    records: dict[str, list[dict[str, Any]]] = {}
    errors: list[str] = []
    discoveries: list[dict[str, Any]] = []
    for record_type in _RECORD_TYPES:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            result.finish("timeout", error="DNS audit deadline exceeded")
            result.duration_seconds = round(time.monotonic() - started, 3)
            return result
        try:
            records[record_type] = _query(context.target, record_type, min(15, max(1, int(remaining))))
        except ScopeError as exc:
            errors.append(str(exc))
            records[record_type] = []

    for record_type in ("A", "AAAA"):
        for record in records.get(record_type, []):
            value = str(record.get("data", ""))
            discoveries.append(_discovery("ip", value, "dns-audit", record_type=record_type))
    for record_type in ("CNAME", "MX", "NS"):
        for record in records.get(record_type, []):
            value = str(record.get("data", "")).rstrip(".")
            discoveries.append(_discovery("domain", value, "dns-audit", record_type=record_type))

    dmarc: list[dict[str, Any]] = []
    if time.monotonic() < deadline:
        try:
            dmarc = _query(f"_dmarc.{context.target}", "TXT", 10)
        except ScopeError as exc:
            errors.append(str(exc))
    txt_values = [str(record.get("data", "")) for record in records.get("TXT", [])]
    spf = [value for value in txt_values if "v=spf1" in value.lower()]
    dmarc_values = [
        str(record.get("data", "")) for record in dmarc if "v=dmarc1" in str(record.get("data", "")).lower()
    ]

    axfr_results = []
    dig = context.binary_paths.get("dig") or shutil.which("dig")
    nameservers = [str(record.get("data", "")).rstrip(".") for record in records.get("NS", [])][:3]
    if dig and nameservers and time.monotonic() < deadline:
        for nameserver in nameservers:
            remaining = max(1, int(deadline - time.monotonic()))
            axfr = run_command(
                f"dns-axfr-{nameserver}",
                [dig, f"@{nameserver}", context.target, "AXFR", "+time=10", "+tries=1"],
                context.output_dir,
                min(45, remaining),
            )
            axfr_results.append({"server": nameserver, "status": axfr.status, "output_file": axfr.stdout_file})

    candidates = _dangling_candidates(records)
    confirmations = [
        _confirm_dangling(candidate, min(10, max(1, int(deadline - time.monotonic())))) for candidate in candidates[:10]
    ]
    for confirmation in confirmations:
        metadata = {key: value for key, value in confirmation.items() if key != "source"}
        discoveries.append(_discovery("waf-signal", confirmation["source"], "dns-audit", **metadata))

    result.discoveries = discoveries
    result.data = {
        "resolver": "dns.google/resolve",
        "records": records,
        "spf": spf,
        "dmarc": dmarc_values,
        "axfr": axfr_results,
        "dangling_cname_candidates": confirmations,
        "errors": errors,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    summary = (
        f"DNS audit: {sum(len(items) for items in records.values())} records, {len(candidates)} dangling candidate(s)"
    )
    if not any(records.values()) and errors:
        result.finish("error", summary=summary, error="; ".join(errors))
    else:
        result.finish("success", summary=summary)
    return result
