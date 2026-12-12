from __future__ import annotations

import http.client
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .onion import is_onion_host, open_http_connection, socks5_proxy_from_environment
from .waf_assessment import assess_response
from .web_audit import AdaptivePolicy, _safe_get


@dataclass(frozen=True, slots=True)
class ProbeVariant:
    family: str
    technique: str
    payload: str
    method: str = "GET"
    content_type: str = "application/x-www-form-urlencoded"


_BASE_PAYLOADS = {
    "sql-injection": "' OR '1'='1",
    "xss": "<script>alert(1)</script>",
    "path-traversal": "../../etc/passwd",
    "template-expression": "${7*7}",
}


def generate_variants(family: str) -> list[ProbeVariant]:
    payload = _BASE_PAYLOADS[family]
    variants = [
        ProbeVariant(family, "raw", payload),
        ProbeVariant(family, "mixed-case", _mixed_case(payload)),
        ProbeVariant(family, "url-encoded", quote(payload, safe="")),
        ProbeVariant(family, "double-url-encoded", quote(quote(payload, safe=""), safe="")),
        ProbeVariant(family, "whitespace-tab", payload.replace(" ", "\t")),
        ProbeVariant(family, "inline-comment", _inline_comment(payload)),
        ProbeVariant(family, "parameter-pollution", payload, "HPP"),
        ProbeVariant(family, "json-body", payload, "POST", "application/json"),
        ProbeVariant(family, "form-body", payload, "POST", "application/x-www-form-urlencoded"),
    ]
    return variants


def _mixed_case(value: str) -> str:
    return "".join(character.upper() if index % 2 else character.lower() for index, character in enumerate(value))


def _inline_comment(value: str) -> str:
    if " OR " in value:
        return value.replace(" OR ", "/**/OR/**/")
    if value.startswith("<script>"):
        return value.replace("<script>", "<scr<!-- -->ipt>")
    if ".." in value:
        return value.replace("..", ".%2e")
    return value.replace("${", "$<!-- -->{") if "${" in value else value


def _request_post(url: str, variant: ProbeVariant, timeout: int, transport: str = "direct") -> dict[str, Any]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    path = parsed.path or "/"
    connection: http.client.HTTPConnection
    if is_onion_host(host):
        if transport != "oniux":
            raise OSError(".onion POST probes require oniux transport")
        connection = open_http_connection(
            host,
            port,
            secure,
            timeout,
            ssl_context=ssl.create_default_context() if secure else None,
            proxy=socks5_proxy_from_environment(),
        )
    elif secure:
        # Default SSL context verifies certificates and hostnames.
        connection = http.client.HTTPSConnection(  # nosemgrep
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        if variant.content_type == "application/json":
            import json

            body = json.dumps({"input": variant.payload})
        else:
            body = urlencode({"input": variant.payload})
        connection.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": variant.content_type,
                "Content-Length": str(len(body)),
                "User-Agent": "ScopeScan/2.2 waf-normalization-assessment",
            },
        )
        response = connection.getresponse()
        content = response.read(131072)
        return {"status": response.status, "headers": dict(response.getheaders()), "body": content}
    finally:
        connection.close()


def _safe_post(
    url: str, variant: ProbeVariant, context: ScanContext, policy: AdaptivePolicy, timeout: int
) -> dict[str, Any]:
    host = urlsplit(url).hostname
    if not host or not context.scope or not context.scope.allows(host):
        return {"status": 0, "error": "Out-of-scope URL skipped", "headers": {}, "body": b""}
    try:
        policy.before_request()
        response = _request_post(url, variant, timeout, context.transport)
        policy.after_request(response.get("status", 0), response.get("headers", {}).get("retry-after"), url)
        return response
    except (OSError, http.client.HTTPException, ssl.SSLError, RuntimeError, ValueError) as exc:
        return {"status": 0, "error": f"{type(exc).__name__}: {exc}", "headers": {}, "body": b""}


def _assess(
    url: str, variant: ProbeVariant, context: ScanContext, policy: AdaptivePolicy, timeout: int
) -> dict[str, Any]:
    if variant.method == "POST":
        response = _safe_post(url, variant, context, policy, timeout)
    else:
        response = _safe_get(url, context, policy, timeout)
    status = response.get("status", 0)
    assessment = assess_response(variant.family, status)
    assessment.update(
        {
            "url": url,
            "technique": variant.technique,
            "method": variant.method,
            "content_type": variant.content_type,
            "transport_error": response.get("error"),
        }
    )
    return assessment


def run_waf_variants(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="waf-variants")
    started = time.monotonic()
    if not context.active:
        result.finish("skipped", summary="WAF normalization variants require explicit --active")
        return result
    paths = {
        "sql-injection": "/search",
        "xss": "/preview",
        "path-traversal": "/download",
        "template-expression": "/render",
    }
    policy = AdaptivePolicy(base_delay=0.05, max_requests=40)
    assessments = []
    for family in _BASE_PAYLOADS:
        for variant in generate_variants(family):
            if time.monotonic() - started >= context.timeout or policy.blocked:
                break
            if variant.technique in {"raw", "mixed-case", "url-encoded", "double-url-encoded"}:
                encoded_payload = variant.payload
            else:
                encoded_payload = quote(variant.payload, safe="")
            if variant.method == "HPP":
                query = f"q=safe&q={encoded_payload}"
            elif variant.method == "GET":
                query = f"q={encoded_payload}"
            else:
                query = ""
            url = f"https://{format_url_host(context.target)}{paths[family]}"
            if query:
                url += f"?{query}"
            assessments.append(_assess(url, variant, context, policy, min(10, context.timeout)))
    gaps = [item for item in assessments if item["severity"] == "high"]
    result.data = {
        "assessments": assessments,
        "potential_gaps": gaps,
        "requests_made": policy.requests,
        "waf_blocked": policy.blocked,
        "identity_masking_used": False,
        "variant_scope": "encoding/case/whitespace/comment/HPP/JSON-form normalization only",
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    result.finish("success", summary=f"WAF variants: {len(gaps)} normalization gap(s) across {len(assessments)} probes")
    return result
