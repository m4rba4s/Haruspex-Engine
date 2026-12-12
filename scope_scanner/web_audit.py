from __future__ import annotations

import hashlib
import http.client
import re
import secrets
import ssl
import time
from dataclasses import dataclass, field
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

from . import __version__
from .models import ModuleResult
from .modules import ScanContext, format_url_host
from .onion import is_onion_host, open_http_connection, socks5_proxy_from_environment


@dataclass(slots=True)
class AdaptivePolicy:
    base_delay: float = 0.05
    delay: float = 0.05
    jitter: float = 0.02
    blocked: bool = False
    failures: dict[str, int] = field(default_factory=dict)
    requests: int = 0
    max_requests: int = 200

    def before_request(self) -> None:
        if self.blocked or self.requests >= self.max_requests:
            self.blocked = True
            raise RuntimeError("Adaptive transport stopped after repeated WAF blocks or request budget exhaustion")
        self.requests += 1
        time.sleep(self.delay + secrets.SystemRandom().uniform(0, self.jitter))

    def after_request(self, status: int, retry_after: str | None, url: str = "default") -> None:
        failures = self.failures.get(url, 0)
        if status in {403, 429}:
            failures += 1
            self.failures[url] = failures
            self.delay = min(2.0, max(self.base_delay, self.delay * 2))
            retry_seconds = 0.0
            if retry_after:
                if retry_after.isdigit():
                    retry_seconds = float(retry_after)
                else:
                    try:
                        retry_seconds = max(0.0, parsedate_to_datetime(retry_after).timestamp() - time.time())
                    except (TypeError, ValueError):
                        retry_seconds = 0.0
                time.sleep(min(5.0, retry_seconds))
            if failures >= 3:
                self.blocked = True
        else:
            self.delay = max(self.base_delay, self.delay * 0.8)


def fingerprint_waf(headers: dict[str, str], body: str) -> str | None:
    values = " ".join(f"{key}: {value}" for key, value in headers.items()).lower()
    body = body.lower()
    if "cf-ray" in values or "__cf_bm" in values or "cloudflare" in values:
        return "Cloudflare"
    if "x-amzn-waf" in values or "awswaf" in values:
        return "AWS WAF"
    if "akamai" in values or "x-akamai" in values:
        return "Akamai"
    if "incap_ses" in values or "visid_incap" in values or "imperva" in values:
        return "Imperva"
    if "bigipserver" in values or re.search(r"\bf5[-_]", values):
        return "F5 BIG-IP"
    if "mod_security" in body or "modsecurity" in values:
        return "ModSecurity"
    if "x-sucuri" in values or "sucuri" in values:
        return "Sucuri"
    if "x-fastly" in values or "fastly-debug" in values:
        return "Fastly"
    return None


def _connection(host: str, port: int, secure: bool, timeout: int, transport: str = "direct"):
    if is_onion_host(host):
        if transport != "oniux":
            raise OSError(".onion HTTP probes require oniux transport")
        return open_http_connection(
            host,
            port,
            secure,
            timeout,
            ssl_context=ssl.create_default_context() if secure else None,
            proxy=socks5_proxy_from_environment(),
        )
    if secure:
        # Default SSL context verifies certificates and hostnames.
        return http.client.HTTPSConnection(  # nosemgrep
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _request(
    url: str,
    timeout: int,
    policy: AdaptivePolicy,
    max_body: int = 2 * 1024 * 1024,
    transport: str = "direct",
) -> dict[str, Any]:
    parsed = urlsplit(url)
    host = parsed.hostname or ""
    secure = parsed.scheme == "https"
    port = parsed.port or (443 if secure else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"
    policy.before_request()
    if is_onion_host(host):
        connection = _connection(host, port, secure, timeout, transport)
    else:
        connection = _connection(host, port, secure, timeout)
    try:
        host_header = format_url_host(host)
        default_port = 443 if secure else 80
        if port != default_port:
            host_header = f"{host_header}:{port}"
        connection.request(
            "GET",
            path,
            headers={
                "User-Agent": f"ScopeScan/{__version__} authorized-web-audit",
                "Accept": "text/html,application/javascript,application/json,text/xml;q=0.9,*/*;q=0.1",
                "Host": host_header,
            },
        )
        response = connection.getresponse()
        body = response.read(max_body + 1)
        headers = {key.lower(): value for key, value in response.getheaders()}
        policy.after_request(response.status, headers.get("retry-after"), url)
        return {
            "url": url,
            "status": response.status,
            "headers": headers,
            "body": body[:max_body],
            "truncated": len(body) > max_body,
        }
    finally:
        connection.close()


def _same_scope(url: str, context: ScanContext) -> bool:
    host = urlsplit(url).hostname
    return bool(host and context.scope and context.scope.allows(host))


def _safe_get(url: str, context: ScanContext, policy: AdaptivePolicy, timeout: int) -> dict[str, Any]:
    if not _same_scope(url, context):
        return {"url": url, "error": "Out-of-scope URL skipped", "status": 0, "headers": {}, "body": b""}
    try:
        return _request(url, timeout, policy, transport=context.transport)
    except (OSError, http.client.HTTPException, ssl.SSLError, RuntimeError, ValueError) as exc:
        return {"url": url, "error": f"{type(exc).__name__}: {exc}", "status": 0, "headers": {}, "body": b""}


def _redirect_chain(
    url: str,
    context: ScanContext,
    policy: AdaptivePolicy,
    timeout: int,
    initial_response: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    chain = []
    current = url
    for index in range(4):
        response = (
            initial_response
            if index == 0 and initial_response is not None
            else _safe_get(current, context, policy, timeout)
        )
        chain.append({key: value for key, value in response.items() if key != "body"})
        location = response.get("headers", {}).get("location")
        if response.get("status") not in {301, 302, 303, 307, 308} or not location:
            break
        candidate = urljoin(current, location)
        if not _same_scope(candidate, context):
            chain.append({"blocked_out_of_scope_redirect": candidate})
            break
        current = candidate
    return chain


def _security_posture(response: dict[str, Any]) -> list[dict[str, str]]:
    if not 200 <= response.get("status", 0) < 400:
        return []
    headers = response.get("headers", {})
    findings = []
    csp = headers.get("content-security-policy")
    if not csp:
        findings.append({"severity": "low", "type": "missing-csp"})
    else:
        if re.search(r"default-src\s+[^;]*\*", csp, re.I):
            findings.append({"severity": "medium", "type": "wildcard-csp-source"})
        if "unsafe-inline" in csp or "unsafe-eval" in csp:
            findings.append({"severity": "low", "type": "unsafe-csp-directive"})
    hsts = headers.get("strict-transport-security", "")
    if response["url"].startswith("https://"):
        if not hsts:
            findings.append({"severity": "low", "type": "missing-hsts"})
        else:
            match = re.search(r"max-age=(\d+)", hsts, re.I)
            if match and int(match.group(1)) < 15_552_000:
                findings.append({"severity": "low", "type": "short-hsts-max-age"})
    cors = headers.get("access-control-allow-origin")
    credentials = headers.get("access-control-allow-credentials", "").lower() == "true"
    if cors == "*" or (cors and credentials):
        severity = "high" if credentials else "low"
        findings.append(
            {
                "severity": severity,
                "type": "permissive-cors",
                "evidence": f"Access-Control-Allow-Origin: {cors}; credentials={credentials}",
            }
        )
    return findings


def _linked_resources(html: str, base_url: str) -> list[str]:
    sources = re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", html, re.I)
    candidates = [source for source in sources if re.search(r"\.(?:js|mjs)(?:\?|$)|chunk|bundle", source, re.I)]
    return sorted(set(urljoin(base_url, source) for source in candidates))


def _secret_candidates(text: str) -> list[dict[str, Any]]:
    patterns = {
        "aws-access-key": r"\bAKIA[0-9A-Z]{16}\b",
        "github-token": r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
        "jwt": r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "private-key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    }
    findings = []
    for kind, pattern in patterns.items():
        for match in re.finditer(pattern, text):
            value = match.group(0)
            findings.append({"type": kind, "sha256": hashlib.sha256(value.encode()).hexdigest(), "length": len(value)})
    return findings


def _script_identity(url: str) -> str:
    parsed = urlsplit(url)
    return f"{(parsed.hostname or '').lower()}{parsed.path}?{parsed.query}"


def _canonical_url(url: str) -> str:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = format_url_host(parsed.hostname or "")
    port = parsed.port
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in {None, default_port} else f"{host}:{port}"
    return urlunsplit((scheme, netloc, parsed.path or "/", parsed.query, ""))


def _discovery(kind: str, value: str, source: str, **metadata: Any) -> dict[str, Any]:
    return {"kind": kind, "value": value, "source": source, "metadata": metadata}


def run_web_audit(context: ScanContext) -> ModuleResult:
    result = ModuleResult(name="web-audit")
    started = time.monotonic()
    deadline = started + context.timeout
    policy = AdaptivePolicy(base_delay=0.01 if context.profile == "quick" else 0.05)
    policy.max_requests = {"quick": 50, "standard": 200, "deep": 400}[context.profile]
    urls = {
        _canonical_url(f"http://{format_url_host(context.target)}/"),
        _canonical_url(f"https://{format_url_host(context.target)}/"),
    }
    if context.profile != "quick" and not (context.discoveries and context.discoveries.values("url")):
        for port in (8080, 8443, 8000, 8888, 9200):
            scheme = "https" if port == 8443 else "http"
            urls.add(f"{scheme}://{format_url_host(context.target)}:{port}/")
    if context.discoveries:
        urls.update(_canonical_url(url) for url in context.discoveries.values("url"))
    discoveries: list[dict[str, Any]] = []
    probes = []
    posture: list[dict[str, Any]] = []
    waf_names = set()
    script_findings = []
    analyzed_scripts = set()
    scripts_downloaded = 0
    for url in sorted(urls)[:25]:
        if time.monotonic() >= deadline or policy.blocked:
            break
        response = _safe_get(url, context, policy, min(15, context.timeout))
        discoveries.append(_discovery("url", url, "web-audit"))
        body_bytes = response.get("body", b"")
        text = body_bytes.decode("utf-8", errors="replace") if isinstance(body_bytes, bytes) else ""
        waf = fingerprint_waf(response.get("headers", {}), text[:50000])
        if waf:
            waf_names.add(waf)
            discoveries.append(_discovery("waf-signal", waf, "web-audit", url=url))
        chain = (
            _redirect_chain(url, context, policy, min(15, context.timeout), response) if response.get("status") else []
        )
        probes.append(
            {
                "url": url,
                "status": response.get("status"),
                "headers": response.get("headers"),
                "redirect_chain": chain,
                "error": response.get("error"),
            }
        )
        posture.extend({"url": url, **finding} for finding in _security_posture(response))
        if "text/html" in response.get("headers", {}).get("content-type", "") or text.lstrip().lower().startswith(
            ("<!doctype", "<html")
        ):
            scripts = _linked_resources(text, url)
            for script_url in scripts:
                if scripts_downloaded >= 25 or time.monotonic() >= deadline:
                    break
                identity = _script_identity(script_url)
                if not _same_scope(script_url, context) or identity in analyzed_scripts:
                    continue
                analyzed_scripts.add(identity)
                scripts_downloaded += 1
                script = _safe_get(script_url, context, policy, min(15, context.timeout))
                script_text = script.get("body", b"").decode("utf-8", errors="replace")
                api_routes = sorted(
                    set(
                        re.findall(
                            r"[\"'](/(?:api/(?:v\d+/)?|v\d+/|graphql|rest/|wp-json/)[A-Za-z0-9_./-]{0,200})[\"']",
                            script_text,
                        )
                    )
                )
                secrets = _secret_candidates(script_text)
                script_findings.append({"url": script_url, "api_routes": api_routes, "secret_candidates": secrets})
                discoveries.extend(_discovery("url", urljoin(script_url, route), "js-analysis") for route in api_routes)
                discoveries.append(_discovery("url", script_url, "js-analysis"))
        if policy.blocked:
            break

    for path in ("robots.txt", "sitemap.xml"):
        if time.monotonic() >= deadline or policy.blocked:
            break
        for scheme in ("https", "http"):
            url = f"{scheme}://{format_url_host(context.target)}/{path}"
            response = _safe_get(url, context, policy, min(10, context.timeout))
            if response.get("status") == 200:
                discoveries.append(_discovery("url", url, "web-discovery"))
                text = response.get("body", b"").decode("utf-8", errors="replace")
                if path == "robots.txt":
                    for route in re.findall(r"(?:Allow|Disallow):\s*([^\s#]+)", text, re.I):
                        candidate = urljoin(url, route)
                        if _same_scope(candidate, context):
                            discoveries.append(_discovery("url", candidate, "robots.txt"))
                else:
                    for route in re.findall(r"<loc>\s*([^<]+)\s*</loc>", text, re.I):
                        if _same_scope(route, context):
                            discoveries.append(_discovery("url", route, "sitemap.xml"))
                break

    result.discoveries = discoveries
    result.data = {
        "probes": probes,
        "security_posture": posture,
        "waf_fingerprints": sorted(waf_names),
        "waf_blocked": policy.blocked,
        "adaptive_delay_seconds": policy.delay,
        "requests_made": policy.requests,
        "request_budget": policy.max_requests,
        "js_analysis": script_findings,
    }
    result.duration_seconds = round(time.monotonic() - started, 3)
    summary = f"Web audit: {len(probes)} endpoints, WAF: {', '.join(sorted(waf_names)) or 'none detected'}"
    if time.monotonic() >= deadline:
        result.finish("timeout", summary=summary, error="Web audit deadline or request budget exhausted")
    else:
        result.finish("success", summary=summary)
    return result
