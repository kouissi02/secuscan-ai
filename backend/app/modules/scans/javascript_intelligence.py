from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


SECRET_PATTERNS: dict[str, tuple[str, str]] = {
    "stripe_publishable_key": (r"\bpk_(?:live|test)_[A-Za-z0-9]{16,}\b", "low"),
    "stripe_secret_key": (r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b", "critical"),
    "aws_access_key": (r"\bAKIA[0-9A-Z]{16}\b", "critical"),
    "firebase_api_key": (r"\bAIza[0-9A-Za-z_\-]{35}\b", "high"),
    "jwt_token": (r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b", "high"),
    "generic_api_key": (r"(?i)(?:api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]", "medium"),
}

ENDPOINT_PATTERN = re.compile(
    r"""(?:"|')((?:/api/|/graphql|/v\d+/|/internal/|/admin/|https?://[^"']+/(?:api|graphql)[^"']*)[^"']*)(?:"|')""",
    re.IGNORECASE,
)
SCRIPT_PATTERN = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)


async def analyze_javascript_intelligence(target: SafeTarget) -> ModuleResult:
    findings: list[Finding] = []
    scripts: list[dict[str, object]] = []
    secrets: list[dict[str, str]] = []
    endpoints: set[str] = set()

    async with httpx.AsyncClient(
        timeout=settings.scan_request_timeout_seconds,
        follow_redirects=True,
        headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"},
    ) as client:
        try:
            page_response = await client.get(target.url)
            page_response.raise_for_status()
        except Exception as exc:
            return _failed(f"Unable to fetch page for JavaScript analysis: {exc}")

        script_urls = _extract_script_urls(target.url, page_response.text)
        inline_scripts = re.findall(r"<script(?![^>]+src=)[^>]*>(.*?)</script>", page_response.text, re.I | re.S)
        for script in inline_scripts[:5]:
            _extract_from_source("inline-script", script[: settings.scan_max_response_bytes], secrets, endpoints)

        for script_url in script_urls[: settings.scan_max_javascript_files]:
            try:
                response = await client.get(script_url)
                content = response.text[: settings.scan_max_javascript_bytes]
                script_info = {
                    "url": script_url,
                    "status_code": response.status_code,
                    "bytes_analyzed": len(content),
                    "content_type": response.headers.get("content-type"),
                }
                scripts.append(script_info)
                if response.status_code == 200:
                    _extract_from_source(script_url, content, secrets, endpoints)
            except Exception as exc:
                scripts.append({"url": script_url, "status": "unavailable", "error": str(exc)})

    for secret in secrets:
        findings.append(
            _finding(
                f"Potential {secret['type'].replace('_', ' ')} exposed in JavaScript",
                secret["severity"],
                "javascript_intelligence",
                "A public JavaScript asset contains a value matching a sensitive token pattern.",
                "Rotate the value if sensitive, move secrets server-side, and restrict client-exposed keys by origin and scope.",
                f"{secret['source']}:{secret['preview']}",
            )
        )

    graphql = sorted(endpoint for endpoint in endpoints if "graphql" in endpoint.lower())
    if graphql:
        findings.append(
            _finding(
                "GraphQL endpoint referenced by JavaScript",
                "medium",
                "javascript_intelligence",
                "Client-side code references one or more GraphQL endpoints.",
                "Validate authorization on GraphQL operations and disable introspection where appropriate.",
                ", ".join(graphql[:5]),
            )
        )

    internal_paths = sorted(endpoint for endpoint in endpoints if "/internal/" in endpoint.lower() or "/admin/" in endpoint.lower())
    if internal_paths:
        findings.append(
            _finding(
                "Internal or administrative paths referenced by JavaScript",
                "medium",
                "javascript_intelligence",
                "Client-side code references paths that may reveal internal application structure.",
                "Review whether these endpoints should be publicly discoverable and enforce server-side authorization.",
                ", ".join(internal_paths[:5]),
            )
        )

    return {
        "module": "javascript_intelligence",
        "status": "completed",
        "data": {
            "scripts_analyzed": scripts,
            "secrets": secrets,
            "endpoints": sorted(endpoints)[:100],
            "graphql_endpoints": graphql,
            "internal_paths": internal_paths,
        },
        "findings": findings,
    }


def _extract_script_urls(base_url: str, html: str) -> list[str]:
    base_host = urlparse(base_url).hostname
    urls: list[str] = []
    for src in SCRIPT_PATTERN.findall(html):
        script_url = urljoin(base_url, src)
        parsed = urlparse(script_url)
        if parsed.scheme in {"http", "https"} and parsed.hostname == base_host:
            urls.append(script_url)
    return sorted(set(urls))


def _extract_from_source(source: str, content: str, secrets: list[dict[str, str]], endpoints: set[str]) -> None:
    for endpoint in ENDPOINT_PATTERN.findall(content):
        endpoints.add(endpoint)

    for secret_type, (pattern, severity) in SECRET_PATTERNS.items():
        for match in re.finditer(pattern, content):
            value = match.group(0)
            secrets.append(
                {
                    "type": secret_type,
                    "severity": severity,
                    "source": source,
                    "preview": _redact(value),
                }
            )


def _redact(value: str) -> str:
    if len(value) <= 12:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


def _finding(
    title: str,
    severity: str,
    category: str,
    description: str,
    recommendation: str,
    evidence: str | None = None,
) -> Finding:
    return {
        "title": title,
        "severity": severity,  # type: ignore[typeddict-item]
        "category": category,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }


def _failed(reason: str) -> ModuleResult:
    return {"module": "javascript_intelligence", "status": "failed", "data": {"reason": reason}, "findings": []}
