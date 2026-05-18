import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


SECURITY_HEADERS = {
    "strict-transport-security": (
        "Missing HTTP Strict Transport Security",
        "Add Strict-Transport-Security for HTTPS targets.",
    ),
    "content-security-policy": (
        "Missing Content Security Policy",
        "Define a restrictive Content-Security-Policy.",
    ),
    "x-content-type-options": (
        "Missing X-Content-Type-Options",
        "Set X-Content-Type-Options to nosniff.",
    ),
    "x-frame-options": (
        "Missing frame protection",
        "Set X-Frame-Options or frame-ancestors in CSP.",
    ),
    "referrer-policy": (
        "Missing Referrer-Policy",
        "Set a privacy-preserving Referrer-Policy.",
    ),
    "permissions-policy": (
        "Missing Permissions-Policy",
        "Set Permissions-Policy to disable unused browser features.",
    ),
}


async def analyze_http_headers(target: SafeTarget) -> ModuleResult:
    async with httpx.AsyncClient(
        timeout=settings.scan_request_timeout_seconds,
        follow_redirects=False,
    ) as client:
        response = await client.get(
            target.url,
            headers={
                "Range": f"bytes=0-{settings.scan_max_response_bytes - 1}",
                "User-Agent": "SecuScanAI-PassiveAudit/0.1",
            },
        )

    headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[Finding] = []

    for header, (title, recommendation) in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and target.scheme != "https":
            continue
        if header not in headers:
            findings.append(
                {
                    "title": title,
                    "severity": "low",
                    "category": "http_headers",
                    "description": f"{header} was not present in the HTTP response.",
                    "evidence": None,
                    "recommendation": recommendation,
                }
            )

    server = headers.get("server")
    if server:
        findings.append(
            {
                "title": "Server header exposes platform details",
                "severity": "info",
                "category": "http_headers",
                "description": "The Server header may reveal stack information.",
                "evidence": server,
                "recommendation": "Reduce or normalize infrastructure-identifying headers.",
            }
        )

    if 300 <= response.status_code < 400 and "location" in headers:
        findings.append(
            {
                "title": "HTTP redirect observed",
                "severity": "info",
                "category": "http_headers",
                "description": "The target returned a redirect. SecuScan AI does not follow redirects automatically during safe scans.",
                "evidence": headers["location"],
                "recommendation": "Review redirect destinations and ensure they stay within approved scope.",
            }
        )

    return {
        "module": "http_headers",
        "status": "completed",
        "data": {
            "final_url": str(response.url),
            "status_code": response.status_code,
            "headers": headers,
        },
        "findings": findings,
    }
