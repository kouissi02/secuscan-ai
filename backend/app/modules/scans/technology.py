import re

import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import ModuleResult


TECH_SIGNATURES = {
    "next.js": [r"__next", r"_next/static"],
    "react": [r"react", r"data-reactroot"],
    "wordpress": [r"wp-content", r"wp-includes"],
    "cloudflare": [r"cloudflare"],
    "nginx": [r"nginx"],
    "apache": [r"apache"],
}


async def fingerprint_technology(target: SafeTarget) -> ModuleResult:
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

    body = response.text[: settings.scan_max_response_bytes].lower()
    header_blob = " ".join(f"{k}: {v}" for k, v in response.headers.items()).lower()
    haystack = f"{header_blob}\n{body}"
    technologies: list[str] = []

    for technology, signatures in TECH_SIGNATURES.items():
        if any(re.search(signature, haystack) for signature in signatures):
            technologies.append(technology)

    return {
        "module": "technology_fingerprinting",
        "status": "completed",
        "data": {
            "technologies": sorted(set(technologies)),
            "content_type": response.headers.get("content-type"),
            "powered_by": response.headers.get("x-powered-by"),
        },
        "findings": [],
    }
