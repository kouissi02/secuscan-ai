from __future__ import annotations

import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


CLOUD_SIGNALS = {
    "vercel": ("x-vercel-id", "x-vercel-cache", "vercel"),
    "netlify": ("x-nf-request-id", "netlify"),
    "firebase": ("firebase", "firebaseapp.com"),
    "supabase": ("supabase.co", "supabase"),
    "cloudflare": ("cf-ray", "cloudflare"),
    "aws": ("x-amz-", "cloudfront", "amazonaws.com"),
    "azure": ("azure", "azurewebsites.net", "x-ms-"),
    "gcp": ("google", "appspot.com", "x-goog-"),
}


async def analyze_cloud_saas_detection(target: SafeTarget) -> ModuleResult:
    findings: list[Finding] = []
    detections: list[dict[str, object]] = []

    try:
        async with httpx.AsyncClient(
            timeout=settings.scan_request_timeout_seconds,
            follow_redirects=True,
            headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"},
        ) as client:
            response = await client.get(target.url)
    except Exception as exc:
        return {"module": "cloud_saas_detection", "status": "failed", "data": {"reason": str(exc)}, "findings": []}

    header_blob = " ".join(f"{key}: {value}" for key, value in response.headers.items()).lower()
    body_sample = response.text[: settings.scan_max_response_bytes].lower()
    haystack = f"{target.hostname}\n{response.url}\n{header_blob}\n{body_sample}"

    for provider, signals in CLOUD_SIGNALS.items():
        matched = sorted(signal for signal in signals if signal in haystack)
        if matched:
            detections.append(
                {
                    "provider": provider,
                    "signals": matched,
                    "risk_hint": _risk_hint(provider),
                }
            )

    if detections:
        findings.append(
            {
                "title": "Cloud and SaaS hosting signals detected",
                "severity": "info",
                "category": "cloud_saas",
                "description": "The target exposes headers or content associated with managed cloud/SaaS hosting.",
                "evidence": ", ".join(item["provider"] for item in detections),
                "recommendation": "Review provider-specific security controls such as preview deployment access, storage policies, WAF rules, and environment variable exposure.",
            }
        )

    return {
        "module": "cloud_saas_detection",
        "status": "completed",
        "data": {"detections": detections},
        "findings": findings,
    }


def _risk_hint(provider: str) -> str:
    hints = {
        "vercel": "Check preview deployment exposure and serverless function secrets.",
        "netlify": "Check deploy previews, forms, and environment variable usage.",
        "firebase": "Review Firebase API key restrictions and security rules.",
        "supabase": "Review anon keys, RLS policies, and exposed project URLs.",
        "cloudflare": "Review WAF, cache rules, and origin leakage.",
        "aws": "Review CloudFront/S3 origin policies and IAM-backed service exposure.",
        "azure": "Review App Service access restrictions and managed identity boundaries.",
        "gcp": "Review App Engine/Cloud Run ingress and public bucket exposure.",
    }
    return hints.get(provider, "Review provider-specific edge and identity controls.")
