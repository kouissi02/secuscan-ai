import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult, Severity


async def collect_zap_passive_alerts(target: SafeTarget) -> ModuleResult:
    if not settings.zap_base_url:
        return _skipped("ZAP base URL is not configured")

    params = {"baseurl": target.url}
    if settings.zap_api_key:
        params["apikey"] = settings.zap_api_key

    try:
        async with httpx.AsyncClient(timeout=settings.scan_request_timeout_seconds) as client:
            response = await client.get(
                f"{settings.zap_base_url.rstrip('/')}/JSON/pscan/view/alerts/",
                params=params,
            )
        response.raise_for_status()
    except Exception as exc:
        return _skipped(f"ZAP passive alerts unavailable: {exc}")

    payload = response.json()
    alerts = payload.get("alerts", [])
    findings: list[Finding] = []

    for alert in alerts:
        findings.append(
            {
                "title": str(alert.get("name", "ZAP passive alert")),
                "severity": _map_risk(str(alert.get("risk", "info"))),
                "category": "zap_passive",
                "description": str(alert.get("description") or alert.get("alert") or ""),
                "evidence": alert.get("evidence"),
                "recommendation": str(alert.get("solution") or "Review the passive alert."),
            }
        )

    return {
        "module": "owasp_zap_passive",
        "status": "completed",
        "data": {"alerts": alerts},
        "findings": findings,
    }


def _skipped(reason: str) -> ModuleResult:
    return {
        "module": "owasp_zap_passive",
        "status": "skipped",
        "data": {"reason": reason},
        "findings": [],
    }


def _map_risk(risk: str) -> Severity:
    normalized = risk.lower()
    if normalized in {"high", "medium", "low"}:
        return normalized
    return "info"
