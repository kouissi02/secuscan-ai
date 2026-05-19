from datetime import UTC, datetime

from app.modules.scans.ai_summary import build_ai_security_summary
from app.modules.scans.advanced_passive import (
    analyze_browser_security,
    analyze_email_security,
    analyze_public_files,
    analyze_public_metadata,
)
from app.modules.scans.cloud_detection import analyze_cloud_saas_detection
from app.modules.scans.dns_analysis import analyze_dns
from app.modules.scans.exposure_discovery import analyze_exposure_discovery
from app.modules.scans.http_headers import analyze_http_headers
from app.modules.scans.javascript_intelligence import analyze_javascript_intelligence
from app.modules.scans.passive_analysis import summarize_passive_findings
from app.modules.scans.screenshot_service import capture_homepage_screenshot
from app.modules.scans.ssl_analysis import analyze_ssl
from app.modules.scans.target import UnsafeTargetError, assert_public_target, normalize_target
from app.modules.scans.technology import fingerprint_technology
from app.modules.scans.wordpress_intelligence import analyze_wordpress_intelligence
from app.modules.scans.zap_integration import collect_zap_passive_alerts


async def run_safe_passive_scan(target: str) -> dict:
    safe_target = normalize_target(target)
    await assert_public_target(safe_target)

    module_results = []
    for module in (
        analyze_dns,
        analyze_ssl,
        analyze_http_headers,
        analyze_browser_security,
        analyze_javascript_intelligence,
        analyze_exposure_discovery,
        analyze_public_files,
        analyze_email_security,
        analyze_cloud_saas_detection,
        analyze_public_metadata,
        fingerprint_technology,
        analyze_wordpress_intelligence,
        capture_homepage_screenshot,
        collect_zap_passive_alerts,
    ):
        try:
            module_results.append(await module(safe_target))
        except Exception as exc:
            module_results.append(
                {
                    "module": module.__name__,
                    "status": "failed",
                    "data": {},
                    "findings": [],
                    "error": str(exc),
                }
            )

    passive_summary = summarize_passive_findings(module_results)
    module_results.append(passive_summary)
    security_score = passive_summary["data"]["security_score"]
    ai_summary = build_ai_security_summary(module_results, security_score)
    module_results.append(ai_summary)

    return {
        "target": {
            "original": safe_target.original,
            "url": safe_target.url,
            "hostname": safe_target.hostname,
            "port": safe_target.port,
        },
        "scan_type": "safe_passive",
        "completed_at": datetime.now(UTC).isoformat(),
        "modules": module_results,
        "summary": passive_summary["data"],
        "ai_summary": ai_summary["data"],
        "security_score": security_score,
        "policy": {
            "active_exploitation": False,
            "credential_collection": False,
            "malware": False,
            "denial_of_service": False,
            "destructive_actions": False,
        },
    }


__all__ = ["UnsafeTargetError", "run_safe_passive_scan"]
