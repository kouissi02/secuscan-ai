from __future__ import annotations

from app.modules.scans.types import Finding, ModuleResult


def build_ai_security_summary(module_results: list[ModuleResult], score: dict[str, str | int]) -> ModuleResult:
    findings: list[Finding] = []
    for module in module_results:
        findings.extend(module.get("findings", []))

    prioritized = sorted(findings, key=lambda item: _severity_weight(item["severity"]), reverse=True)[:8]
    categories = sorted({finding["category"] for finding in findings})
    risk_level = str(score.get("risk_level", "low"))
    score_value = int(score.get("score", 100))

    if not findings:
        summary = "No material passive attack surface risks were detected. Continue recurring monitoring for drift."
    else:
        category_text = ", ".join(category.replace("_", " ") for category in categories[:5])
        top = prioritized[0]["title"] if prioritized else "passive exposure"
        summary = (
            f"This target has {len(findings)} passive findings across {category_text}. "
            f"The most important signal is: {top}. Risk level: {risk_level.title()}."
        )

    remediation = [
        finding["recommendation"]
        for finding in prioritized
        if finding.get("recommendation")
    ][:5]

    return {
        "module": "ai_security_summary",
        "status": "completed",
        "data": {
            "summary": summary,
            "attack_surface_summary": _attack_surface_summary(module_results),
            "priority_findings": prioritized,
            "remediation_plan": remediation,
            "score": score_value,
            "risk_level": risk_level,
        },
        "findings": [],
    }


def _attack_surface_summary(module_results: list[ModuleResult]) -> dict[str, object]:
    modules = {module.get("module"): module for module in module_results}
    js_data = modules.get("javascript_intelligence", {}).get("data", {})
    exposure_data = modules.get("exposure_discovery", {}).get("data", {})
    cloud_data = modules.get("cloud_saas_detection", {}).get("data", {})
    return {
        "javascript_files": len(js_data.get("scripts_analyzed", [])) if isinstance(js_data, dict) else 0,
        "hidden_endpoints": len(js_data.get("endpoints", [])) if isinstance(js_data, dict) else 0,
        "exposed_files": len([item for item in exposure_data.get("sensitive_files", []) if item.get("exposed")]) if isinstance(exposure_data, dict) else 0,
        "admin_panels": len([item for item in exposure_data.get("admin_panels", []) if item.get("detected")]) if isinstance(exposure_data, dict) else 0,
        "cloud_providers": [item.get("provider") for item in cloud_data.get("detections", [])] if isinstance(cloud_data, dict) else [],
    }


def _severity_weight(severity: str) -> int:
    return {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(severity, 0)
