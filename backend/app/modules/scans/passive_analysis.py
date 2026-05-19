from app.modules.scans.types import Finding, ModuleResult


def summarize_passive_findings(module_results: list[ModuleResult]) -> ModuleResult:
    findings: list[Finding] = []
    for result in module_results:
        findings.extend(result.get("findings", []))

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    category_counts: dict[str, int] = {}
    for finding in findings:
        category_counts[finding["category"]] = category_counts.get(finding["category"], 0) + 1

    score = calculate_security_score(severity_counts, category_counts)

    return {
        "module": "passive_vulnerability_analysis",
        "status": "completed",
        "data": {
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "category_counts": category_counts,
            "security_score": score,
            "safe_mode": True,
        },
        "findings": findings,
    }


def calculate_security_score(
    severity_counts: dict[str, int],
    category_counts: dict[str, int] | None = None,
) -> dict[str, str | int]:
    category_counts = category_counts or {}
    penalties = {
        "critical": 28,
        "high": 16,
        "medium": 8,
        "low": 4,
        "info": 1,
    }
    category_penalties = {
        "javascript_intelligence": 10,
        "exposed_files": 18,
        "admin_discovery": 8,
        "cloud_saas": 2,
        "passive_cve": 14,
        "http_headers": 3,
        "csp": 5,
        "cors": 6,
        "cookies": 4,
        "email_security": 5,
    }
    score = 100 - sum(severity_counts.get(severity, 0) * penalty for severity, penalty in penalties.items())
    score -= sum(category_counts.get(category, 0) * penalty for category, penalty in category_penalties.items())
    score = max(0, min(100, score))

    if score >= 97:
        grade = "A+"
        risk_level = "low"
    elif score >= 90:
        grade = "A"
        risk_level = "low"
    elif score >= 75:
        grade = "B"
        risk_level = "low"
    elif score >= 60:
        grade = "C"
        risk_level = "medium"
    elif score >= 40:
        grade = "D"
        risk_level = "high"
    else:
        grade = "F"
        risk_level = "critical"

    return {"score": score, "grade": grade, "risk_level": risk_level}
