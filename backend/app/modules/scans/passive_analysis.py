from app.modules.scans.types import Finding, ModuleResult


def summarize_passive_findings(module_results: list[ModuleResult]) -> ModuleResult:
    findings: list[Finding] = []
    for result in module_results:
        findings.extend(result.get("findings", []))

    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    score = calculate_security_score(severity_counts)

    return {
        "module": "passive_vulnerability_analysis",
        "status": "completed",
        "data": {
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "security_score": score,
            "safe_mode": True,
        },
        "findings": findings,
    }


def calculate_security_score(severity_counts: dict[str, int]) -> dict[str, str | int]:
    penalties = {
        "critical": 30,
        "high": 20,
        "medium": 10,
        "low": 4,
        "info": 1,
    }
    score = 100 - sum(severity_counts.get(severity, 0) * penalty for severity, penalty in penalties.items())
    score = max(0, min(100, score))

    if score >= 90:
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
