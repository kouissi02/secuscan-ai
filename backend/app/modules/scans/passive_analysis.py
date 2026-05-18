from app.modules.scans.types import Finding, ModuleResult


def summarize_passive_findings(module_results: list[ModuleResult]) -> ModuleResult:
    findings: list[Finding] = []
    for result in module_results:
        findings.extend(result.get("findings", []))

    severity_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in findings:
        severity_counts[finding["severity"]] += 1

    return {
        "module": "passive_vulnerability_analysis",
        "status": "completed",
        "data": {
            "finding_count": len(findings),
            "severity_counts": severity_counts,
            "safe_mode": True,
        },
        "findings": findings,
    }
