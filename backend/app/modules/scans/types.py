from typing import Any, Literal, TypedDict


Severity = Literal["info", "low", "medium", "high", "critical"]


class Finding(TypedDict):
    title: str
    severity: Severity
    category: str
    description: str
    evidence: str | None
    recommendation: str


class ModuleResult(TypedDict, total=False):
    module: str
    status: str
    data: dict[str, Any]
    findings: list[Finding]
    error: str
