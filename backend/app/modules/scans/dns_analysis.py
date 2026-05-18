import dns.asyncresolver

from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA")


async def analyze_dns(target: SafeTarget) -> ModuleResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5
    resolver.timeout = 5

    records: dict[str, list[str]] = {}
    for record_type in RECORD_TYPES:
        try:
            answers = await resolver.resolve(target.hostname, record_type)
            records[record_type] = [answer.to_text() for answer in answers]
        except Exception:
            records[record_type] = []

    try:
        dmarc_answers = await resolver.resolve(f"_dmarc.{target.hostname}", "TXT")
        records["DMARC"] = [answer.to_text() for answer in dmarc_answers]
    except Exception:
        records["DMARC"] = []

    findings: list[Finding] = []
    txt_blob = " ".join(records["TXT"]).lower()

    if not records["CAA"]:
        findings.append(
            {
                "title": "CAA records not found",
                "severity": "info",
                "category": "dns",
                "description": "No Certification Authority Authorization records were found.",
                "evidence": None,
                "recommendation": "Add CAA records to restrict certificate issuance.",
            }
        )

    if records["MX"] and "v=spf1" not in txt_blob:
        findings.append(
            {
                "title": "SPF record not found",
                "severity": "low",
                "category": "dns",
                "description": "The domain receives mail but no SPF policy was detected.",
                "evidence": None,
                "recommendation": "Publish an SPF TXT record for authorized mail senders.",
            }
        )

    if records["MX"] and not records["DMARC"]:
        findings.append(
            {
                "title": "DMARC record not found",
                "severity": "info",
                "category": "dns",
                "description": "No DMARC policy was found for the domain.",
                "evidence": None,
                "recommendation": "Publish a DMARC policy at _dmarc.<domain>.",
            }
        )

    return {
        "module": "dns_analysis",
        "status": "completed",
        "data": {"hostname": target.hostname, "records": records},
        "findings": findings,
    }
