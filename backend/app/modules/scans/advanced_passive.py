from __future__ import annotations

import hashlib
from urllib.parse import urljoin

import dns.asyncresolver
import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


async def analyze_browser_security(target: SafeTarget) -> ModuleResult:
    async with httpx.AsyncClient(
        timeout=settings.scan_request_timeout_seconds,
        follow_redirects=False,
    ) as client:
        response = await client.get(target.url, headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"})

    headers = {key.lower(): value for key, value in response.headers.items()}
    findings: list[Finding] = []
    csp = headers.get("content-security-policy", "")
    cors = headers.get("access-control-allow-origin")
    cookies = response.headers.get_list("set-cookie")

    if csp:
        lowered_csp = csp.lower()
        if "unsafe-inline" in lowered_csp:
            findings.append(_finding("CSP allows unsafe-inline", "medium", "csp", "The CSP policy allows inline scripts or styles.", "Remove unsafe-inline and use nonces or hashes."))
        if "default-src" not in lowered_csp:
            findings.append(_finding("CSP missing default-src", "low", "csp", "The CSP policy does not define a default-src fallback.", "Define a restrictive default-src directive."))
    else:
        findings.append(_finding("Content Security Policy not detected", "low", "csp", "No CSP header was present in the response.", "Deploy a Content-Security-Policy header."))

    if cors == "*":
        findings.append(_finding("Wildcard CORS origin", "medium", "cors", "The response allows all origins.", "Restrict Access-Control-Allow-Origin to trusted origins."))
    elif cors:
        findings.append(_finding("CORS policy observed", "info", "cors", "The response includes a CORS allow-origin header.", f"Review whether {cors} is intentionally trusted.", cors))

    cookie_summaries = []
    for cookie in cookies:
        lower_cookie = cookie.lower()
        name = cookie.split("=", 1)[0]
        cookie_summaries.append(
            {
                "name": name,
                "secure": "secure" in lower_cookie,
                "httponly": "httponly" in lower_cookie,
                "samesite": "samesite" in lower_cookie,
            }
        )
        if "secure" not in lower_cookie and target.scheme == "https":
            findings.append(_finding("Cookie missing Secure flag", "medium", "cookies", f"Cookie {name} can be sent over non-HTTPS channels.", "Set the Secure flag on HTTPS cookies.", name))
        if "httponly" not in lower_cookie:
            findings.append(_finding("Cookie missing HttpOnly flag", "low", "cookies", f"Cookie {name} is readable by browser JavaScript.", "Set the HttpOnly flag where client-side access is not required.", name))
        if "samesite" not in lower_cookie:
            findings.append(_finding("Cookie missing SameSite attribute", "low", "cookies", f"Cookie {name} does not define SameSite behavior.", "Set SameSite=Lax or Strict where appropriate.", name))

    return {
        "module": "browser_security",
        "status": "completed",
        "data": {
            "csp": csp or None,
            "cors": cors,
            "cookies": cookie_summaries,
        },
        "findings": findings,
    }


async def analyze_public_files(target: SafeTarget) -> ModuleResult:
    files = {}
    findings: list[Finding] = []
    async with httpx.AsyncClient(timeout=settings.scan_request_timeout_seconds, follow_redirects=False) as client:
        for path in ("robots.txt", "sitemap.xml"):
            url = urljoin(target.url.rstrip("/") + "/", path)
            try:
                response = await client.get(url, headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"})
                files[path] = {
                    "status_code": response.status_code,
                    "size": len(response.text),
                    "preview": response.text[:1200] if response.status_code == 200 else "",
                }
            except Exception as exc:
                files[path] = {"status": "unavailable", "error": str(exc)}

    robots = files.get("robots.txt", {})
    if robots.get("status_code") == 200 and "Disallow:" in str(robots.get("preview", "")):
        findings.append(_finding("robots.txt discloses restricted paths", "info", "public_files", "robots.txt contains Disallow directives that can reveal sensitive route names.", "Review robots.txt for unnecessary path disclosure."))

    return {
        "module": "public_file_analysis",
        "status": "completed",
        "data": files,
        "findings": findings,
    }


async def analyze_email_security(target: SafeTarget) -> ModuleResult:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5
    resolver.timeout = 5
    records: dict[str, list[str]] = {"SPF": [], "DMARC": [], "MX": []}
    findings: list[Finding] = []

    for record_type, hostname in (
        ("MX", target.hostname),
        ("TXT", target.hostname),
        ("TXT", f"_dmarc.{target.hostname}"),
    ):
        try:
            answers = await resolver.resolve(hostname, record_type)
            values = [answer.to_text() for answer in answers]
        except Exception:
            values = []
        if hostname.startswith("_dmarc."):
            records["DMARC"] = values
        elif record_type == "TXT":
            records["SPF"] = [value for value in values if "v=spf1" in value.lower()]
        else:
            records["MX"] = values

    if records["MX"] and not records["SPF"]:
        findings.append(_finding("SPF policy missing", "low", "email_security", "The domain has MX records but no SPF policy was detected.", "Publish an SPF TXT record."))
    if records["MX"] and not records["DMARC"]:
        findings.append(_finding("DMARC policy missing", "medium", "email_security", "The domain has MX records but no DMARC policy was detected.", "Publish a DMARC policy for the domain."))
    if records["DMARC"] and "p=none" in " ".join(records["DMARC"]).lower():
        findings.append(_finding("DMARC policy is monitor-only", "low", "email_security", "DMARC is present but configured with p=none.", "Move toward quarantine or reject after validation."))

    return {"module": "email_security", "status": "completed", "data": records, "findings": findings}


async def analyze_public_metadata(target: SafeTarget) -> ModuleResult:
    data: dict[str, object] = {
        "subdomains": [],
        "internetdb": None,
        "rdap": None,
        "favicon_hash": None,
        "cdn_waf_signals": [],
    }
    findings: list[Finding] = []

    async with httpx.AsyncClient(timeout=settings.scan_request_timeout_seconds, follow_redirects=True) as client:
        try:
            crt_response = await client.get(f"https://crt.sh/?q=%25.{target.hostname}&output=json")
            if crt_response.status_code == 200:
                names = set()
                for row in crt_response.json()[:100]:
                    for name in str(row.get("name_value", "")).splitlines():
                        if name.endswith(target.hostname):
                            names.add(name.lstrip("*."))
                data["subdomains"] = sorted(names)[:50]
        except Exception:
            pass

        try:
            rdap_response = await client.get(f"https://rdap.org/domain/{target.hostname}")
            if rdap_response.status_code == 200:
                rdap = rdap_response.json()
                data["rdap"] = {
                    "handle": rdap.get("handle"),
                    "ldhName": rdap.get("ldhName"),
                    "events": rdap.get("events", [])[:8],
                }
        except Exception:
            pass

        try:
            favicon_response = await client.get(urljoin(target.url.rstrip("/") + "/", "favicon.ico"))
            if favicon_response.status_code == 200 and favicon_response.content:
                data["favicon_hash"] = hashlib.sha256(favicon_response.content).hexdigest()
        except Exception:
            pass

        try:
            host_response = await client.get(f"https://internetdb.shodan.io/{target.hostname}")
            if host_response.status_code == 200:
                public_metadata = host_response.json()
                data["internetdb"] = {
                    "ports": public_metadata.get("ports", []),
                    "cpes": public_metadata.get("cpes", []),
                    "vulns": public_metadata.get("vulns", []),
                }
                if public_metadata.get("vulns"):
                    findings.append(_finding("Passive CVE metadata found", "high", "passive_cve", "Public metadata sources list CVEs for this host.", "Validate affected services and patch exposed software.", ", ".join(public_metadata.get("vulns", [])[:5])))
        except Exception:
            pass

        try:
            response = await client.get(target.url, headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"})
            signals = []
            header_blob = " ".join(f"{k}: {v}" for k, v in response.headers.items()).lower()
            for signal in ("cloudflare", "akamai", "fastly", "sucuri", "imperva", "cloudfront"):
                if signal in header_blob:
                    signals.append(signal)
            data["cdn_waf_signals"] = sorted(set(signals))
        except Exception:
            pass

    return {"module": "public_metadata", "status": "completed", "data": data, "findings": findings}


def _finding(
    title: str,
    severity: str,
    category: str,
    description: str,
    recommendation: str,
    evidence: str | None = None,
) -> Finding:
    return {
        "title": title,
        "severity": severity,  # type: ignore[typeddict-item]
        "category": category,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }
