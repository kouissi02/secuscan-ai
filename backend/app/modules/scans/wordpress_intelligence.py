from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


PLUGIN_PATTERN = re.compile(r"/wp-content/plugins/([^/]+)/", re.I)
THEME_PATTERN = re.compile(r"/wp-content/themes/([^/]+)/", re.I)


async def analyze_wordpress_intelligence(target: SafeTarget) -> ModuleResult:
    async with httpx.AsyncClient(
        timeout=settings.scan_request_timeout_seconds,
        follow_redirects=False,
        headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"},
    ) as client:
        try:
            home = await client.get(target.url)
        except Exception as exc:
            return {"module": "wordpress_intelligence", "status": "failed", "data": {"reason": str(exc)}, "findings": []}

        body = home.text[: settings.scan_max_response_bytes]
        is_wordpress = "wp-content" in body.lower() or "wp-includes" in body.lower()
        checks = {}
        for path in ("/xmlrpc.php", "/wp-json/", "/wp-admin/", "/readme.html", "/wp-content/uploads/", "/wp-config.php.bak", "/debug.log"):
            try:
                response = await client.get(urljoin(target.url.rstrip("/") + "/", path.lstrip("/")))
                checks[path] = {
                    "status_code": response.status_code,
                    "title": _title(response.text),
                    "directory_listing": "Index of" in response.text[:500],
                }
            except Exception as exc:
                checks[path] = {"status": "unavailable", "error": str(exc)}

    plugins = sorted(set(PLUGIN_PATTERN.findall(body)))[:50]
    themes = sorted(set(THEME_PATTERN.findall(body)))[:20]
    version = _version(body)
    findings: list[Finding] = []

    if is_wordpress:
        findings.append(_finding("WordPress asset detected", "info", "wordpress", "The target appears to run WordPress.", "Keep WordPress core, plugins, and themes updated."))
    if checks.get("/xmlrpc.php", {}).get("status_code") in {200, 405}:
        findings.append(_finding("XML-RPC endpoint exposed", "medium", "wordpress", "xmlrpc.php is reachable.", "Disable XML-RPC if not required or restrict access."))
    if checks.get("/wp-json/", {}).get("status_code") == 200:
        findings.append(_finding("WordPress REST API exposed", "info", "wordpress", "wp-json is publicly reachable.", "Review exposed REST routes and authentication requirements."))
    if checks.get("/readme.html", {}).get("status_code") == 200:
        findings.append(_finding("WordPress readme exposed", "low", "wordpress", "readme.html can reveal WordPress version information.", "Remove public readme files."))
    if checks.get("/wp-content/uploads/", {}).get("directory_listing"):
        findings.append(_finding("Uploads directory listing enabled", "high", "wordpress", "The uploads directory appears listable.", "Disable directory indexing."))
    for path in ("/wp-config.php.bak", "/debug.log"):
        if checks.get(path, {}).get("status_code") == 200:
            findings.append(_finding(f"WordPress debug/backup artifact exposed: {path}", "critical", "wordpress", "A sensitive WordPress artifact appears publicly accessible.", "Remove the file and rotate exposed credentials if needed."))

    if plugins:
        findings.append(_finding("WordPress plugins disclosed", "low", "wordpress", "Public HTML reveals installed plugin slugs.", "Minimize plugin exposure and patch plugins promptly.", ", ".join(plugins[:8])))
    if themes:
        findings.append(_finding("WordPress theme disclosed", "info", "wordpress", "Public HTML reveals theme slugs.", "Patch themes and remove unused themes.", ", ".join(themes[:5])))

    return {
        "module": "wordpress_intelligence",
        "status": "completed",
        "data": {
            "is_wordpress": is_wordpress,
            "version": version,
            "plugins": plugins,
            "themes": themes,
            "checks": checks,
            "passive_cve_hints": _passive_cve_hints(version, plugins, themes),
        },
        "findings": findings,
    }


def _version(body: str) -> str | None:
    match = re.search(r"wp-(?:includes|content)[^\"']+\?ver=([0-9.]+)", body, re.I)
    return match.group(1) if match else None


def _passive_cve_hints(version: str | None, plugins: list[str], themes: list[str]) -> list[dict[str, str]]:
    hints = []
    if version:
        hints.append({"component": "wordpress-core", "version": version, "hint": "Check WordPress core CVEs for this version."})
    hints.extend({"component": plugin, "hint": "Check plugin CVEs and vendor changelog."} for plugin in plugins[:10])
    hints.extend({"component": theme, "hint": "Check theme CVEs and vendor changelog."} for theme in themes[:5])
    return hints


def _title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160] if match else None


def _finding(title: str, severity: str, category: str, description: str, recommendation: str, evidence: str | None = None) -> Finding:
    return {
        "title": title,
        "severity": severity,  # type: ignore[typeddict-item]
        "category": category,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }
