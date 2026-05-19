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
                sample = response.text[:5000]
                checks[path] = {
                    "status_code": response.status_code,
                    "title": _title(sample),
                    "content_type": response.headers.get("content-type", ""),
                    "directory_listing": "Index of" in sample[:500],
                    "wordpress_signature": _has_wordpress_signature(sample),
                    "sensitive_signature": _has_sensitive_signature(path, sample),
                }
            except Exception as exc:
                checks[path] = {"status": "unavailable", "error": str(exc)}

    plugins = sorted(set(PLUGIN_PATTERN.findall(body)))[:50]
    themes = sorted(set(THEME_PATTERN.findall(body)))[:20]
    version = _version(body)
    wp_json_signal = checks.get("/wp-json/", {}).get("wordpress_signature") is True
    wp_admin_signal = checks.get("/wp-admin/", {}).get("status_code") in {200, 301, 302, 401, 403}
    is_wordpress = is_wordpress or bool(plugins or themes or version or wp_json_signal or wp_admin_signal)
    findings: list[Finding] = []

    if is_wordpress:
        findings.append(_finding("WordPress asset detected", "info", "wordpress", "The target appears to run WordPress.", "Keep WordPress core, plugins, and themes updated."))
    if is_wordpress and checks.get("/xmlrpc.php", {}).get("status_code") in {200, 405}:
        findings.append(_finding("XML-RPC endpoint exposed", "medium", "wordpress", "xmlrpc.php is reachable.", "Disable XML-RPC if not required or restrict access."))
    if is_wordpress and checks.get("/wp-json/", {}).get("status_code") == 200 and wp_json_signal:
        findings.append(_finding("WordPress REST API exposed", "info", "wordpress", "wp-json is publicly reachable.", "Review exposed REST routes and authentication requirements."))
    if is_wordpress and checks.get("/readme.html", {}).get("status_code") == 200 and checks.get("/readme.html", {}).get("wordpress_signature"):
        findings.append(_finding("WordPress readme exposed", "low", "wordpress", "readme.html can reveal WordPress version information.", "Remove public readme files."))
    if is_wordpress and checks.get("/wp-content/uploads/", {}).get("directory_listing"):
        findings.append(_finding("Uploads directory listing enabled", "high", "wordpress", "The uploads directory appears listable.", "Disable directory indexing."))
    for path in ("/wp-config.php.bak", "/debug.log"):
        if is_wordpress and checks.get(path, {}).get("status_code") == 200 and checks.get(path, {}).get("sensitive_signature"):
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


def _has_wordpress_signature(body: str) -> bool:
    lower = body.lower()
    return any(
        marker in lower
        for marker in (
            "wp-content",
            "wp-includes",
            "wordpress",
            '"namespace":"wp/',
            '"namespaces":["oembed/1.0","wp/',
        )
    )


def _has_sensitive_signature(path: str, body: str) -> bool:
    lower = body.lower()
    if path == "/wp-config.php.bak":
        return any(marker in body for marker in ("DB_NAME", "DB_USER", "DB_PASSWORD", "AUTH_KEY", "SECURE_AUTH_KEY"))
    if path == "/debug.log":
        return "wordpress database error" in lower or "/wp-content/" in lower or "php warning" in lower or "php fatal error" in lower
    return False


def _finding(title: str, severity: str, category: str, description: str, recommendation: str, evidence: str | None = None) -> Finding:
    return {
        "title": title,
        "severity": severity,  # type: ignore[typeddict-item]
        "category": category,
        "description": description,
        "evidence": evidence,
        "recommendation": recommendation,
    }
