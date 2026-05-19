from __future__ import annotations

import re
from urllib.parse import urljoin

import httpx

from app.core.config import settings
from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


SENSITIVE_FILES = (
    "/.env",
    "/.git/config",
    "/.DS_Store",
    "/backup.zip",
    "/swagger.json",
    "/openapi.json",
    "/config.php.bak",
    "/database.sql",
    "/adminer.php",
)

ADMIN_PANELS = (
    "/admin",
    "/login",
    "/dashboard",
    "/grafana",
    "/jenkins",
    "/phpmyadmin",
    "/wp-admin",
)


async def analyze_exposure_discovery(target: SafeTarget) -> ModuleResult:
    async with httpx.AsyncClient(
        timeout=settings.scan_request_timeout_seconds,
        follow_redirects=False,
        headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"},
    ) as client:
        sensitive_files = await _check_sensitive_files(client, target)
        admin_panels = await _check_admin_panels(client, target)

    findings: list[Finding] = []
    for item in sensitive_files:
        if item.get("exposed"):
            severity = "critical" if item["path"] in {"/.env", "/.git/config", "/database.sql"} else "high"
            findings.append(
                _finding(
                    f"Potentially exposed sensitive file: {item['path']}",
                    severity,
                    "exposed_files",
                    "A sensitive path returned a response that appears publicly accessible.",
                    "Remove the file from the web root, deny access at the edge, and rotate exposed secrets if applicable.",
                    f"{item.get('status_code')} {item.get('content_type')}",
                )
            )

    for panel in admin_panels:
        if panel.get("detected"):
            findings.append(
                _finding(
                    f"Administrative panel discovered: {panel['path']}",
                    "medium",
                    "admin_discovery",
                    "A common administrative or login panel appears reachable.",
                    "Require strong authentication, MFA, IP allowlisting where practical, and monitor access attempts.",
                    str(panel.get("title") or panel.get("fingerprint")),
                )
            )

    return {
        "module": "exposure_discovery",
        "status": "completed",
        "data": {
            "sensitive_files": sensitive_files,
            "admin_panels": admin_panels,
        },
        "findings": findings,
    }


async def _check_sensitive_files(client: httpx.AsyncClient, target: SafeTarget) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for path in SENSITIVE_FILES:
        url = urljoin(target.url.rstrip("/") + "/", path.lstrip("/"))
        item: dict[str, object] = {"path": path, "url": url, "exposed": False}
        try:
            response = await client.head(url)
            if response.status_code in {405, 501}:
                response = await client.get(url, headers={"Range": "bytes=0-512"})
            item.update(
                {
                    "status_code": response.status_code,
                    "content_type": response.headers.get("content-type"),
                    "content_length": response.headers.get("content-length"),
                    "exposed": _looks_exposed(response),
                }
            )
        except Exception as exc:
            item.update({"status": "unavailable", "error": str(exc)})
        results.append(item)
    return results


async def _check_admin_panels(client: httpx.AsyncClient, target: SafeTarget) -> list[dict[str, object]]:
    panels: list[dict[str, object]] = []
    for path in ADMIN_PANELS:
        url = urljoin(target.url.rstrip("/") + "/", path.lstrip("/"))
        panel: dict[str, object] = {"path": path, "url": url, "detected": False}
        try:
            response = await client.get(url)
            body = response.text[:8192]
            title = _title(body)
            fingerprint = _fingerprint_admin(path, body, response.headers)
            detected = response.status_code in {200, 401, 403} and (fingerprint or title)
            panel.update(
                {
                    "status_code": response.status_code,
                    "title": title,
                    "fingerprint": fingerprint,
                    "technology": _technology_hint(body, response.headers),
                    "detected": detected,
                }
            )
        except Exception as exc:
            panel.update({"status": "unavailable", "error": str(exc)})
        panels.append(panel)
    return panels


def _looks_exposed(response: httpx.Response) -> bool:
    if response.status_code not in {200, 206}:
        return False
    content_type = (response.headers.get("content-type") or "").lower()
    if "text/html" in content_type and response.request.method == "HEAD":
        return False
    return True


def _title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()[:120]


def _fingerprint_admin(path: str, body: str, headers: httpx.Headers) -> str | None:
    haystack = f"{path}\n{body}\n{' '.join(f'{key}: {value}' for key, value in headers.items())}".lower()
    checks = {
        "grafana": ("grafana", "grafana"),
        "jenkins": ("jenkins", "jenkins"),
        "phpmyadmin": ("phpmyadmin", "phpMyAdmin"),
        "wordpress": ("wp-login", "WordPress"),
        "adminer": ("adminer", "Adminer"),
        "generic_login": ("password", "Generic login form"),
    }
    for needle, label in checks.values():
        if needle in haystack:
            return label
    return None


def _technology_hint(body: str, headers: httpx.Headers) -> list[str]:
    haystack = f"{body}\n{' '.join(f'{key}: {value}' for key, value in headers.items())}".lower()
    hints = []
    for name in ("grafana", "jenkins", "wordpress", "phpmyadmin", "adminer", "nginx", "apache"):
        if name in haystack:
            hints.append(name)
    return sorted(set(hints))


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
