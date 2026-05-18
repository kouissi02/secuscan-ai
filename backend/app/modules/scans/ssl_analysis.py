from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import UTC, datetime

from app.modules.scans.target import SafeTarget
from app.modules.scans.types import Finding, ModuleResult


async def analyze_ssl(target: SafeTarget) -> ModuleResult:
    if target.scheme != "https":
        return {
            "module": "ssl_analysis",
            "status": "skipped",
            "data": {"reason": "Target is not HTTPS"},
            "findings": [],
        }

    return await asyncio.to_thread(_inspect_certificate, target)


def _inspect_certificate(target: SafeTarget) -> ModuleResult:
    context = ssl.create_default_context()

    with socket.create_connection((target.hostname, target.port), timeout=8) as sock:
        with context.wrap_socket(sock, server_hostname=target.hostname) as wrapped:
            cert = wrapped.getpeercert()
            cipher = wrapped.cipher()
            tls_version = wrapped.version()

    findings: list[Finding] = []
    expires_at = _parse_cert_time(cert.get("notAfter"))
    starts_at = _parse_cert_time(cert.get("notBefore"))

    if expires_at:
        days_remaining = (expires_at - datetime.now(UTC)).days
        if days_remaining < 0:
            findings.append(
                {
                    "title": "TLS certificate has expired",
                    "severity": "high",
                    "category": "ssl",
                    "description": "The target presented an expired TLS certificate.",
                    "evidence": cert.get("notAfter"),
                    "recommendation": "Renew and deploy a valid certificate.",
                }
            )
        elif days_remaining <= 30:
            findings.append(
                {
                    "title": "TLS certificate expires soon",
                    "severity": "medium",
                    "category": "ssl",
                    "description": "The certificate expires within 30 days.",
                    "evidence": cert.get("notAfter"),
                    "recommendation": "Renew the certificate before expiry.",
                }
            )

    if tls_version in {"TLSv1", "TLSv1.1"}:
        findings.append(
            {
                "title": "Deprecated TLS protocol negotiated",
                "severity": "medium",
                "category": "ssl",
                "description": f"The server negotiated {tls_version}.",
                "evidence": tls_version,
                "recommendation": "Disable TLS 1.0 and TLS 1.1.",
            }
        )

    return {
        "module": "ssl_analysis",
        "status": "completed",
        "data": {
            "subject": cert.get("subject"),
            "issuer": cert.get("issuer"),
            "not_before": starts_at.isoformat() if starts_at else cert.get("notBefore"),
            "not_after": expires_at.isoformat() if expires_at else cert.get("notAfter"),
            "tls_version": tls_version,
            "cipher": cipher,
            "subject_alt_names": cert.get("subjectAltName", []),
        },
        "findings": findings,
    }


def _parse_cert_time(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
