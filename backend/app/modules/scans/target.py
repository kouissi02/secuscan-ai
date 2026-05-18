from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlparse

import dns.asyncresolver


class UnsafeTargetError(ValueError):
    pass


@dataclass(frozen=True)
class SafeTarget:
    original: str
    url: str
    scheme: str
    hostname: str
    port: int


BLOCKED_HOSTS = {"localhost", "metadata.google.internal"}


def normalize_target(target: str) -> SafeTarget:
    raw_target = target.strip()
    parsed = urlparse(raw_target if "://" in raw_target else f"https://{raw_target}")

    if parsed.scheme not in {"http", "https"}:
        raise UnsafeTargetError("Only HTTP and HTTPS targets are supported")
    if not parsed.hostname:
        raise UnsafeTargetError("Target must include a hostname")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("Targets with embedded credentials are not allowed")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise UnsafeTargetError("Provide only a scheme, hostname, and optional port")

    hostname = parsed.hostname.lower().rstrip(".")
    if hostname in BLOCKED_HOSTS or hostname.endswith(".local"):
        raise UnsafeTargetError("Local or internal hostnames are not allowed")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if port not in {80, 443, 8080, 8443}:
        raise UnsafeTargetError("Only common web ports are supported")

    netloc = hostname if parsed.port is None else f"{hostname}:{port}"
    return SafeTarget(
        original=target,
        url=f"{parsed.scheme}://{netloc}",
        scheme=parsed.scheme,
        hostname=hostname,
        port=port,
    )


async def assert_public_target(target: SafeTarget) -> None:
    if _is_blocked_ip_literal(target.hostname):
        raise UnsafeTargetError("Private, loopback, multicast, or reserved IPs are blocked")

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 5
    resolver.timeout = 5

    answers = []
    for record_type in ("A", "AAAA"):
        try:
            answers.extend(await resolver.resolve(target.hostname, record_type))
        except Exception:
            continue

    if not answers:
        raise UnsafeTargetError("Target hostname did not resolve")

    for answer in answers:
        ip = ipaddress.ip_address(answer.address)
        if _is_blocked_ip(ip):
            raise UnsafeTargetError("Resolved private or reserved addresses are blocked")


def _is_blocked_ip_literal(hostname: str) -> bool:
    try:
        return _is_blocked_ip(ipaddress.ip_address(hostname))
    except ValueError:
        return False


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )
