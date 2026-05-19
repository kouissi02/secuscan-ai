from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta
import asyncio
import logging
import re
from typing import Any
from urllib.parse import urljoin

import dns.asyncresolver
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.scan import Asset, AssetRelation, MonitoringSchedule, Scan, ScanHistory, Subdomain
from app.modules.scans.cloud_detection import CLOUD_SIGNALS
from app.modules.scans.exposure_discovery import ADMIN_PANELS
from app.modules.scans.target import SafeTarget, assert_public_target, normalize_target

logger = logging.getLogger(__name__)

WORDLIST = ("www", "api", "app", "admin", "dev", "staging", "blog", "docs", "portal", "cdn")


async def discover_subdomains_for_scan(db: AsyncSession, scan: Scan) -> list[Subdomain]:
    target = normalize_target(scan.target)
    await assert_public_target(target)
    hostnames = await discover_subdomain_names(target)
    root = await upsert_asset(db, scan.id, "domain", target.hostname, "info", "root_domain", {})
    stored: list[Subdomain] = []

    for hostname in sorted(hostnames)[: settings.subdomain_discovery_max_hosts]:
        enriched = await enrich_subdomain(target, hostname)
        subdomain = await upsert_subdomain(db, scan.id, enriched)
        asset = await upsert_asset(
            db,
            scan.id,
            "subdomain",
            hostname,
            enriched["risk_level"],
            "subdomain",
            enriched,
        )
        await upsert_relation(db, scan.id, root.id, asset.id, "has_subdomain", enriched["risk_level"], {})
        await correlate_assets(db, scan.id, asset, enriched)
        stored.append(subdomain)

    await create_history_snapshot(db, scan)
    await db.commit()
    return stored


async def discover_subdomain_names(target: SafeTarget) -> set[str]:
    names: set[str] = {target.hostname}
    async with httpx.AsyncClient(timeout=settings.scan_request_timeout_seconds, follow_redirects=True) as client:
        for attempt in range(2):
            try:
                response = await client.get(f"https://crt.sh/?q=%25.{target.hostname}&output=json")
                if response.status_code == 200:
                    for row in response.json()[:300]:
                        for name in str(row.get("name_value", "")).splitlines():
                            clean = name.lower().strip().lstrip("*.").rstrip(".")
                            if clean.endswith(target.hostname):
                                names.add(clean)
                break
            except Exception as exc:
                logger.info("crt.sh lookup failed host=%s attempt=%s error=%s", target.hostname, attempt + 1, exc)
                await asyncio.sleep(0.5 * (attempt + 1))

    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 3
    resolver.timeout = 3
    for prefix in WORDLIST[: settings.subdomain_wordlist_limit]:
        candidate = f"{prefix}.{target.hostname}"
        try:
            await resolver.resolve(candidate, "A")
            names.add(candidate)
        except Exception:
            continue
    return names


async def enrich_subdomain(root: SafeTarget, hostname: str) -> dict:
    ips = await resolve_hostname(hostname)
    url = f"{root.scheme}://{hostname}"
    status_code = None
    title = None
    technologies: list[str] = []
    cloud_provider = None
    has_admin_panel = False

    async with httpx.AsyncClient(timeout=settings.scan_request_timeout_seconds, follow_redirects=False) as client:
        try:
            response = await client.get(url, headers={"User-Agent": "SecuScanAI-PassiveAudit/0.1"})
            status_code = response.status_code
            title = extract_title(response.text)
            technologies = detect_technologies(response.text, response.headers)
            cloud_provider = detect_cloud_provider(hostname, response.text, response.headers)
        except Exception as exc:
            logger.info("subdomain http enrichment failed host=%s error=%s", hostname, exc)

        for path in ADMIN_PANELS:
            try:
                panel_response = await client.get(urljoin(url.rstrip("/") + "/", path.lstrip("/")))
                if panel_response.status_code in {200, 401, 403} and ("password" in panel_response.text.lower() or extract_title(panel_response.text)):
                    has_admin_panel = True
                    break
            except Exception:
                continue

    risk_score = 0
    if status_code and status_code < 500:
        risk_score += 10
    if has_admin_panel:
        risk_score += 30
    if cloud_provider:
        risk_score += 8
    if any(tech in {"wordpress", "jenkins", "grafana", "phpmyadmin"} for tech in technologies):
        risk_score += 25

    risk_level = "high" if risk_score >= 45 else "medium" if risk_score >= 25 else "low" if risk_score else "info"
    return {
        "hostname": hostname,
        "ip_addresses": ips,
        "status_code": status_code,
        "title": title,
        "technologies": technologies,
        "cloud_provider": cloud_provider,
        "has_admin_panel": has_admin_panel,
        "risk_score": risk_score,
        "risk_level": risk_level,
    }


async def resolve_hostname(hostname: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 3
    resolver.timeout = 3
    ips: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answers = await resolver.resolve(hostname, record_type)
            ips.update(answer.to_text() for answer in answers)
        except Exception:
            continue
    return sorted(ips)


async def upsert_subdomain(db: AsyncSession, scan_id: str, data: dict) -> Subdomain:
    result = await db.execute(select(Subdomain).where(Subdomain.scan_id == scan_id, Subdomain.hostname == data["hostname"]))
    subdomain = result.scalar_one_or_none()
    if subdomain is None:
        subdomain = Subdomain(scan_id=scan_id, hostname=data["hostname"])
    subdomain.ip_addresses = data["ip_addresses"]
    subdomain.status_code = data["status_code"]
    subdomain.title = data["title"]
    subdomain.technologies = data["technologies"]
    subdomain.cloud_provider = data["cloud_provider"]
    subdomain.has_admin_panel = data["has_admin_panel"]
    subdomain.risk_score = data["risk_score"]
    subdomain.risk_level = data["risk_level"]
    subdomain.metadata_json = data
    db.add(subdomain)
    await db.flush()
    return subdomain


async def upsert_asset(db: AsyncSession, scan_id: str, asset_type: str, value: str, severity: str, category: str, metadata: dict) -> Asset:
    result = await db.execute(select(Asset).where(Asset.scan_id == scan_id, Asset.asset_type == asset_type, Asset.value == value))
    asset = result.scalar_one_or_none()
    if asset is None:
        asset = Asset(scan_id=scan_id, asset_type=asset_type, value=value)
    asset.severity = severity
    asset.category = category
    asset.metadata_json = metadata
    db.add(asset)
    await db.flush()
    return asset


async def upsert_relation(db: AsyncSession, scan_id: str, source_id: str, target_id: str, relation_type: str, severity: str, metadata: dict) -> AssetRelation:
    result = await db.execute(
        select(AssetRelation).where(
            AssetRelation.scan_id == scan_id,
            AssetRelation.source_id == source_id,
            AssetRelation.target_id == target_id,
            AssetRelation.relation_type == relation_type,
        )
    )
    relation = result.scalar_one_or_none()
    if relation is None:
        relation = AssetRelation(scan_id=scan_id, source_id=source_id, target_id=target_id, relation_type=relation_type)
    relation.severity = severity
    relation.metadata_json = metadata
    db.add(relation)
    await db.flush()
    return relation


async def correlate_assets(db: AsyncSession, scan_id: str, subdomain_asset: Asset, data: dict) -> None:
    for ip in data.get("ip_addresses", []):
        ip_asset = await upsert_asset(db, scan_id, "ip", ip, "info", "network", {})
        await upsert_relation(db, scan_id, subdomain_asset.id, ip_asset.id, "resolves_to", "info", {})
    for tech in data.get("technologies", []):
        tech_asset = await upsert_asset(db, scan_id, "technology", tech, "info", "technology", {})
        await upsert_relation(db, scan_id, subdomain_asset.id, tech_asset.id, "uses_technology", "info", {})
    if data.get("cloud_provider"):
        cloud_asset = await upsert_asset(db, scan_id, "cloud_provider", data["cloud_provider"], "info", "cloud", {})
        await upsert_relation(db, scan_id, subdomain_asset.id, cloud_asset.id, "hosted_on", "info", {})
    if data.get("has_admin_panel"):
        panel_asset = await upsert_asset(db, scan_id, "admin_panel", f"{data['hostname']} admin/login", "medium", "admin", data)
        await upsert_relation(db, scan_id, subdomain_asset.id, panel_asset.id, "exposes", "medium", {})


async def build_attack_surface_graph(db: AsyncSession, scan_id: str) -> dict:
    assets_result = await db.execute(select(Asset).where(Asset.scan_id == scan_id).order_by(Asset.created_at.asc()))
    relations_result = await db.execute(select(AssetRelation).where(AssetRelation.scan_id == scan_id))
    assets = list(assets_result.scalars().all())
    relations = list(relations_result.scalars().all())
    return {
        "nodes": [
            {
                "id": asset.id,
                "label": asset.value,
                "type": asset.asset_type,
                "severity": asset.severity,
                "category": asset.category,
                "metadata": asset.metadata_json or {},
            }
            for asset in assets
        ],
        "edges": [
            {
                "id": relation.id,
                "source": relation.source_id,
                "target": relation.target_id,
                "label": relation.relation_type,
                "severity": relation.severity,
                "metadata": relation.metadata_json or {},
            }
            for relation in relations
        ],
    }


async def create_monitoring_schedule(db: AsyncSession, scan: Scan, frequency: str, owner_id: str, organization_id: str | None, webhook_url: str | None, slack_webhook_url: str | None) -> tuple[MonitoringSchedule, bool]:
    result = await db.execute(
        select(MonitoringSchedule).where(
            MonitoringSchedule.scan_id == scan.id,
            MonitoringSchedule.frequency == frequency,
            MonitoringSchedule.owner_id == owner_id,
            MonitoringSchedule.is_active.is_(True),
        )
    )
    existing = result.scalar_one_or_none()
    if existing is not None:
        return existing, True

    schedule = MonitoringSchedule(
        scan_id=scan.id,
        frequency=frequency,
        webhook_url=webhook_url,
        slack_webhook_url=slack_webhook_url,
        next_run_at=datetime.now(UTC) + frequency_delta(frequency),
        owner_id=owner_id,
        organization_id=organization_id,
    )
    db.add(schedule)
    await db.commit()
    await db.refresh(schedule)
    return schedule, False


async def get_monitoring_schedule(db: AsyncSession, monitoring_id: str, owner_id: str, organization_id: str | None) -> MonitoringSchedule | None:
    owner_filter = MonitoringSchedule.organization_id == organization_id if organization_id else MonitoringSchedule.owner_id == owner_id
    result = await db.execute(select(MonitoringSchedule).where(MonitoringSchedule.id == monitoring_id, owner_filter))
    return result.scalar_one_or_none()


def monitoring_read_payload(schedule: MonitoringSchedule, already_exists: bool = False) -> dict[str, Any]:
    return {
        "id": schedule.id,
        "scan_id": schedule.scan_id,
        "frequency": schedule.frequency,
        "webhook_url": schedule.webhook_url,
        "slack_webhook_url": schedule.slack_webhook_url,
        "is_active": schedule.is_active,
        "already_exists": already_exists,
        "next_run_at": schedule.next_run_at,
        "owner_id": schedule.owner_id,
        "organization_id": schedule.organization_id,
        "created_at": schedule.created_at,
        "updated_at": schedule.updated_at,
    }


async def list_scan_history(db: AsyncSession, scan_id: str) -> list[ScanHistory]:
    result = await db.execute(select(ScanHistory).where(ScanHistory.scan_id == scan_id).order_by(ScanHistory.created_at.desc()))
    return list(result.scalars().all())


async def create_history_snapshot(db: AsyncSession, scan: Scan) -> ScanHistory:
    graph = await build_attack_surface_graph(db, scan.id)
    findings = []
    if isinstance(scan.results, dict):
        for module in scan.results.get("modules", []):
            if isinstance(module, dict):
                findings.extend(module.get("findings", []))
    previous_result = await db.execute(select(ScanHistory).where(ScanHistory.scan_id == scan.id).order_by(ScanHistory.created_at.desc()))
    previous = previous_result.scalars().first()
    snapshot = {"nodes": graph["nodes"], "edges": graph["edges"]}
    diff = diff_snapshots(previous.snapshot if previous else None, snapshot)
    history = ScanHistory(
        scan_id=scan.id,
        score=scan.score,
        grade=scan.grade,
        risk_level=scan.risk_level,
        asset_count=len(graph["nodes"]),
        finding_count=len(findings),
        diff=diff,
        snapshot=snapshot,
    )
    db.add(history)
    await db.flush()
    return history


def diff_snapshots(previous: dict | None, current: dict) -> dict:
    previous_nodes = {node["label"] for node in (previous or {}).get("nodes", [])}
    current_nodes = {node["label"] for node in current.get("nodes", [])}
    return {
        "new_assets": sorted(current_nodes - previous_nodes),
        "removed_assets": sorted(previous_nodes - current_nodes),
        "asset_delta": len(current_nodes) - len(previous_nodes),
    }


def frequency_delta(frequency: str) -> timedelta:
    if frequency == "weekly":
        return timedelta(days=7)
    if frequency == "monthly":
        return timedelta(days=30)
    return timedelta(days=1)


def extract_title(html: str) -> str | None:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160] if match else None


def detect_technologies(body: str, headers: httpx.Headers) -> list[str]:
    haystack = f"{body}\n{' '.join(f'{key}: {value}' for key, value in headers.items())}".lower()
    technologies = []
    for tech in ("wordpress", "next.js", "react", "grafana", "jenkins", "phpmyadmin", "nginx", "apache", "cloudflare"):
        if tech.replace(".", "") in haystack.replace(".", ""):
            technologies.append(tech)
    return sorted(set(technologies))


def detect_cloud_provider(hostname: str, body: str, headers: httpx.Headers) -> str | None:
    haystack = f"{hostname}\n{body}\n{' '.join(f'{key}: {value}' for key, value in headers.items())}".lower()
    for provider, signals in CLOUD_SIGNALS.items():
        if any(signal in haystack for signal in signals):
            return provider
    return None
