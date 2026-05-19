from datetime import UTC, datetime, timedelta
import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from celery import Celery
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.scan import Scan, ScanSchedule, ScanStatus
from app.modules.scans.runner import run_safe_passive_scan
from app.modules.scans.screenshot_service import capture_homepage_screenshot
from app.modules.scans.target import assert_public_target, normalize_target
from app.modules.scans.wordpress_intelligence import analyze_wordpress_intelligence
from app.services.easm import create_history_snapshot, discover_subdomains_for_scan
from app.services.notifications import scan_completed_body, send_email


celery_app = Celery(
    "secuscan_ai",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.task_routes = {}

celery_app.conf.beat_schedule = {
    "check-recurring-scans-every-hour": {
        "task": "app.worker.celery_app.enqueue_due_scan_schedules",
        "schedule": 3600.0,
    }
}


@asynccontextmanager
async def worker_db_session() -> AsyncGenerator[AsyncSession, None]:
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session_factory() as session:
            yield session
    finally:
        await engine.dispose()


@celery_app.task(name="app.worker.celery_app.send_scan_completed_email")
def send_scan_completed_email(
    to_email: str,
    scan_name: str,
    target: str,
    score: int | None,
    risk_level: str | None,
) -> None:
    send_email(
        to_email,
        "SecuScan AI scan completed",
        scan_completed_body(scan_name, target, score, risk_level),
    )


@celery_app.task(name="app.worker.celery_app.enqueue_due_scan_schedules")
def enqueue_due_scan_schedules() -> dict[str, int | str]:
    return asyncio.run(_run_due_scan_schedules())


@celery_app.task(name="app.worker.celery_app.capture_scan_screenshot")
def capture_scan_screenshot(scan_id: str) -> dict[str, str]:
    return asyncio.run(_capture_scan_screenshot(scan_id))


@celery_app.task(name="app.worker.celery_app.discover_scan_subdomains")
def discover_scan_subdomains(scan_id: str) -> dict[str, int | str]:
    return asyncio.run(_discover_scan_subdomains(scan_id))


@celery_app.task(name="app.worker.celery_app.run_wordpress_intelligence")
def run_wordpress_intelligence(scan_id: str) -> dict[str, str]:
    return asyncio.run(_run_wordpress_intelligence(scan_id))


async def _capture_scan_screenshot(scan_id: str) -> dict[str, str]:
    async with worker_db_session() as db:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan is None:
            return {"status": "not_found"}

        safe_target = normalize_target(scan.target)
        await assert_public_target(safe_target)
        screenshot_result = await capture_homepage_screenshot(safe_target)
        existing_results = scan.results or {}
        modules = list(existing_results.get("modules", [])) if isinstance(existing_results, dict) else []
        modules = [
            module
            for module in modules
            if not isinstance(module, dict) or module.get("module") != "screenshot_service"
        ]
        modules.append(screenshot_result)
        existing_results["modules"] = modules
        scan.results = existing_results
        db.add(scan)
        await db.commit()
    return {"status": str(screenshot_result.get("status", "completed"))}


async def _discover_scan_subdomains(scan_id: str) -> dict[str, int | str]:
    async with worker_db_session() as db:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan is None:
            return {"status": "not_found", "count": 0}
        subdomains = await discover_subdomains_for_scan(db, scan)
        return {"status": "completed", "count": len(subdomains)}


async def _run_wordpress_intelligence(scan_id: str) -> dict[str, str]:
    async with worker_db_session() as db:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if scan is None:
            return {"status": "not_found"}
        safe_target = normalize_target(scan.target)
        await assert_public_target(safe_target)
        wp_result = await analyze_wordpress_intelligence(safe_target)
        existing_results = scan.results or {}
        modules = list(existing_results.get("modules", [])) if isinstance(existing_results, dict) else []
        modules = [
            module
            for module in modules
            if not isinstance(module, dict) or module.get("module") != "wordpress_intelligence"
        ]
        modules.append(wp_result)
        existing_results["modules"] = modules
        scan.results = existing_results
        db.add(scan)
        await create_history_snapshot(db, scan)
        await db.commit()
        return {"status": str(wp_result.get("status", "completed"))}


async def _run_due_scan_schedules() -> dict[str, int | str]:
    now = datetime.now(UTC)
    created = 0
    failed = 0

    async with worker_db_session() as db:
        result = await db.execute(
            select(ScanSchedule).where(
                ScanSchedule.is_active.is_(True),
                ScanSchedule.next_run_at <= now,
            )
        )
        schedules = list(result.scalars().all())

        for schedule in schedules:
            scan = Scan(
                name=f"{schedule.name} scheduled run",
                target=schedule.target,
                description=f"Automated {schedule.frequency} passive scan.",
                status=ScanStatus.running,
                owner_id=schedule.owner_id,
                organization_id=schedule.organization_id,
            )
            db.add(scan)
            await db.flush()

            try:
                results = await run_safe_passive_scan(schedule.target)
                score = results.get("security_score", {}) if isinstance(results, dict) else {}
                scan.results = results
                scan.status = ScanStatus.completed
                scan.score = score.get("score") if isinstance(score.get("score"), int) else None
                scan.grade = str(score.get("grade")) if score.get("grade") else None
                scan.risk_level = str(score.get("risk_level")) if score.get("risk_level") else None
                created += 1
            except Exception as exc:
                scan.status = ScanStatus.failed
                scan.error = str(exc)
                failed += 1

            schedule.next_run_at = now + _frequency_delta(schedule.frequency)

        await db.commit()

    return {"status": "ok", "created": created, "failed": failed}


def _frequency_delta(frequency: str) -> timedelta:
    if frequency == "daily":
        return timedelta(days=1)
    if frequency == "monthly":
        return timedelta(days=30)
    return timedelta(days=7)
