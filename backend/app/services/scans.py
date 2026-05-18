from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import Scan, ScanSchedule, ScanStatus
from app.schemas.scan import ScanCreate, ScanScheduleCreate


async def create_scan(
    db: AsyncSession,
    scan_in: ScanCreate,
    owner_id: str,
    organization_id: str | None = None,
) -> Scan:
    scan = Scan(
        name=scan_in.name,
        target=scan_in.target,
        description=scan_in.description,
        owner_id=owner_id,
        organization_id=organization_id,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan


async def list_scans(db: AsyncSession, owner_id: str, organization_id: str | None = None) -> list[Scan]:
    owner_filter = Scan.organization_id == organization_id if organization_id else Scan.owner_id == owner_id
    result = await db.execute(
        select(Scan).where(owner_filter).order_by(Scan.created_at.desc())
    )
    return list(result.scalars().all())


async def get_scan(
    db: AsyncSession,
    scan_id: str,
    owner_id: str,
    organization_id: str | None = None,
) -> Scan | None:
    owner_filter = Scan.organization_id == organization_id if organization_id else Scan.owner_id == owner_id
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id, owner_filter)
    )
    return result.scalar_one_or_none()


async def save_scan_results(
    db: AsyncSession,
    scan: Scan,
    results: dict,
    status: ScanStatus,
    error: str | None = None,
) -> Scan:
    scan.results = results
    score = results.get("security_score", {}) if isinstance(results, dict) else {}
    scan.score = score.get("score") if isinstance(score.get("score"), int) else None
    scan.grade = str(score.get("grade")) if score.get("grade") else None
    scan.risk_level = str(score.get("risk_level")) if score.get("risk_level") else None
    scan.status = status
    scan.error = error
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan


async def create_schedule(
    db: AsyncSession,
    schedule_in: ScanScheduleCreate,
    owner_id: str,
    organization_id: str | None = None,
) -> ScanSchedule:
    from datetime import UTC, datetime, timedelta

    offsets = {"daily": timedelta(days=1), "weekly": timedelta(days=7), "monthly": timedelta(days=30)}
    schedule = ScanSchedule(
        name=schedule_in.name,
        target=schedule_in.target,
        frequency=schedule_in.frequency,
        next_run_at=datetime.now(UTC) + offsets[schedule_in.frequency],
        owner_id=owner_id,
        organization_id=organization_id,
    )
    db.add(schedule)
    await db.commit()
    await db.refresh(schedule)
    return schedule


async def list_schedules(
    db: AsyncSession,
    owner_id: str,
    organization_id: str | None = None,
) -> list[ScanSchedule]:
    owner_filter = ScanSchedule.organization_id == organization_id if organization_id else ScanSchedule.owner_id == owner_id
    result = await db.execute(
        select(ScanSchedule).where(owner_filter).order_by(ScanSchedule.created_at.desc())
    )
    return list(result.scalars().all())


save_scan_result = save_scan_results


async def update_scan_status(
    db: AsyncSession,
    scan: Scan,
    status: ScanStatus,
    error: str | None = None,
) -> Scan:
    scan.status = status
    scan.error = error
    await db.commit()
    await db.refresh(scan)
    return scan
