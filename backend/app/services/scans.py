from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan import Scan, ScanStatus
from app.schemas.scan import ScanCreate


async def create_scan(db: AsyncSession, scan_in: ScanCreate, owner_id: str) -> Scan:
    scan = Scan(
        name=scan_in.name,
        target=scan_in.target,
        description=scan_in.description,
        owner_id=owner_id,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan


async def list_scans(db: AsyncSession, owner_id: str) -> list[Scan]:
    result = await db.execute(
        select(Scan).where(Scan.owner_id == owner_id).order_by(Scan.created_at.desc())
    )
    return list(result.scalars().all())


async def get_scan(db: AsyncSession, scan_id: str, owner_id: str) -> Scan | None:
    result = await db.execute(
        select(Scan).where(Scan.id == scan_id, Scan.owner_id == owner_id)
    )
    return result.scalar_one_or_none()


async def save_scan_result(
    db: AsyncSession,
    scan: Scan,
    result: dict,
    status: ScanStatus,
    error: str | None = None,
) -> Scan:
    scan.result = result
    scan.status = status
    scan.error = error
    await db.commit()
    await db.refresh(scan)
    return scan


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
