from fastapi import APIRouter, HTTPException, status

from app.api.deps import CurrentUser, DbSession
from app.models.scan import ScanStatus
from app.modules.scans.runner import UnsafeTargetError, run_safe_passive_scan
from app.schemas.scan import ScanCreate, ScanRead, ScanRunRead
from app.services.scans import (
    create_scan,
    get_scan,
    list_scans,
    save_scan_result,
    update_scan_status,
)

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
async def create_scan_record(
    scan_in: ScanCreate,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRead:
    return await create_scan(db, scan_in, owner_id=current_user.id)


@router.get("", response_model=list[ScanRead])
async def read_scans(db: DbSession, current_user: CurrentUser) -> list[ScanRead]:
    return await list_scans(db, owner_id=current_user.id)


@router.get("/{scan_id}", response_model=ScanRead)
async def read_scan(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRead:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.post("/{scan_id}/run-safe", response_model=ScanRunRead)
async def run_safe_scan(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRunRead:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    await update_scan_status(db, scan, ScanStatus.running)

    try:
        result = await run_safe_passive_scan(scan.target)
    except UnsafeTargetError as exc:
        await save_scan_result(
            db,
            scan,
            result={"error": str(exc), "safe_mode": True},
            status=ScanStatus.failed,
            error=str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        await save_scan_result(
            db,
            scan,
            result={"error": "Safe passive scan failed", "safe_mode": True},
            status=ScanStatus.failed,
            error=str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Safe passive scan failed",
        ) from exc

    completed_scan = await save_scan_result(
        db,
        scan,
        result=result,
        status=ScanStatus.completed,
    )
    return ScanRunRead(scan=completed_scan, result=result)
