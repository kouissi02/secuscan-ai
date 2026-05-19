from fastapi import APIRouter, HTTPException, Response, status

from app.api.deps import CurrentUser, DbSession
from app.core.config import settings
from app.models.scan import ScanStatus
from app.modules.scans.runner import UnsafeTargetError, run_safe_passive_scan
from app.schemas.scan import AttackSurfaceGraph, ScanCreate, ScanHistoryRead, ScanRead, ScanRunRead, ScanScheduleCreate, ScanScheduleRead, SubdomainRead
from app.services.easm import build_attack_surface_graph, create_history_snapshot, list_scan_history
from app.services.reports import build_scan_pdf
from app.services.scans import (
    create_schedule,
    create_scan,
    get_scan,
    list_schedules,
    list_scans,
    save_scan_results,
    update_scan_status,
)
from app.worker.celery_app import capture_scan_screenshot, discover_scan_subdomains, run_wordpress_intelligence, send_scan_completed_email

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
async def create_scan_record(
    scan_in: ScanCreate,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRead:
    return await create_scan(
        db,
        scan_in,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.get("", response_model=list[ScanRead])
async def read_scans(db: DbSession, current_user: CurrentUser) -> list[ScanRead]:
    return await list_scans(
        db,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.post("/schedules", response_model=ScanScheduleRead, status_code=status.HTTP_201_CREATED)
async def create_scan_schedule(
    schedule_in: ScanScheduleCreate,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanScheduleRead:
    return await create_schedule(
        db,
        schedule_in,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.get("/schedules", response_model=list[ScanScheduleRead])
async def read_scan_schedules(
    db: DbSession,
    current_user: CurrentUser,
) -> list[ScanScheduleRead]:
    return await list_schedules(
        db,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )


@router.get("/{scan_id}", response_model=ScanRead)
async def read_scan(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRead:
    scan = await get_scan(
        db,
        scan_id=scan_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


@router.post("/{scan_id}/run-safe", response_model=ScanRunRead)
async def run_safe_scan(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> ScanRunRead:
    scan = await get_scan(
        db,
        scan_id=scan_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    await update_scan_status(db, scan, ScanStatus.running)

    try:
        result = await run_safe_passive_scan(scan.target)
    except UnsafeTargetError as exc:
        await save_scan_results(
            db,
            scan,
            results={"error": str(exc), "safe_mode": True},
            status=ScanStatus.failed,
            error=str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        await save_scan_results(
            db,
            scan,
            results={"error": "Safe passive scan failed", "safe_mode": True},
            status=ScanStatus.failed,
            error=str(exc),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Safe passive scan failed",
        ) from exc

    completed_scan = await save_scan_results(
        db,
        scan,
        results=result,
        status=ScanStatus.completed,
    )
    await create_history_snapshot(db, completed_scan)
    await db.commit()
    if settings.smtp_host:
        send_scan_completed_email.delay(
            current_user.email,
            completed_scan.name,
            completed_scan.target,
            completed_scan.score,
            completed_scan.risk_level,
        )
    return ScanRunRead(scan=completed_scan, results=result)


@router.post("/{scan_id}/discover-subdomains", status_code=status.HTTP_202_ACCEPTED)
async def queue_subdomain_discovery(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> dict[str, str]:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id, organization_id=current_user.organization_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    task = discover_scan_subdomains.delay(scan.id)
    return {"status": "queued", "task_id": task.id}


@router.get("/{scan_id}/subdomains", response_model=list[SubdomainRead])
async def read_scan_subdomains(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> list[SubdomainRead]:
    from sqlalchemy import select
    from app.models.scan import Subdomain

    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id, organization_id=current_user.organization_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    result = await db.execute(select(Subdomain).where(Subdomain.scan_id == scan.id).order_by(Subdomain.risk_score.desc().nullslast(), Subdomain.hostname.asc()))
    return list(result.scalars().all())


@router.get("/{scan_id}/attack-surface", response_model=AttackSurfaceGraph)
async def read_attack_surface(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> AttackSurfaceGraph:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id, organization_id=current_user.organization_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return AttackSurfaceGraph(**await build_attack_surface_graph(db, scan.id))


@router.post("/{scan_id}/wordpress-intel", status_code=status.HTTP_202_ACCEPTED)
async def queue_wordpress_intelligence(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> dict[str, str]:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id, organization_id=current_user.organization_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    task = run_wordpress_intelligence.delay(scan.id)
    return {"status": "queued", "task_id": task.id}


@router.get("/{scan_id}/history", response_model=list[ScanHistoryRead])
async def read_scan_history(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> list[ScanHistoryRead]:
    scan = await get_scan(db, scan_id=scan_id, owner_id=current_user.id, organization_id=current_user.organization_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return await list_scan_history(db, scan.id)


@router.post("/{scan_id}/screenshot", status_code=status.HTTP_202_ACCEPTED)
async def queue_scan_screenshot(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> dict[str, str]:
    scan = await get_scan(
        db,
        scan_id=scan_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    task = capture_scan_screenshot.delay(scan.id)
    return {"status": "queued", "task_id": task.id}


@router.get("/{scan_id}/report.pdf")
async def export_scan_report(
    scan_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> Response:
    scan = await get_scan(
        db,
        scan_id=scan_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")

    pdf = build_scan_pdf(scan)
    filename = f"secuscan-{scan.id}.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
