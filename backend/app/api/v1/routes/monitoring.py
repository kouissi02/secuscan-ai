from fastapi import APIRouter, HTTPException, status

from app.api.deps import CurrentUser, DbSession
from app.schemas.scan import MonitoringCreate, MonitoringRead
from app.services.easm import create_monitoring_schedule, get_monitoring_schedule, monitoring_read_payload
from app.services.scans import get_scan


router = APIRouter(prefix="/monitoring", tags=["monitoring"])


@router.post("/create", response_model=MonitoringRead, status_code=status.HTTP_201_CREATED)
async def create_monitoring(
    monitoring_in: MonitoringCreate,
    db: DbSession,
    current_user: CurrentUser,
) -> dict:
    scan = await get_scan(
        db,
        scan_id=monitoring_in.scan_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    schedule, already_exists = await create_monitoring_schedule(
        db,
        scan,
        monitoring_in.frequency,
        current_user.id,
        current_user.organization_id,
        monitoring_in.webhook_url,
        monitoring_in.slack_webhook_url,
    )
    return monitoring_read_payload(schedule, already_exists)


@router.get("/{monitoring_id}", response_model=MonitoringRead)
async def read_monitoring(
    monitoring_id: str,
    db: DbSession,
    current_user: CurrentUser,
) -> MonitoringRead:
    schedule = await get_monitoring_schedule(
        db,
        monitoring_id,
        owner_id=current_user.id,
        organization_id=current_user.organization_id,
    )
    if schedule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Monitoring schedule not found")
    return schedule
