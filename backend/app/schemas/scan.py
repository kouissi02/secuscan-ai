from datetime import datetime

from pydantic import BaseModel, Field

from app.models.scan import ScanStatus


class ScanBase(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    target: str = Field(min_length=1, max_length=2048)
    description: str | None = None


class ScanCreate(ScanBase):
    pass


class ScanRead(ScanBase):
    id: str
    status: ScanStatus
    results: dict | None
    score: int | None
    grade: str | None
    risk_level: str | None
    error: str | None
    owner_id: str
    organization_id: str | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ScanRunRead(BaseModel):
    scan: ScanRead
    results: dict


class ScanScheduleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    target: str = Field(min_length=1, max_length=2048)
    frequency: str = Field(pattern="^(daily|weekly|monthly)$")


class ScanScheduleRead(ScanScheduleCreate):
    id: str
    is_active: bool
    next_run_at: datetime | None
    owner_id: str
    organization_id: str | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}
