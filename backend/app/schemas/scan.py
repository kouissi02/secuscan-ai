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
    result: dict | None
    error: str | None
    owner_id: str
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ScanRunRead(BaseModel):
    scan: ScanRead
    result: dict
