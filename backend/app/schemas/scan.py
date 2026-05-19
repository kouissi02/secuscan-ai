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


class SubdomainRead(BaseModel):
    id: str
    scan_id: str
    hostname: str
    ip_addresses: list[str] | None
    status_code: int | None
    title: str | None
    technologies: list[str] | None
    cloud_provider: str | None
    has_admin_panel: bool
    risk_level: str | None
    risk_score: int | None
    screenshot: str | None
    metadata_json: dict | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AssetRead(BaseModel):
    id: str
    scan_id: str
    asset_type: str
    value: str
    severity: str
    category: str
    metadata_json: dict | None

    model_config = {"from_attributes": True}


class AttackSurfaceNode(BaseModel):
    id: str
    label: str
    type: str
    severity: str
    category: str
    metadata: dict


class AttackSurfaceEdge(BaseModel):
    id: str
    source: str
    target: str
    label: str
    severity: str
    metadata: dict


class AttackSurfaceGraph(BaseModel):
    nodes: list[AttackSurfaceNode]
    edges: list[AttackSurfaceEdge]


class MonitoringCreate(BaseModel):
    scan_id: str
    frequency: str = Field(pattern="^(daily|weekly|monthly)$")
    webhook_url: str | None = None
    slack_webhook_url: str | None = None


class MonitoringRead(MonitoringCreate):
    id: str
    is_active: bool
    already_exists: bool = False
    next_run_at: datetime | None
    owner_id: str
    organization_id: str | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ScanHistoryRead(BaseModel):
    id: str
    scan_id: str
    score: int | None
    grade: str | None
    risk_level: str | None
    asset_count: int
    finding_count: int
    diff: dict | None
    snapshot: dict | None
    created_at: datetime

    model_config = {"from_attributes": True}
