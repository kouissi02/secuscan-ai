export type User = {
  id: string;
  email: string;
  full_name: string | null;
  role: "owner" | "admin" | "analyst" | "viewer";
  organization_id: string | null;
  is_active: boolean;
  is_superuser: boolean;
  created_at: string;
  updated_at: string;
};

export type ScanStatus =
  | "pending"
  | "queued"
  | "running"
  | "completed"
  | "failed"
  | "canceled";

export type Scan = {
  id: string;
  name: string;
  target: string;
  description: string | null;
  status: ScanStatus;
  results: Record<string, unknown> | null;
  result?: Record<string, unknown> | null;
  score: number | null;
  grade: string | null;
  risk_level: string | null;
  error: string | null;
  owner_id: string;
  organization_id: string | null;
  created_at: string;
  updated_at: string;
};

export type ScanSchedule = {
  id: string;
  name: string;
  target: string;
  frequency: "daily" | "weekly" | "monthly";
  is_active: boolean;
  next_run_at: string | null;
  owner_id: string;
  organization_id: string | null;
  created_at: string;
  updated_at: string;
};

export type Finding = {
  title?: string;
  severity?: "critical" | "high" | "medium" | "low" | "info";
  category?: string;
  description?: string;
  evidence?: string | null;
  recommendation?: string;
};

export type Subdomain = {
  id: string;
  scan_id: string;
  hostname: string;
  ip_addresses: string[] | null;
  status_code: number | null;
  title: string | null;
  technologies: string[] | null;
  cloud_provider: string | null;
  has_admin_panel: boolean;
  risk_level: string | null;
  risk_score: number | null;
  screenshot: string | null;
  metadata_json: Record<string, unknown> | null;
  created_at: string;
  updated_at: string;
};

export type AttackSurfaceNode = {
  id: string;
  label: string;
  type: string;
  severity: string;
  category: string;
  metadata: Record<string, unknown>;
};

export type AttackSurfaceEdge = {
  id: string;
  source: string;
  target: string;
  label: string;
  severity: string;
  metadata: Record<string, unknown>;
};

export type AttackSurfaceGraph = {
  nodes: AttackSurfaceNode[];
  edges: AttackSurfaceEdge[];
};

export type ScanHistory = {
  id: string;
  scan_id: string;
  score: number | null;
  grade: string | null;
  risk_level: string | null;
  asset_count: number;
  finding_count: number;
  diff: Record<string, unknown> | null;
  snapshot: Record<string, unknown> | null;
  created_at: string;
};

export type MonitoringSchedule = {
  id: string;
  scan_id: string;
  frequency: "daily" | "weekly" | "monthly";
  webhook_url: string | null;
  slack_webhook_url: string | null;
  is_active: boolean;
  already_exists?: boolean;
  next_run_at: string | null;
  owner_id: string;
  organization_id: string | null;
  created_at: string;
  updated_at: string;
};
