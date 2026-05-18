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
