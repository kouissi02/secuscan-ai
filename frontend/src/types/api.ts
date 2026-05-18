export type User = {
  id: string;
  email: string;
  full_name: string | null;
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
  result: Record<string, unknown> | null;
  error: string | null;
  owner_id: string;
  created_at: string;
  updated_at: string;
};
