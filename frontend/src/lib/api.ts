import { apiBaseUrl } from "@/config/env";
import type { AttackSurfaceGraph, MonitoringSchedule, Scan, ScanHistory, ScanSchedule, Subdomain, User } from "@/types/api";

const tokenStorageKey = "secuscan_ai_token";

type ApiOptions = RequestInit & {
  token?: string | null;
};

async function request<T>(path: string, options: ApiOptions = {}): Promise<T> {
  const headers = new Headers(options.headers);

  if (!(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  if (options.token) {
    headers.set("Authorization", `Bearer ${options.token}`);
  }

  let response: Response;
  try {
    response = await fetch(`${apiBaseUrl}/api/v1${path}`, {
      ...options,
      headers,
    });
  } catch (error) {
    throw new Error(
      `Unable to reach SecuScan AI API at ${apiBaseUrl}. Check that the backend is running and CORS allows the frontend origin.`,
      { cause: error },
    );
  }

  if (!response.ok) {
    let detail = "Request failed";
    try {
      const body = (await response.json()) as { detail?: string | unknown[] };
      detail =
        typeof body.detail === "string"
          ? body.detail
          : JSON.stringify(body.detail ?? detail);
    } catch {
      detail = response.statusText || detail;
    }
    throw new Error(detail);
  }

  return response.json() as Promise<T>;
}

export function getStoredToken() {
  if (typeof window === "undefined") {
    return null;
  }
  return window.localStorage.getItem(tokenStorageKey);
}

export function storeToken(token: string) {
  window.localStorage.setItem(tokenStorageKey, token);
}

export function clearToken() {
  window.localStorage.removeItem(tokenStorageKey);
}

export async function login(email: string, password: string) {
  const form = new URLSearchParams();
  form.set("username", email);
  form.set("password", password);

  return request<{ access_token: string; token_type: string }>("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form,
  });
}

export async function registerUser(input: {
  email: string;
  password: string;
  full_name?: string;
}) {
  return request<User>("/auth/register", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function getCurrentUser(token: string) {
  return request<User>("/users/me", { token });
}

export async function getScans(token: string) {
  return request<Scan[]>("/scans", { token });
}

export async function createScan(
  token: string,
  input: { name: string; target: string; description?: string },
) {
  return request<Scan>("/scans", {
    method: "POST",
    token,
    body: JSON.stringify(input),
  });
}

export async function runSafeScan(token: string, scanId: string) {
  return request<{ scan: Scan; results: Record<string, unknown> }>(
    `/scans/${scanId}/run-safe`,
    {
      method: "POST",
      token,
    },
  );
}

export async function discoverSubdomains(token: string, scanId: string) {
  return request<{ status: string; task_id: string }>(`/scans/${scanId}/discover-subdomains`, {
    method: "POST",
    token,
  });
}

export async function runWordPressIntel(token: string, scanId: string) {
  return request<{ status: string; task_id: string }>(`/scans/${scanId}/wordpress-intel`, {
    method: "POST",
    token,
  });
}

export async function getSubdomains(token: string, scanId: string) {
  return request<Subdomain[]>(`/scans/${scanId}/subdomains`, { token });
}

export async function getAttackSurface(token: string, scanId: string) {
  return request<AttackSurfaceGraph>(`/scans/${scanId}/attack-surface`, { token });
}

export async function getScanHistory(token: string, scanId: string) {
  return request<ScanHistory[]>(`/scans/${scanId}/history`, { token });
}

export async function createMonitoring(
  token: string,
  input: { scan_id: string; frequency: "daily" | "weekly" | "monthly"; webhook_url?: string; slack_webhook_url?: string },
) {
  return request<MonitoringSchedule>("/monitoring/create", {
    method: "POST",
    token,
    body: JSON.stringify(input),
  });
}

export async function getSchedules(token: string) {
  return request<ScanSchedule[]>("/scans/schedules", { token });
}

export async function createSchedule(
  token: string,
  input: { name: string; target: string; frequency: "daily" | "weekly" | "monthly" },
) {
  return request<ScanSchedule>("/scans/schedules", {
    method: "POST",
    token,
    body: JSON.stringify(input),
  });
}

export function scanReportUrl(scanId: string) {
  return `${apiBaseUrl}/api/v1/scans/${scanId}/report.pdf`;
}

export async function downloadScanReport(token: string, scanId: string) {
  const response = await fetch(scanReportUrl(scanId), {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!response.ok) {
    throw new Error(response.statusText || "Unable to export report");
  }
  return response.blob();
}
