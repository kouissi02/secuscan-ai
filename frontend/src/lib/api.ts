import { apiBaseUrl } from "@/config/env";
import type { Scan, User } from "@/types/api";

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
  return request<{ scan: Scan; result: Record<string, unknown> }>(
    `/scans/${scanId}/run-safe`,
    {
      method: "POST",
      token,
    },
  );
}
