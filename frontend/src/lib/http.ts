// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import type { APIError } from "@/types";

export const SESSION_INVALID = "qp:session-invalid";

export class ApiError extends Error implements APIError {
  readonly detail: string;
  readonly code: string;
  readonly status: number;

  constructor(detail: string, code: string, status: number) {
    super(detail);
    this.name = "ApiError";
    this.detail = detail;
    this.code = code;
    this.status = status;
  }
}

/** Read the current token on each write, including after a session changes. */
function csrfToken(): string | undefined {
  if (typeof document === "undefined") return;
  return document.cookie.match(/(?:^|;\s*)qp_csrf=([^;]+)/)?.[1];
}

export async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (!path.startsWith("/api/")) throw new TypeError("Expected a local /api/ path");

  const headers = new Headers(init.headers);
  if (init.body != null && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (!["GET", "HEAD", "OPTIONS"].includes((init.method ?? "GET").toUpperCase())) {
    const token = csrfToken();
    if (token) headers.set("X-CSRF-Token", token);
  }

  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers,
      mode: "same-origin",
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError("Could not reach the backend.", "NETWORK", 0);
  }
  if (!res.ok) {
    // Include direct requests and trace polling, but never loop on /me or failed logins.
    if (res.status === 401 && !path.startsWith("/api/auth/") && typeof window !== "undefined") {
      window.dispatchEvent(new Event(SESSION_INVALID));
    }
    const body = await res.json().catch(() => null);
    throw new ApiError(
      typeof body?.detail === "string" ? body.detail : res.statusText || "Request failed",
      typeof body?.code === "string" ? body.code : `HTTP_${res.status}`,
      res.status,
    );
  }
  return res.json() as Promise<T>;
}
