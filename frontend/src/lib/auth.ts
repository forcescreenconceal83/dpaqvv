// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
import type { AuthEntry } from "./auth-routing";
import type { WorkspaceRole } from "@/types";
import { ApiError, request } from "@/lib/http";

export interface SetupStatus {
  needs_setup: boolean;
  signup_mode: "invite_only" | "open";
  providers: { password: boolean; github: boolean };
  email_enabled: boolean;
}

interface Membership {
  id: string;
  name: string;
  slug: string;
  role: WorkspaceRole;
}

export interface Session {
  auth_method: "session" | "dev" | "api_key";
  user: {
    id: string;
    name: string;
    email: string;
    email_verified: boolean;
    is_instance_admin: boolean;
    has_password: boolean;
    github_login: string | null;
    avatar_url: string | null;
  } | null;
  organizations: Membership[];
  active_org: Membership | null;
  csrf_token: string | null;
}

export async function getSession(signal?: AbortSignal): Promise<Session | null> {
  try {
    return await request<Session>("/api/auth/me", { signal });
  } catch (error) {
    if (error instanceof ApiError && error.status === 401) return null;
    throw error;
  }
}

export function getSetupStatus(signal?: AbortSignal) {
  return request<SetupStatus>("/api/auth/setup-status", { signal });
}

export function logout() {
  return request<{ ok: boolean }>("/api/auth/logout", { method: "POST" });
}

/** The backend starts the session with Set-Cookie. Never cache the submitted password. */
export async function authenticate(entry: AuthEntry, form: FormData) {
  const text = (key: string) => String(form.get(key) ?? "");
  const credentials = {
    email: text("email").trim(),
    password: text("password"),
    ...(entry === "/login" ? {} : { name: text("name").trim(), org_name: text("org_name").trim() }),
  };
  await request(`/api/auth${entry}`, { method: "POST", body: JSON.stringify(credentials) });
  // A successful POST alone doesn't confirm that the browser accepted the cookies.
  if ((await getSession())?.auth_method !== "session") {
    throw new ApiError("Allow cookies for this site and sign in again.", "SESSION_NOT_SAVED", 0);
  }
}

export function requestPasswordReset(email: string) {
  return request<{ ok: boolean; email_enabled: boolean }>("/api/auth/password/forgot", {
    method: "POST",
    body: JSON.stringify({ email: email.trim() }),
  });
}

export function resetPassword(token: string, password: string) {
  return request<{ ok: boolean }>("/api/auth/password/reset", {
    method: "POST",
    body: JSON.stringify({ token, password }),
  });
}

export function verifyEmail(token: string) {
  return request<{ ok: boolean }>("/api/auth/verify-email", {
    method: "POST",
    body: JSON.stringify({ token }),
  });
}

export function resendVerification() {
  return request<{ sent: boolean; already_verified: boolean }>("/api/auth/verify-email/resend", {
    method: "POST",
  });
}

export interface InvitePreview {
  org_name: string;
  email: string;
  role: WorkspaceRole;
  expires_at: string;
  account_exists: boolean;
}

export function previewInvite(token: string, signal?: AbortSignal) {
  return request<InvitePreview>("/api/invites/preview", {
    method: "POST", body: JSON.stringify({ token }), signal,
  });
}

export async function acceptInvite(token: string, account?: { name: string; password: string }) {
  const result = await request<{ org_id: string }>("/api/invites/accept", {
    method: "POST", body: JSON.stringify({ token, ...account }),
  });
  // The invitation has been consumed even if the session check fails. Never submit it twice.
  const session = await getSession().catch(() => null);
  return session?.auth_method === "session" && session.active_org?.id === result.org_id;
}

export type GitHubIntent = { intent: "link" } | { intent: "invite"; invite_token: string };

export async function startGitHub(intent: GitHubIntent) {
  const next = intent.intent === "link" ? "/settings/account" : "/app";
  const { authorize_url } = await request<{ authorize_url: string }>("/api/auth/github/start", {
    method: "POST", body: JSON.stringify({ ...intent, next }),
  });
  const url = new URL(authorize_url);
  if (url.origin !== "https://github.com" || url.pathname !== "/login/oauth/authorize") {
    throw new ApiError("Couldn’t start GitHub sign-in. Try again.", "INVALID_PROVIDER_URL", 0);
  }
  return url.href;
}

export interface BrowserSession {
  id: string;
  current: boolean;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  ip_address: string | null;
  user_agent: string | null;
}

export function listSessions(signal?: AbortSignal) {
  return request<BrowserSession[]>("/api/account/sessions", { signal });
}

export function revokeSession(id: string) {
  return request<{ id: string; current: boolean }>(
    `/api/account/sessions/${encodeURIComponent(id)}`, { method: "DELETE" },
  );
}

export function logoutAll() {
  return request<{ ok: boolean; revoked: number }>("/api/auth/logout-all", { method: "POST" });
}

export function changePassword(form: FormData) {
  return request<{ ok: boolean; other_sessions_revoked: number }>("/api/auth/password/change", {
    method: "POST",
    body: JSON.stringify({
      current_password: form.get("current_password") ?? "",
      new_password: form.get("new_password"),
    }),
  });
}

export function disconnectGitHub() {
  return request<{ ok: boolean }>("/api/account/identities/github", { method: "DELETE" });
}

export async function switchOrganization(orgId: string) {
  const result = await request<{ active_org: Membership }>("/api/orgs/switch", {
    method: "POST",
    body: JSON.stringify({ org_id: orgId }),
  });
  if (result.active_org.id !== orgId) {
    throw new ApiError("Couldn’t confirm the active organization.", "ORG_SWITCH_FAILED", 0);
  }
}
