/** Connecting the GitHub App to the organization (backend app/api/routers/github_app.py). */

import { request } from "@/lib/http";

export interface Installation {
  id: string;
  installation_id: number;
  account_login: string;
  account_type: string;
  created_at?: string;
}

export interface GitHubAppStatus {
  app_configured: boolean;
  connect_available: boolean;
  installations: Installation[];
}

export const getGitHubApp = (signal?: AbortSignal) =>
  request<GitHubAppStatus>("/api/github/installations", { signal });

export const startConnect = () =>
  request<{ url: string }>("/api/github/installations/connect", { method: "POST" });

export const disconnectInstallation = (id: string) =>
  request<{ ok: boolean }>(`/api/github/installations/${encodeURIComponent(id)}`, { method: "DELETE" });

const errors: Record<string, string> = {
  github_state_mismatch: "This GitHub request expired or started in another browser. Try again here.",
  github_cancelled: "GitHub didn’t finish connecting. Nothing was changed.",
  github_signed_out: "You were signed out, or switched accounts, while on GitHub. Sign in and try again.",
  github_failed: "GitHub didn’t confirm who you are. Try again.",
  github_bad_installation: "GitHub sent back an invalid installation. Try again.",
  github_app_connect_disabled: "Connecting GitHub isn’t set up on this server.",
  github_app_not_yours: "That installation isn’t on your GitHub account. Ask its owner to connect it.",
  github_app_not_admin: "Only an owner of that GitHub organization can connect it to QuantumPatch.",
  github_app_linked_elsewhere: "That installation is already connected to another QuantumPatch organization.",
};

/** What to tell the person after GitHub sends them back (`?connected=login` or `?error=code`). */
export function returnMessage(search: string): { ok: boolean; text: string } | null {
  const params = new URLSearchParams(search);
  const connected = params.get("connected");
  if (connected !== null) return { ok: true, text: `Connected GitHub${connected ? ` (${connected})` : ""}.` };
  const code = params.get("error");
  if (code === null) return null;
  return { ok: false, text: errors[code] ?? "Connecting GitHub didn’t work. Try again." };
}
