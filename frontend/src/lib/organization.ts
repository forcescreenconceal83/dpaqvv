// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import type { WorkspaceRole } from "@/types";
import { request } from "@/lib/http";

export interface Member {
  user_id: string;
  email: string;
  name: string;
  role: WorkspaceRole;
  is_active: boolean;
  joined_at: string;
}

export interface Invitation {
  id: string;
  email: string;
  role: WorkspaceRole;
  created_at: string;
  expires_at: string;
}

const members = "/api/orgs/current/members";
const invites = "/api/orgs/current/invites";

export function listMembers(signal?: AbortSignal) {
  return request<Member[]>(members, { signal });
}

export function changeRole(userId: string, role: WorkspaceRole) {
  return request(`${members}/${encodeURIComponent(userId)}`, {
    method: "PATCH", body: JSON.stringify({ role }),
  });
}

export function removeMember(userId: string) {
  return request(`${members}/${encodeURIComponent(userId)}`, { method: "DELETE" });
}

export function leaveOrganization() {
  return request("/api/orgs/current/leave", { method: "POST" });
}

export function listInvitations(signal?: AbortSignal) {
  return request<Invitation[]>(invites, { signal });
}

export function inviteMember(email: string, role: WorkspaceRole) {
  return request<Invitation & { invite_url: string; email_sent: boolean }>(invites, {
    method: "POST", body: JSON.stringify({ email: email.trim(), role }),
  });
}

export function revokeInvitation(id: string) {
  return request(`${invites}/${encodeURIComponent(id)}`, { method: "DELETE" });
}
