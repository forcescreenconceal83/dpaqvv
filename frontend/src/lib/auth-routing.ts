import type { WorkspaceRole } from "@/types";
import type { Session, SetupStatus } from "./auth";

export const personalSettings = [
  { href: "/settings/account", label: "Account" },
  { href: "/settings/security", label: "Security" },
  { href: "/settings/sessions", label: "Sessions" },
] as const;

export function isPersonalSettings(path: string) {
  return personalSettings.some(({ href }) => href === path);
}

const organizationPages = [
  { href: "/settings/members", label: "Members" },
  { href: "/settings/invites", label: "Invitations" },
  { href: "/settings/api-keys", label: "API keys" },
  { href: "/settings/ai-providers", label: "AI providers" },
  { href: "/settings/github", label: "GitHub" },
] as const;

export function organizationSettings(role?: WorkspaceRole) {
  if (!role) return [];
  return role === "owner" || role === "admin" ? organizationPages : organizationPages.slice(0, 1);
}

// Match backend/app/security/permissions.py. The server enforces each write.
export function grantableRoles(role: WorkspaceRole): WorkspaceRole[] {
  if (role === "owner") return ["owner", "admin", "developer", "viewer"];
  if (role === "admin") return ["admin", "developer", "viewer"];
  return [];
}

export function canManageMember(actor: WorkspaceRole, target: WorkspaceRole, ownerCount: number) {
  return grantableRoles(actor).includes(target) && (target !== "owner" || ownerCount > 1);
}

/** Only return to known app routes. Never forward fragments containing invite/reset tokens. */
export function safeNext(value: string | null): string {
  if (value && (isPersonalSettings(value) || value === "/verify-email")) return value;
  if (value && organizationPages.some(({ href }) => href === value)) return value;
  if (!value || !value.startsWith("/") || value.startsWith("//") || /[\\\s#]/.test(value)) return "/app";
  const url = new URL(value, "https://local.invalid");
  if (url.origin !== "https://local.invalid") return "/app";
  if (!/^\/(app(?:\/(?:repos|findings|fixes))?|tls|scan\/[\w-]+)$/.test(url.pathname)) return "/app";
  return url.pathname + url.search;
}

export function authDestination(needsSetup: boolean, next: string) {
  const page = needsSetup ? "/setup" : "/login";
  return page + "?next=" + encodeURIComponent(safeNext(next));
}

/** A new scope remounts the protected subtree, including its query cache and streams. */
export function sessionScope(session: Session) {
  return JSON.stringify([
    session.auth_method,
    session.user?.id,
    session.active_org?.id,
    session.active_org?.role,
  ]);
}

export type AuthEntry = "/setup" | "/login" | "/signup";

/** First-run setup takes priority even on a direct link to registration. */
export function allowedEntry(
  entry: AuthEntry | undefined,
  status: Pick<SetupStatus, "needs_setup" | "signup_mode">,
): AuthEntry {
  if (status.needs_setup) return "/setup";
  if (entry === "/signup" && status.signup_mode === "open") return "/signup";
  return "/login";
}

const githubErrors = new Map([
  ["github_disabled", "GitHub sign-in is disabled on this server."],
  ["github_state_mismatch", "This GitHub request expired or started in another browser. Try again here."],
  ["github_cancelled", "GitHub authorization was cancelled."],
  ["github_failed", "GitHub couldn’t confirm your identity. Try again."],
  ["github_not_linked", "Sign in with your password, then connect GitHub in Account. If invited, reopen the invitation after signing in."],
  ["github_no_verified_email", "Verify your primary email on GitHub before continuing."],
  ["github_link_signed_out", "Your session changed. Sign in to the original account and try again."],
  ["github_linked_elsewhere", "This GitHub account is connected to another QuantumPatch account."],
  ["github_other_account_linked", "A different GitHub account is already connected."],
  ["invite_invalid", "The invitation expired, was revoked or was already used. Ask for a new link."],
  ["invite_email_mismatch", "Reopen the invitation and use the account that matches the invited email."],
  ["signup_invite_only", "Ask an administrator for an invitation before signing up with GitHub."],
  ["account_disabled", "Your account is disabled. Contact an administrator."],
  ["setup_required", "Create the first administrator with a password before using GitHub."],
  ["too_many_attempts", "Too many attempts. Try again later."],
]);

export function githubError(code: string | null) {
  return code ? githubErrors.get(code) : undefined;
}
