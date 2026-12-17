// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
/** Fixes and pull requests across the organization (backend app/api/routers/fixes.py). */

import { request } from "@/lib/http";
import { TIER2A_LABEL, TIER2B_LABEL } from "@/lib/tier2-stage";

export type FixKind = "tier1" | "tier2a" | "tier2b" | "blocked";
export type FixStatus = "ready" | "pr_open" | "blocked" | "done";

export interface FixItem {
  kind: FixKind;
  status: FixStatus;
  change_id: string;
  title: string;
  pr_url: string;
  files: string[];
  finding_ids: string[];
  detail: string;
  summary?: string;
  switch?: { name?: string; default?: string; how_to_enable?: string };
  sandbox?: string;
  counts?: { verified: number; reverted: number; skipped: number };
  scan_id: string;
  repo_key: string;
  repo_name: string;
  repo_url: string;
  scanned_at: string;
}

export interface FixesPage {
  items: FixItem[];
  counts: Record<FixStatus, number>;
}

// Same switch as api.ts (kept here so this module's pure helpers load without the whole client).
const MOCK = process.env.NODE_ENV === "development" && process.env.NEXT_PUBLIC_USE_MOCK === "true";

const MOCK_FIXES: FixesPage = {
  counts: { ready: 1, pr_open: 1, blocked: 1, done: 0 },
  items: [
    { kind: "tier2b", status: "ready", change_id: "tier2b-jwt-EdDSA", title: "Accept ML-DSA alongside jwt:EdDSA",
      pr_url: "", files: ["pkg/web/auth.go", "pkg/jwk/mldsa.go"], finding_ids: ["fnd_10"], detail: "",
      summary: "Verification accepts Ed25519 and ML-DSA-65; ML-DSA signing stays off until enabled.",
      switch: { name: "SOFT_SERVE_JWT_MLDSA_ENABLED", default: "off" }, sandbox: "4 of 5 checks passed",
      scan_id: "scan_demo1", repo_key: "repo_demo1", repo_name: "acme/gateway", repo_url: "https://github.com/acme/gateway",
      scanned_at: "2026-12-22T10:00:00Z" },
    { kind: "tier1", status: "pr_open", change_id: "", title: "Tier 1 fixes (3 verified)",
      pr_url: "https://github.com/acme/gateway/pull/12", files: ["app/util.py"], finding_ids: ["fnd_01"], detail: "",
      counts: { verified: 3, reverted: 0, skipped: 0 }, scan_id: "scan_demo1", repo_key: "repo_demo1",
      repo_name: "acme/gateway", repo_url: "https://github.com/acme/gateway", scanned_at: "2026-12-22T10:00:00Z" },
    { kind: "blocked", status: "blocked", change_id: "", title: "Tier 2 not applied: ECDH", pr_url: "",
      files: ["deploy/nginx.conf"], finding_ids: ["fnd_11"],
      detail: "Tier 2a, not applied until its preconditions are met. quantumpatch.yaml: set tier2.auto_pr: true",
      scan_id: "scan_demo1", repo_key: "repo_demo1", repo_name: "acme/gateway",
      repo_url: "https://github.com/acme/gateway", scanned_at: "2026-12-22T10:00:00Z" },
  ],
};

export async function getFixes(signal?: AbortSignal): Promise<FixesPage> {
  if (MOCK) return structuredClone(MOCK_FIXES);
  return request<FixesPage>("/api/fixes", { signal });
}

export const STATUS_LABELS: Record<FixStatus, string> = {
  ready: "Ready for a pull request",
  pr_open: "Pull request open",
  blocked: "Not applied",
  done: "Nothing to open",
};

export const KIND_LABELS: Record<FixKind, string> = {
  tier1: "Tier 1",
  tier2a: TIER2A_LABEL,
  tier2b: TIER2B_LABEL,
  blocked: "Tier 2",
};

/** A verified Tier 2 change without its pull request yet: the "Open Tier 2 pull request" button applies. */
export function canOpenTier2(item: Pick<FixItem, "kind" | "status" | "change_id">): boolean {
  return (item.kind === "tier2a" || item.kind === "tier2b") && item.status === "ready" && Boolean(item.change_id);
}

/** Items by repository, keeping the API's order (what to act on first) inside each group. */
export function byRepository(items: FixItem[]): { repo: string; url: string; items: FixItem[] }[] {
  const groups = new Map<string, { repo: string; url: string; items: FixItem[] }>();
  for (const item of items) {
    const group = groups.get(item.repo_key) ?? { repo: item.repo_name, url: item.repo_url, items: [] };
    group.items.push(item);
    groups.set(item.repo_key, group);
  }
  return [...groups.values()];
}

/** One line under a change: what the sandbox showed and how to turn the new code on. */
export function changeNote(item: Pick<FixItem, "kind" | "sandbox" | "switch">): string {
  const parts: string[] = [];
  if (item.sandbox) parts.push(`Sandbox: ${item.sandbox}`);
  if (item.kind === "tier2b" && item.switch?.name) parts.push(`New signing stays off until ${item.switch.name} is turned on`);
  return parts.join(" · ");
}
