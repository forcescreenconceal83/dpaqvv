import type { Finding } from "@/types";
import { TIER2A_LABEL } from "@/lib/tier2-stage";

export const dimensions = ["status", "severity", "wave", "tier", "repo", "algorithm"] as const;
export type Dimension = (typeof dimensions)[number];
export const sorts = ["risk", "severity", "wave", "file", "algorithm", "repo"] as const;
export const options = {
  status: ["open", "fixed", "suppressed", "dismissed"],
  severity: ["critical", "high", "medium", "low"],
  wave: ["1", "2", "3"],
  tier: ["tier_1_auto", "tier_2a", "tier_2_review", "tier_2c"],
} as const;
export type OrgFinding = Finding & {
  status: (typeof options.status)[number];
  tier: (typeof options.tier)[number];
  repo_key: string;
  repo_id: string | null;
  repo_url: string;
  repo_name: string;
  scanned_at: string;
};
export type FindingsPage = {
  items: OrgFinding[];
  total: number;
  limit: number;
  offset: number;
  facets: Record<Dimension, Record<string, number>>;
  repositories: {
    key: string;
    repo_id: string | null;
    name: string;
    repo_url: string;
    scan_id: string;
    scanned_at: string;
  }[];
};

export function labelFor(key: Dimension, value: string) {
  if (key === "wave") return "Wave " + value;
  if (key === "tier")
    return value === "tier_1_auto"
      ? "Tier 1 · auto"
      : value === "tier_2c"
        ? "Tier 2c · migrate"
        : value === "tier_2a"
          ? TIER2A_LABEL
          : "Tier 2 · review";
  if (key === "repo" || key === "algorithm") return value;
  return value.charAt(0).toUpperCase() + value.slice(1);
}

// An explicit "all" keeps an unfiltered URL distinct from the initial open queue.
export function findingsParams(search: string) {
  const raw = new URLSearchParams(search),
    params = new URLSearchParams();
  for (const key of dimensions) {
    const values = [...new Set(raw.getAll(key))].filter(
      (v) => v && (key === "repo" || key === "algorithm" || options[key].some((o) => o === v)),
    );
    for (const value of values.slice(0, 50)) params.append(key, value);
  }
  if (!params.has("status") && !raw.getAll("status").includes("all")) params.set("status", "open");
  const q = raw.get("q")?.trim().slice(0, 200);
  if (q) params.set("q", q);
  const sort = raw.get("sort");
  if (sort && sorts.some((o) => o === sort)) params.set("sort", sort);
  const offset = Number(raw.get("offset"));
  if (Number.isInteger(offset) && offset > 0 && offset <= 1000000) params.set("offset", String(offset));
  return params;
}

export function findingsUrl(current: URLSearchParams, key: Dimension | "q" | "sort" | "offset", value: string) {
  const next = new URLSearchParams(current);
  next.delete("offset");
  if (key === "q" || key === "sort" || key === "offset") {
    if (value) next.set(key, value);
    else next.delete(key);
  } else if (next.getAll(key).includes(value)) next.delete(key, value);
  else next.append(key, value);
  if (!next.has("status")) next.set("status", "all");
  return "/app/findings?" + next;
}
