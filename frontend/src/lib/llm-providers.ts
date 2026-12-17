// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
/** Bring your own AI key: an organization's AI providers and monthly AI budget (backend app/api/routers/llm.py). */

import { request } from "@/lib/http";

export type ProviderRole = "primary" | "fallback";

export interface Preset {
  id: string;
  label: string;
  base_url: string;
}

export interface Provider {
  id: string;
  role: ProviderRole;
  preset: string;
  label: string;
  base_url: string;
  has_key: boolean;
  key_last4: string;
  fast_model: string;
  strong_model: string;
  fast_input_cost_per_1m: number;
  fast_output_cost_per_1m: number;
  strong_input_cost_per_1m: number;
  strong_output_cost_per_1m: number;
  requests_per_minute?: number;   // the provider's limits (0 = none); older API responses omit them
  tokens_per_minute?: number;
  max_concurrency?: number;
  last_tested_at: string | null;
  last_test_ok: boolean | null;
  last_test_message: string | null;
}

export interface LlmSettings {
  providers: Provider[];
  in_use: { source: "org" | "platform" | "none"; model: string; reason: string; budget_usd: number | null };
  budget: { monthly_budget_usd: number; plan_budget_usd: number; spent_this_month_usd: number };
  server: { can_store_keys: boolean; platform_key_available: boolean; private_urls_allowed: boolean };
}

/** What the add / edit form sends. `api_key` undefined on edit keeps the stored key. */
export interface ProviderInput {
  role?: ProviderRole;
  preset: string;
  label: string;
  base_url: string;
  api_key?: string;
  fast_model: string;
  strong_model: string;
  fast_input_cost_per_1m?: number;
  fast_output_cost_per_1m?: number;
  strong_input_cost_per_1m?: number;
  strong_output_cost_per_1m?: number;
  requests_per_minute?: number;
  tokens_per_minute?: number;
  max_concurrency?: number;
}

const base = "/api/orgs/current/llm";

export const getLlmSettings = (signal?: AbortSignal) => request<LlmSettings>(base, { signal });
export const listPresets = (signal?: AbortSignal) => request<Preset[]>("/api/llm/presets", { signal });
export const addProvider = (body: ProviderInput) =>
  request<Provider>(`${base}/providers`, { method: "POST", body: JSON.stringify(body) });
export const updateProvider = (id: string, body: Partial<ProviderInput>) =>
  request<Provider>(`${base}/providers/${encodeURIComponent(id)}`, { method: "PATCH", body: JSON.stringify(body) });
export const removeProvider = (id: string) =>
  request(`${base}/providers/${encodeURIComponent(id)}`, { method: "DELETE" });
export const testProvider = (id: string) =>
  request<{ ok: boolean; message: string }>(`${base}/providers/${encodeURIComponent(id)}/test`, { method: "POST" });
export const setBudget = (monthly_budget_usd: number) =>
  request<{ monthly_budget_usd: number }>(`${base}/budget`, { method: "PUT", body: JSON.stringify({ monthly_budget_usd }) });

const COSTS = ["fast_input_cost_per_1m", "fast_output_cost_per_1m", "strong_input_cost_per_1m",
  "strong_output_cost_per_1m"] as const;

export const LIMITS = ["requests_per_minute", "tokens_per_minute", "max_concurrency"] as const;

/** The form's fields as the API wants them. Editing: an empty key field keeps the stored key. */
export function providerInput(form: FormData, editing: boolean): ProviderInput {
  const text = (name: string) => String(form.get(name) ?? "").trim();
  const input: ProviderInput = {
    preset: text("preset") || "custom",
    label: text("label"),
    base_url: text("base_url"),
    fast_model: text("fast_model"),
    strong_model: text("strong_model") || text("fast_model"),
  };
  const key = text("api_key");
  if (key || !editing) input.api_key = key;
  for (const name of COSTS) {
    const raw = text(name);
    if (raw !== "") input[name] = Number(raw);
  }
  for (const name of LIMITS) {
    const raw = text(name);
    if (raw !== "") input[name] = Math.max(0, Math.trunc(Number(raw)) || 0);
  }
  return input;
}

/** The provider's limits in words, or "" when it has none. */
export function limitsText(p: Pick<Provider, (typeof LIMITS)[number]>): string {
  const parts: string[] = [];
  if (p.requests_per_minute) parts.push(`${p.requests_per_minute} requests/min`);
  if (p.tokens_per_minute) parts.push(`${p.tokens_per_minute.toLocaleString("en-US")} tokens/min`);
  if (p.max_concurrency) parts.push(p.max_concurrency === 1 ? "one call at a time" : `${p.max_concurrency} calls at once`);
  return parts.length ? `Paced: ${parts.join(", ")}` : "";
}

export function usd(value: number) {
  return `$${value.toFixed(value !== 0 && value < 1 ? 4 : 2)}`;
}

/** One line about the AI the organization's scans use right now. */
export function inUseText(s: LlmSettings): string {
  const { in_use: use } = s;
  if (use.source === "org") return `Scans use your provider (${use.model.split(" via ")[0]}).`;
  if (use.source === "platform") return `Scans use this server's AI (${use.model.split(" via ")[0]}), within your plan's budget.`;
  return `Scans run without AI (${use.reason}): local heuristics and codemods only.`;
}

/** The budget line: what's spent this month against which cap. */
export function budgetText(s: LlmSettings): string {
  const spent = usd(s.budget.spent_this_month_usd);
  const cap = s.in_use.budget_usd;
  if (s.in_use.source === "none") {
    return s.in_use.reason.includes("budget") ? `${spent} spent this month: the budget is used up.` : `${spent} spent this month.`;
  }
  if (cap == null) return `${spent} spent this month, no cap on your own key.`;
  return `${spent} of ${usd(cap)} spent this month.`;
}

/** Status of the last connection test. */
export function testStatus(p: Pick<Provider, "last_test_ok" | "last_tested_at">): { text: string; tone: "ok" | "bad" | "muted" } {
  if (p.last_test_ok === true) return { text: "Connection works", tone: "ok" };
  if (p.last_test_ok === false) return { text: "Connection failed", tone: "bad" };
  return { text: "Not tested", tone: "muted" };
}
