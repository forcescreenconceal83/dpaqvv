# QuantumPatch — Frontend ↔ Backend API Contract

Base URL (local): `http://localhost:8000`.
CORS origins are an exact allowlist set via `ALLOWED_ORIGINS` (see `backend/.env.example`).

All non-2xx responses ALWAYS return:
```json
{ "detail": "Human-readable message for sonner toast", "code": "ERROR_CODE" }
```

API keys (`X-API-Key`) carry scopes that narrow them below their role: `read` (view), `scan` (scans, TLS checks,
suppressions, AI questions), `fix` (fixes, refine, PRs), `manage` (repositories, members, keys, AI providers,
settings), or `*`. Every scope includes `read`. A missing scope is `403 SCOPE_MISSING`. `POST /api/api-keys`
takes `scopes` (default `["read","scan","fix"]`; unknown names `400 INVALID_SCOPES`; a key can't create a key
with scopes it lacks, `403 SCOPE_TOO_HIGH`). Signed-in users and dev mode aren't limited by scopes.

Any request whose body is over `QP_MAX_BODY_BYTES` (default 1 MiB; webhooks `QP_MAX_WEBHOOK_BYTES`, 25 MiB)
gets `413 PAYLOAD_TOO_LARGE`.

---

## 1. Endpoints Quick Reference

| Method & Route | Status | Purpose |
| :--- | :--- | :--- |
| `GET /` · `GET /health` · `GET /api/health` | `200` | Backend & LLM readiness check |
| `POST /api/scans` | `202` | Start Graph 1 scan (`{ repo_url, compliance_profile, data_shelf_life_years }`) → `{ scan_id, status }`. `429 TOO_MANY_ACTIVE_SCANS` when the org already has `QP_MAX_ACTIVE_SCANS_PER_ORG` (default 5) scans queued or running |
| `GET /api/scans` | `200` | Scan history list (`ScanSummary[]`) for launcher + SQLite replay |
| `GET /api/scans/{id}/stream` | `200` | Native `EventSource` SSE stream (`TraceEvent` JSON); replays SQLite events then streams live until `scan_complete` |
| `GET /api/scans/{id}` | `200` | Full dashboard + drawer payload (`ScanDetail`: scores, `metrics_json`, Waves 1–3, `findings[]` with valid `difflib` `patch_diff`) |
| `POST /api/scans/{id}/fix` | `202` | Enqueue Graph 2 Auto-Fix & Self-Verify → `{ scan_id, status: "fixing" }` (results via `/stream` or `/events` + `GET /api/scans/{id}`) |
| `GET /api/scans/{id}/cbom` | `200` | CycloneDX 1.6 JSON (`{ scan_id, cbom }`, includes `nistQuantumSecurityLevel`) |
| `POST /api/scans/{id}/pr` | `200` | Open live GitHub PR → `{ scan_id, pr_url, branch_name, title }`. With the GitHub App configured: `409 GITHUB_APP_NOT_INSTALLED` (install the App on the repo), `403 GITHUB_APP_NOT_LINKED` (installation not connected to this org: Settings > GitHub, or `python -m app.vcs link owner/repo --org <org>`), `502`/`500 GITHUB_APP_AUTH_FAILED` (App credentials rejected or half configured). App mode never forks |
| `POST /api/scans/{id}/tier2-pr` | `200` | Body `{ change: "tier2a-<12 hex>" \| "tier2b-<jwt\|raw>-<EdDSA\|RSA\|ECDSA>" }`. Opens a separate PR for a verified Tier 2a config change or Tier 2b signature-protocol change (saved in `.git/quantumpatch/` by the fix run; the workspace stays clean) → `{ scan_id, pr_url, branch_name, title }`; every matching finding's `verification_json.pr_url` is set. `409 NOTHING_TO_PR` (no verified change), `409 BASE_CHANGED` (those files changed on the default branch since the scan: rescan), `422 INVALID_CHANGE`, plus the GitHub App errors above |
| `PATCH /api/scans/{id}/profile` *(stretch)* | `200` | Switch `NIST_PQC` / `CNSA_2_0` / `EU_PQC` + `data_shelf_life_years` slider → rescored `ScanDetail` |
| `POST /api/scans/{id}/findings/{fid}/refine` *(stretch)* | `200` | AI Patch Refiner (`{ instruction }`) → updated `Finding` |
| `POST /api/tls-check` *(stretch)* | `200` | Live TLS 1.3 + hybrid PQC probe (`{ domain, port }`) → `TLSProbeResult` |
| `GET /api/tls-probes` *(stretch)* | `200` | Recent persisted live TLS probe history (`TLSProbeResult[]`) |
| `GET /api/scans/{id}/ci-config` *(stretch)* | `200` | GitHub Actions YAML + README badge (`{ scan_id, workflow_yaml, badge_markdown }`) |
| `GET /api/scans/{id}/dependencies` *(stretch)* | `200` | Crypto dependency & lockfile PQC audit (`summary` + per-package PQC status) |
| `GET /api/scans/{id}/report` *(stretch)* | `200` | Executive PQC + Mosca HNDL report (`?format=json` or `?format=markdown` download) |
| `GET /api/scans/compare?a={id1}&b={id2}` *(stretch)* | `200` | Side-by-side scan comparison (scores, finding deltas, FP %, cost, latency) |
| `POST /api/scans/{id}/ask` *(stretch)* | `200` | Scan-grounded AI PQC Q&A (`{ question }` → `{ answer, citations, cost_usd }`); `scans:run` (spends the AI budget, so not viewers) |
| `PATCH /api/orgs/current/plan` · `POST /api/orgs` with a `plan` other than `free` | `200` / `201` | Plans set server-paid AI budgets and quotas: only the server's administrator (`is_instance_admin`, or dev mode) may choose them; others get `403 PLAN_CHANGE_FORBIDDEN` |
| *(Finding fields)* | | Every finding also carries `tier2_class` (`config` = Tier 2a, `in_repo` = 2b, `cross_boundary` = 2c, or `""`), `tier2_reason`, and `tier2_preconditions` (`{ id, label, status: met / unmet / unknown, detail, unlock }[]`, for 2a/2b). A verified Tier 2a fix (isolated: syntax + re-scan + sandbox, saved for its own PR, workspace restored) has `verification_json.tier2_auto: true` and `change_id: "tier2a-<12 hex>"`; one kept for review has `skipped: true` and a `skip_reason` listing what's missing; a failed/reverted one has `reverted: true` and no `change_id`. `GET /api/findings` `tier=tier_2c` includes key and certificate material. A Tier 2b finding (`tier2_class: in_repo`) after a fix run has `verification_json.tier2_agent: true` with `change_id` (`"tier2b-<kind>-<family>"`), `protocol`, `summary`, `switch`, `changed_files`, `attempts`, `sandbox_status`, and the whole change in `patch_diff`; or `skipped` + `skip_reason` (preconditions unmet, no AI provider, sandbox off, or no attempt passed). Once either PR is opened, matching findings carry `verification_json.pr_url`. |
| `GET /api/findings` | `200` | Findings across the org's repos (each repo's latest finished scan). Filters, repeatable (OR within, AND across): `repo` (repo key), `wave` 1-3, `severity`, `tier` (`tier_1_auto` / `tier_2a` / `tier_2_review` / `tier_2c`), `status` (`open` / `fixed` / `suppressed` / `dismissed`), `algorithm`; `q` (path or algorithm substring); `sort` (`risk` default, `severity`, `wave`, `file`, `algorithm`, `repo`); `limit` ≤ 200, `offset`. → `{ items: (Finding & { status, tier, repo_key, repo_id, repo_url, repo_name, scanned_at })[], total, limit, offset, facets: { repo, wave, severity, tier, status, algorithm: { value: count } }, repositories: { key, repo_id, name, repo_url, scan_id, scanned_at }[] }`. `400 INVALID_FILTER` |
| `GET /api/fixes` | `200` | Fixes and pull requests from each repo's latest finished scan (current org; `org:read`): `{ items: [{ kind: "tier1" \| "tier2a" \| "tier2b" \| "blocked", status: "ready" \| "pr_open" \| "blocked" \| "done", change_id, title, pr_url, files, finding_ids, detail, summary?, switch?, sandbox?, counts?, scan_id, repo_key, repo_name, repo_url, scanned_at }], counts }`. Ready items first. A ready tier2a/tier2b item opens with `POST /api/scans/{scan_id}/tier2-pr` `{ change: change_id }` |
| `GET /api/llm/presets` | `200` | OpenAI-compatible provider presets (`{ id, label, base_url }[]`) |
| `GET /api/orgs/current/llm` | `200` | AI providers (keys masked: `has_key`, `key_last4`), the AI in use now (`in_use`: source `org` / `platform` / `none`, model, reason), monthly budget and spend, server capabilities (`can_store_keys`, `platform_key_available`, `private_urls_allowed`) |
| `POST /api/orgs/current/llm/providers` | `201` | Add the `primary` or `fallback` provider (`{ role, preset, label, base_url, api_key, fast_model, strong_model, *_cost_per_1m, requests_per_minute, tokens_per_minute, max_concurrency }` (limits: 0 = none; calls wait for room within them)); `llm:manage` (owner, admin). `400 LLM_URL_NOT_ALLOWED`, `409 PROVIDER_EXISTS`, `503 MASTER_KEY_MISSING` |
| `PATCH /api/orgs/current/llm/providers/{id}` | `200` | Change settings; `api_key` omitted keeps the key, `""` removes it |
| `DELETE /api/orgs/current/llm/providers/{id}` | `200` | Remove a provider (the fallback before the primary) |
| `POST /api/orgs/current/llm/providers/{id}/test` | `200` | One-word request to the fast and strong models → `{ ok, message }` (the key is never echoed) |
| `GET /api/github/installations` | `200` | `{ app_configured, connect_available, installations: [{ id, installation_id, account_login, account_type }] }` for the current org |
| `POST /api/github/installations/connect` | `200` | Signed-in owner/admin only (not API keys): `{ url }` to install or configure the App on GitHub. `404 GITHUB_APP_CONNECT_DISABLED` without the App's client ID/secret |
| `GET /api/github/installations/callback` | `302` | GitHub's Setup and Callback URL. Verifies the flow cookie, signs the person in to GitHub with the App, and connects the installation only if they control its account (their own, or GitHub org owner). Lands on `/settings/github?connected=<login>` or `?error=<code>` (`github_app_not_yours`, `github_app_not_admin`, `github_app_linked_elsewhere`, `github_state_mismatch`, `github_signed_out`, `github_failed`, `github_cancelled`) |
| `DELETE /api/github/installations/{id}` | `200` | Disconnect (the App stays installed on GitHub); `404 INSTALLATION_NOT_FOUND` for another org's |
| `POST /api/webhooks/github` | `202` | Signed GitHub webhooks. `installation` events never connect anything (`deleted` disconnects); pushes and PRs from unconnected installations are ignored |
| `PUT /api/orgs/current/llm/budget` | `200` | Monthly AI cap (`{ monthly_budget_usd }`, 0 = no cap on the org's own key); `org:manage` (owner) |

---

## 2. Exact TypeScript Types (`frontend/src/types.ts`)

```ts
export type ScanStatus = "queued" | "scanning" | "analyzing" | "fixing" | "done" | "error";

export type TraceEventType =
  | "stage"
  | "thought"
  | "tool_call"
  | "observation"
  | "finding_verdict"
  | "fix_status"
  | "scan_complete"
  | "error";

export type FixTier = "tier_1_auto" | "tier_2_review";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type ComplianceProfile = "NIST_PQC" | "CNSA_2_0" | "EU_PQC";

export interface APIError {
  detail: string;
  code: string;
}

export interface ScanCreateRequest {
  repo_url: string;
  compliance_profile?: ComplianceProfile;
  data_shelf_life_years?: number;
}

export interface ScanCreateResponse {
  scan_id: string;
  status: ScanStatus;
}

export interface TraceEvent {
  id: number | null;
  scan_id: string;
  event_type: TraceEventType;
  stage: string;
  tool_name: string | null;
  message: string;
  payload_json: Record<string, unknown>;
  created_at: string;
}

export interface VerificationResult {
  syntax_ok?: boolean;
  rescan_clean?: boolean;
  attempts?: number;
  errors?: string[];
  reverted?: boolean;
}

export interface Finding {
  id: string;
  scan_id: string;
  file_path: string;
  line_start: number;
  line_end: number;
  language: string;
  algorithm: string;
  standard_ref: string;
  is_false_positive: boolean;
  severity: Severity;
  migration_wave: 1 | 2 | 3;
  vulnerability_score: number;
  urgency_score: number;
  exposure_score: number;
  risk_score: number;
  data_context: string;
  ai_reasoning: string;
  code_snippet: string;
  fix_tier: FixTier;
  recommended_target: string;
  patch_diff: string; // Always valid unified diff (difflib.unified_diff) for diff2html
  verification_json: VerificationResult;
}

export interface ScanMetrics {
  total_candidates: number;
  confirmed_findings: number;
  false_positives: number;
  fp_reduction_pct: number;
  total_cost_usd: number;
  latency_ms: number;
}

export interface ScanSummary {
  id: string;
  repo_url: string;
  status: ScanStatus;
  compliance_profile: string;
  data_shelf_life_years: number;
  before_score: number | null;
  after_score: number | null;
  metrics_json: ScanMetrics;
  pr_url: string | null;
  error_message: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanDetail extends ScanSummary {
  repo_local_path: string | null;
  cbom_json: Record<string, unknown> | null;
  findings: Finding[];
}

export interface FixResponse {
  scan_id: string;
  syntax_ok: boolean;
  rescan_clean: boolean;
  before_score: number | null;
  after_score: number | null;
  fixed_count: number;
  findings: Finding[];
}
```

---

## 3. Native `EventSource` Example (Live Trace & Fix Progress)

```ts
const es = new EventSource(`${API_BASE}/api/scans/${scanId}/stream`);
es.onmessage = (e) => {
  const evt: TraceEvent = JSON.parse(e.data);
  appendTrace(evt);
  if (evt.event_type === "scan_complete" || evt.event_type === "error") {
    es.close();
    refetchScanDetail();
  }
};
```

- When opening `/stream` during `POST /api/scans/{id}/fix`, the backend detects `status === "fixing"` (or pass `?mode=fix`), skips replaying Graph 1's old `scan_complete` frame, and streams live `fix_status` events with `payload_json`:
  - `patching`: `{ finding_id, file_path, status: "patching", attempt }`
  - `verified`: `{ finding_id, file_path, status: "verified", syntax_ok: true, rescan_clean: true, self_healed: boolean, attempt }`
  - `retry`: `{ finding_id, file_path, status: "retry", syntax_ok, rescan_clean, attempt, errors }`
  - `failed`: `{ finding_id, file_path, status: "failed", reverted?: true, errors? }`

---

## 4. MCP Server CLI (`stdio` JSON-RPC 2.0)

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.mcp_server
```
Exposes `quantumpatch_scan_repo`, `quantumpatch_auto_fix`, `quantumpatch_probe_tls`, and `quantumpatch_audit_dependencies`.
