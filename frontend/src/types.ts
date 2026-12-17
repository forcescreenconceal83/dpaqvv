/**
 * Shared API contracts. Mirrors backend/app/schemas.py field-for-field
 * Keep both files in sync when changing either.
 *
 * Python datetime fields arrive as ISO-8601 strings over JSON.
 */

export type ISODateString = string;

export type ScanStatus =
  | "queued"
  | "scanning"
  | "analyzing"
  | "fixing"
  | "done"
  | "error";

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

export type MigrationWave = 1 | 2 | 3;

/** Every non-2xx response body. Feed straight into a sonner toast. */
export interface APIError {
  detail: string;
  code: string;
}

export interface ScanCreateRequest {
  repo_url: string;
  /** Defaults to "NIST_PQC" server-side. Typed as string to match backend. */
  compliance_profile?: ComplianceProfile | string;
  /** 1–50, defaults to 10. */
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
  created_at: ISODateString;
}

export interface Tier2Precondition {
  id: string;
  label: string;
  status: "met" | "unmet" | "unknown";
  detail: string;
  unlock: string;
}

export interface VerificationResult {
  tier2_auto?: boolean;
  tier2_agent?: boolean;
  change_id?: string;
  pr_url?: string;
  protocol?: string;
  summary?: string;
  switch?: { name: string; default: string; how_to_enable: string };
  changed_files?: string[];
  sandbox_status?: SandboxStatus;
  syntax_ok: boolean;
  rescan_clean: boolean;
  attempts: number;
  errors: string[];
  /** Backend reverted an unverified patch (after retries ran out). */
  reverted?: boolean;
  /** How the patch was made: "codemod: …" (deterministic rewrite) or "AI patch (model)". */
  method?: string | null;
  /** Passed after verifier errors were fed back to the AI. */
  self_healed?: boolean | null;
  /** No safe automatic fix (no codemod applies and no AI configured); see skip_reason. */
  skipped?: boolean | null;
  skip_reason?: string | null;
  /** Network-less sandbox (build / typecheck / tests), and why. sandbox_ok is false only when a check
   *  that passes on the original code fails after the patch. */
  sandbox?: SandboxStatus;
  sandbox_reason?: string;
  sandbox_ok?: boolean;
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
  migration_wave: MigrationWave;
  /** 0–10 */
  vulnerability_score: number;
  /** 0–10 */
  urgency_score: number;
  /** 0–10 */
  exposure_score: number;
  /** 0–100 (V×U×E normalized) */
  risk_score: number;
  data_context: string;
  ai_reasoning: string;
  code_snippet: string;
  fix_tier: FixTier;
  tier2_class?: "config" | "in_repo" | "cross_boundary" | "";
  tier2_reason?: string;
  tier2_preconditions?: Tier2Precondition[];
  recommended_target: string;
  /** Valid unified diff (difflib.unified_diff) or "" — render with diff2html. */
  patch_diff: string;
  /** Backend types this as VerificationResult | dict; may be {} before a fix. */
  verification_json: Partial<VerificationResult>;
  /** Engine stateful-data classifier: "stored" / "external" mean swapping the algorithm would break
   *  existing data or another system, so the finding is Tier 2c (migrate, never auto-patched). */
  data_impact?: DataImpact;
  data_impact_reason?: string;
  /** Migration steps for Tier 2c findings (rehash on login, dual-write, dual-read...). */
  data_impact_plan?: string;
}

export type { DataImpact } from "@/lib/data-impact";
export type { SandboxStatus } from "@/lib/sandbox";
import type { SandboxStatus } from "@/lib/sandbox";
import type { DataImpact } from "@/lib/data-impact";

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
  compliance_profile: ComplianceProfile | string;
  data_shelf_life_years: number;
  before_score: number | null;
  after_score: number | null;
  /** Backend types this as ScanMetrics | dict; may be {} while scanning. */
  metrics_json: Partial<ScanMetrics>;
  pr_url: string | null;
  error_message: string | null;
  created_at: ISODateString;
  updated_at: ISODateString;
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

export interface CBOMResponse {
  scan_id: string;
  cbom: Record<string, unknown>;
}

export interface GitHubPRRequest {
  title?: string | null;
  include_tier_1_patches?: boolean;
}

export interface GitHubPRResponse {
  scan_id: string;
  pr_url: string;
  branch_name: string;
  title: string;
}

// --- Optional Stretch Endpoints (Additive Only) ---

export interface ProfileUpdateRequest {
  compliance_profile: ComplianceProfile | string;
  /** 1–50 */
  data_shelf_life_years: number;
}

export interface TLSCheckRequest {
  domain: string;
  /** 1–65535, defaults to 443 */
  port?: number;
}

export interface TLSProbeResult {
  id: string | null;
  domain: string;
  port: number;
  tls_version: string | null;
  cipher: string | null;
  cert_algo: string | null;
  pqc_hybrid_supported: boolean;
  negotiated_group: string | null;
  raw_json: Record<string, unknown>;
  created_at: ISODateString | null;
}

export interface RefineFindingRequest {
  instruction: string;
}

export interface CIConfigResponse {
  scan_id: string;
  workflow_yaml: string;
  badge_markdown: string;
}

export type CryptoDepStatus =
  | "pqc_ready"
  | "hybrid_capable"
  | "classical_only"
  | "deprecated_unsafe";

export interface CryptoDependencyItem {
  name: string;
  version: string;
  ecosystem: string;
  manifest_file: string;
  pqc_status: CryptoDepStatus;
  risk_level: string;
  quantum_note: string;
  recommended_upgrade: string;
}

export interface DependencyAuditResponse {
  scan_id: string;
  manifests_scanned: string[];
  total_crypto_deps: number;
  summary: Record<CryptoDepStatus, number>;
  dependencies: CryptoDependencyItem[];
}

export interface MoscaAssessment {
  data_shelf_life_years: number;
  estimated_migration_years: number;
  compliance_profile: ComplianceProfile | string;
  compliance_deadline_year: number;
  years_until_deadline: number;
  hndl_at_risk: boolean;
  verdict: string;
}

export interface ExecutiveReportResponse {
  scan_id: string;
  mosca: MoscaAssessment;
  summary: {
    before_score: number | null;
    after_score: number | null;
    confirmed_findings: number;
    false_positives: number;
    tier_1_count: number;
    tier_2_count: number;
    metrics: Partial<ScanMetrics>;
  };
  markdown: string;
}

export interface ScanCompareSide {
  id: string;
  repo_url: string;
  compliance_profile: string;
  data_shelf_life_years: number;
  before_score: number | null;
  after_score: number | null;
  confirmed_findings: number;
  false_positives: number;
  algorithms: string[];
  metrics: Partial<ScanMetrics>;
}

export interface ScanCompareResponse {
  scan_a: ScanCompareSide;
  scan_b: ScanCompareSide;
  delta: {
    score_diff: number;
    confirmed_diff: number;
  };
}

export interface AskAdvisorResponse {
  scan_id: string;
  question: string;
  answer: string;
  citations: string[];
  cost_usd: number;
}

export type PlanTier = "free" | "pro" | "team" | "enterprise";

export interface PlanDefinition {
  id: PlanTier;
  name: string;
  max_repos: number;
  monthly_llm_budget_usd: number;
  private_repos: boolean;
  api_keys_limit: number;
  tls_endpoints_limit: number;
  features: string[];
}

export interface OrganizationInfo {
  id: string;
  name: string;
  slug: string;
  plan: PlanTier;
  monthly_llm_budget_usd: number;
  created_at: string;
  updated_at?: string;
}

export interface WorkspaceCurrentResponse {
  organization: OrganizationInfo;
  limits: Omit<PlanDefinition, "id">;
  monthly_spend_usd: number;
  actor: { role: string; auth_method: string; actor_id: string };
}

export interface CreateOrgResponse {
  organization: OrganizationInfo;
  limits: Omit<PlanDefinition, "id">;
  api_key: APIKeyCreated | null;
}

export type WorkspaceRole = "owner" | "admin" | "developer" | "viewer";

export interface APIKeyInfo {
  id: string;
  org_id: string;
  name: string;
  key_prefix: string;
  role: WorkspaceRole;
  scopes: string[];
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface APIKeyCreated extends APIKeyInfo {
  token: string;
}

export interface RepositoryItem {
  id: string;
  org_id: string;
  full_name: string;
  repo_url: string;
  default_branch: string;
  is_private: boolean;
  compliance_profile: ComplianceProfile;
  data_shelf_life_years: number;
  created_at: string;
  updated_at: string;
}

export type SuppressionKind = "false_positive" | "risk_accepted" | "wont_fix";

export interface SuppressionItem {
  id: string;
  org_id: string;
  repo_id: string | null;
  fingerprint: string;
  file_path: string;
  algorithm: string;
  kind: SuppressionKind;
  reason: string;
  created_by: string | null;
  expires_at: string | null;
  created_at: string;
  rescored_scan?: {
    scan_id: string;
    before_score: number | null;
    after_score: number | null;
  };
}

export interface TLSEndpointItem {
  id: string;
  org_id: string;
  domain: string;
  port: number;
  last_status: string | null;
  last_pqc_hybrid: boolean | null;
  last_checked_at: string | null;
  created_at: string;
}

export interface PortfolioLeaderboardEntry {
  repo_url: string;
  latest_scan_id: string;
  before_score: number | null;
  after_score: number | null;
  effective_score: number | null;
  compliance_profile: string;
  pr_url: string | null;
  updated_at: string;
}

export interface PortfolioTrendPoint {
  scan_id: string;
  repo_url: string;
  score: number | null;
  created_at: string;
}

export interface PortfolioSummary {
  organization: OrganizationInfo | null;
  aggregate_readiness_score: number;
  total_repos: number;
  scanned_repos: number;
  total_scans: number;
  active_waves: { wave_1: number; wave_2: number; wave_3: number };
  active_suppressions: number;
  monitored_tls_endpoints: number;
  monthly_llm_spend_usd: number;
  monthly_llm_budget_usd: number;
  plan_limits?: Omit<PlanDefinition, "id">;
  leaderboard: PortfolioLeaderboardEntry[];
  trend: PortfolioTrendPoint[];
}

/** Statuses after which the SSE stream will not emit further events. */
export const TERMINAL_STATUSES: readonly ScanStatus[] = ["done", "error"];
