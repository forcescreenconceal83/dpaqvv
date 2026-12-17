/**
 * API client. Live by default. Development mocks are opt-in. Screens only import from here.
 *
 * Every response passes through normalize*() so we tolerate both the field
 * names in backend/app/schemas.py (payload_json, metrics_json, id) and the
 * ones in the Frontend/Backend Contract PDF (payload, metrics, scan_id, ...).
 */
import type {
  APIKeyCreated,
  APIKeyInfo,
  AskAdvisorResponse,
  CBOMResponse,
  CIConfigResponse,
  CreateOrgResponse,
  DependencyAuditResponse,
  ExecutiveReportResponse,
  Finding,
  FixResponse,
  GitHubPRRequest,
  GitHubPRResponse,
  PlanDefinition,
  PlanTier,
  PortfolioSummary,
  ProfileUpdateRequest,
  RefineFindingRequest,
  RepositoryItem,
  ScanCompareResponse,
  ScanCreateRequest,
  ScanCreateResponse,
  ScanDetail,
  ScanMetrics,
  ScanSummary,
  SuppressionItem,
  SuppressionKind,
  TLSCheckRequest,
  TLSEndpointItem,
  TLSProbeResult,
  TraceEvent,
  VerificationResult,
  WorkspaceCurrentResponse,
  WorkspaceRole,
} from "@/types";
import { groupChanges, normalizeTier2 } from "@/lib/tier2";
import { isVerified } from "@/lib/format";
import { normalizeDataImpact } from "@/lib/data-impact";
import { normalizeSandbox } from "@/lib/sandbox";
import {
  MOCK_CBOM,
  MOCK_FIX_RESPONSE,
  MOCK_PR_RESPONSE,
  MOCK_SCAN_DETAIL,
  MOCK_SCAN_HISTORY,
  SAMPLE_FINDINGS,
  MOCK_TRACE,
} from "@/lib/mockData";

import { ApiError, request } from "@/lib/http";

export { ApiError, request };
export const USE_MOCK =
  process.env.NODE_ENV === "development" && process.env.NEXT_PUBLIC_USE_MOCK === "true";

// ---------------------------------------------------------------------------
// Normalizers (schemas.py ⟷ contract PDF)
// ---------------------------------------------------------------------------

type Raw = Record<string, unknown>;
const obj = (v: unknown): Raw => (v && typeof v === "object" ? (v as Raw) : {});
const num = (v: unknown, d = 0) => (typeof v === "number" && Number.isFinite(v) ? v : d);
const numOrNull = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);
const str = (v: unknown, d = "") => (typeof v === "string" ? v : d);

export function normalizeMetrics(raw: unknown): Partial<ScanMetrics> {
  const m = obj(raw);
  if (!Object.keys(m).length) return {};
  return {
    total_candidates: num(m.total_candidates ?? m.raw_candidates),
    confirmed_findings: num(m.confirmed_findings ?? m.confirmed_issues),
    false_positives: num(m.false_positives ?? m.false_positives_removed),
    fp_reduction_pct: num(m.fp_reduction_pct),
    total_cost_usd: num(m.total_cost_usd),
    latency_ms: num(
      m.latency_ms ?? (typeof m.duration_seconds === "number" ? m.duration_seconds * 1000 : 0),
    ),
  };
}

function normalizeVerification(raw: unknown): Partial<VerificationResult> & {
  status?: string;
  self_healed?: boolean;
} {
  const v = obj(raw);
  if (!Object.keys(v).length) return {};
  const attempts = num(v.attempts, 0);
  return {
    syntax_ok: typeof v.syntax_ok === "boolean" ? v.syntax_ok : undefined,
    rescan_clean: typeof v.rescan_clean === "boolean" ? v.rescan_clean : undefined,
    tier2_auto: v.tier2_auto === true,
    tier2_agent: v.tier2_agent === true,
    change_id: str(v.change_id),
    protocol: str(v.protocol),
    summary: str(v.summary),
    pr_url: str(v.pr_url),
    sandbox_status: normalizeSandbox(v.sandbox_status),
    changed_files: Array.isArray(v.changed_files) ? v.changed_files.filter((file): file is string => typeof file === "string") : [],
    switch: v.switch ? {
      name: str(obj(v.switch).name),
      default: str(obj(v.switch).default),
      how_to_enable: str(obj(v.switch).how_to_enable),
    } : undefined,
    attempts,
    errors: Array.isArray(v.errors) ? v.errors.map(String) : [],
    status: typeof v.status === "string" ? v.status : undefined,
    self_healed: typeof v.self_healed === "boolean" ? v.self_healed : attempts > 1,
    reverted: v.reverted === true,
    method: typeof v.method === "string" ? v.method : undefined,
    skipped: v.skipped === true,
    skip_reason: typeof v.skip_reason === "string" ? v.skip_reason : undefined,
    sandbox: normalizeSandbox(v.sandbox),
    sandbox_reason: typeof v.sandbox_reason === "string" ? v.sandbox_reason : undefined,
    sandbox_ok: v.sandbox_ok === false ? false : undefined,
  };
}

export function normalizeFinding(raw: unknown, scanId = ""): Finding {
  const f = obj(raw);
  const rb = obj(f.risk_breakdown);
  const wave = num(f.migration_wave, 3);
  return {
    id: str(f.id ?? f.finding_id),
    scan_id: str(f.scan_id, scanId),
    file_path: str(f.file_path),
    line_start: num(f.line_start, 1),
    line_end: num(f.line_end, num(f.line_start, 1)),
    language: str(f.language, "text"),
    algorithm: str(f.algorithm, "Unknown"),
    standard_ref: str(f.standard_ref),
    is_false_positive: Boolean(f.is_false_positive),
    severity: (str(f.severity, "medium") as Finding["severity"]),
    migration_wave: (wave === 1 || wave === 2 ? wave : 3) as Finding["migration_wave"],
    vulnerability_score: num(f.vulnerability_score ?? rb.vulnerability),
    urgency_score: num(f.urgency_score ?? rb.urgency),
    exposure_score: num(f.exposure_score ?? rb.exposure),
    risk_score: num(f.risk_score),
    data_context: str(f.data_context),
    ai_reasoning: str(f.ai_reasoning),
    code_snippet: str(f.code_snippet),
    fix_tier: str(f.fix_tier) === "tier_1_auto" ? "tier_1_auto" : "tier_2_review",
    recommended_target: str(f.recommended_target),
    patch_diff: str(f.patch_diff),
    verification_json: normalizeVerification(f.verification_json ?? f.verification),
    ...normalizeTier2(f),
    data_impact: normalizeDataImpact(f.data_impact),
    data_impact_reason: str(f.data_impact_reason),
    data_impact_plan: str(f.data_impact_plan),
  };
}

export function normalizeScanSummary(raw: unknown): ScanSummary {
  const s = obj(raw);
  return {
    id: str(s.id ?? s.scan_id),
    repo_url: str(s.repo_url),
    status: (str(s.status, "queued") as ScanSummary["status"]),
    compliance_profile: str(s.compliance_profile, "NIST_PQC"),
    data_shelf_life_years: num(s.data_shelf_life_years, 10),
    before_score: numOrNull(s.before_score),
    after_score: numOrNull(s.after_score),
    metrics_json: normalizeMetrics(s.metrics_json ?? s.metrics),
    pr_url: typeof s.pr_url === "string" ? s.pr_url : null,
    error_message: typeof s.error_message === "string" ? s.error_message : null,
    created_at: str(s.created_at, new Date().toISOString()),
    updated_at: str(s.updated_at ?? s.created_at, new Date().toISOString()),
  };
}

export function normalizeScanDetail(raw: unknown): ScanDetail {
  const s = obj(raw);
  const summary = normalizeScanSummary(raw);
  return {
    ...summary,
    repo_local_path: typeof s.repo_local_path === "string" ? s.repo_local_path : null,
    cbom_json: s.cbom_json ? obj(s.cbom_json) : null,
    findings: Array.isArray(s.findings)
      ? s.findings.map((f) => normalizeFinding(f, summary.id))
      : [],
  };
}

export function normalizeEvent(raw: unknown, scanId = ""): TraceEvent {
  const e = obj(raw);
  return {
    id: numOrNull(e.id),
    scan_id: str(e.scan_id, scanId),
    event_type: (str(e.event_type, "thought") as TraceEvent["event_type"]),
    stage: str(e.stage),
    tool_name: typeof e.tool_name === "string" ? e.tool_name : null,
    message: str(e.message),
    payload_json: obj(e.payload_json ?? e.payload),
    created_at: str(e.created_at ?? e.timestamp, new Date().toISOString()),
  };
}

function normalizeFix(raw: unknown, scanId: string): FixResponse {
  const r = obj(raw);
  const results = Array.isArray(r.results) ? r.results.map(obj) : [];
  const findings = Array.isArray(r.findings)
    ? r.findings.map((f) => normalizeFinding(f, scanId))
    : [];
  return {
    scan_id: str(r.scan_id, scanId),
    syntax_ok:
      typeof r.syntax_ok === "boolean" ? r.syntax_ok : results.every((x) => x.syntax_ok !== false),
    rescan_clean:
      typeof r.rescan_clean === "boolean"
        ? r.rescan_clean
        : results.every((x) => x.rescan_clean !== false),
    before_score: numOrNull(r.before_score),
    after_score: numOrNull(r.after_score),
    fixed_count: num(r.fixed_count, results.length),
    findings: findings.length
      ? findings
      : // Contract-PDF shape: fold per-result verification into stub findings.
        results.map((x) =>
          normalizeFinding({ id: x.finding_id, fix_tier: "tier_1_auto", verification: x }, scanId),
        ),
  };
}

function normalizePr(raw: unknown, scanId: string): GitHubPRResponse {
  const r = obj(raw);
  return {
    scan_id: str(r.scan_id, scanId),
    pr_url: str(r.pr_url),
    branch_name: str(r.branch_name ?? r.branch),
    title: str(r.title, "QuantumPatch: verified crypto upgrades"),
  };
}

// ---------------------------------------------------------------------------
// Mock lifecycle: scans created this session "run" for the trace duration.
// ---------------------------------------------------------------------------

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const clone = <T>(v: T): T => structuredClone(v);
const MOCK_TRACE_MS = MOCK_TRACE.reduce((a, e) => a + e.delay, 0);
const mockStarted = new Map<string, number>();
const mockFixed = new Map<string, FixResponse>();
const mockPr = new Map<string, string>();
const mockProfiles = new Map<string, ProfileUpdateRequest>();
const mockRefinements = new Map<string, string>();
const mockTlsHistory: TLSProbeResult[] = [];

function mockStatus(id: string): ScanDetail["status"] {
  const started = mockStarted.get(id);
  if (started == null) return "done";
  const elapsed = Date.now() - started;
  if (elapsed < 1500) return "scanning";
  if (elapsed < MOCK_TRACE_MS) return "analyzing";
  return "done";
}

/** True when a mock scan was launched this session and is still streaming. */
export const isMockLive = (id: string) => USE_MOCK && mockStatus(id) !== "done";

function mockDetail(id: string): ScanDetail {
  const status = mockStatus(id);
  const d = clone(MOCK_SCAN_DETAIL);
  const historic = MOCK_SCAN_HISTORY.find((s) => s.id === id);
  if (historic) {
    Object.assign(d, historic);
    d.findings = clone(SAMPLE_FINDINGS.filter((f) => f.scan_id === id));
  }
  const fixed = mockFixed.get(id);
  const base: ScanDetail = {
    ...d,
    id,
    status,
    findings: d.findings.map((f) => {
      const refined = mockRefinements.get(`${id}:${f.id}`);
      return refined ? { ...f, scan_id: id, patch_diff: refined } : { ...f, scan_id: id };
    }),
    pr_url: mockPr.get(id) ?? null,
  };
  if (status !== "done") {
    return { ...base, before_score: null, metrics_json: {}, findings: [] };
  }
  if (fixed) {
    return {
      ...base,
      after_score: fixed.after_score,
      findings: fixed.findings.map((f) => ({ ...f, scan_id: id })),
    };
  }
  return base;
}

// ---------------------------------------------------------------------------

export const api = {
  /** GET /health: engine + LLM readiness. Mock always reports ready. */
  async health(): Promise<{ ok: boolean; llm: boolean; model?: string }> {
    if (USE_MOCK) return { ok: true, llm: true, model: "mock" };
    const r = obj(await request("/api/health"));
    return { ok: r.status === "ok", llm: Boolean(r.llm_configured), model: str(r.fast_model) || undefined };
  },

  async createScan(body: ScanCreateRequest): Promise<ScanCreateResponse> {
    if (USE_MOCK) {
      await sleep(450);
      const id = `scn_${Math.random().toString(36).slice(2, 8)}`;
      mockStarted.set(id, Date.now());
      return { scan_id: id, status: "queued" };
    }
    const r = obj(await request("/api/scans", { method: "POST", body: JSON.stringify(body) }));
    return {
      scan_id: str(r.scan_id ?? r.id),
      status: (str(r.status, "queued") as ScanCreateResponse["status"]),
    };
  },

  async listScans(): Promise<ScanSummary[]> {
    if (USE_MOCK) {
      await sleep(200);
      const live: ScanSummary[] = [...mockStarted.keys()].reverse().map((id) => {
        const d = mockDetail(id);
        return normalizeScanSummary({ ...d, repo_url: MOCK_SCAN_DETAIL.repo_url });
      });
      return [...live, ...clone(MOCK_SCAN_HISTORY)];
    }
    const r = await request<unknown>("/api/scans");
    const list = Array.isArray(r) ? r : (obj(r).scans as unknown[]) ?? [];
    return list.map(normalizeScanSummary);
  },

  async getScan(id: string): Promise<ScanDetail> {
    if (USE_MOCK) {
      await sleep(220);
      if (id === "scn_err_0c12") {
        const s = MOCK_SCAN_HISTORY.find((x) => x.id === id)!;
        return { ...clone(s), repo_local_path: null, cbom_json: null, findings: [] };
      }
      return mockDetail(id);
    }
    return normalizeScanDetail(await request(`/api/scans/${encodeURIComponent(id)}`));
  },

  async fixScan(id: string): Promise<FixResponse> {
    if (USE_MOCK) {
      await sleep(6200);
      const r = { ...clone(MOCK_FIX_RESPONSE), scan_id: id };
      mockFixed.set(id, r);
      return r;
    }
    const raw = await request(`/api/scans/${encodeURIComponent(id)}/fix`, {
      method: "POST",
      body: JSON.stringify({}),
    });
    const accepted = obj(raw);
    if (accepted.status === "fixing" && !Array.isArray(accepted.findings)) {
      const deadline = Date.now() + 180_000;
      while (Date.now() < deadline) {
        await sleep(1200);
        const detail = await api.getScan(id);
        if (detail.status === "error") {
          throw new ApiError(detail.error_message || "Auto-fix pipeline failed", "FIX_PIPELINE_ERROR", 500);
        }
        if (detail.status === "done") {
          const tier1 = detail.findings.filter((f) => !f.is_false_positive && f.fix_tier === "tier_1_auto");
          const verified = tier1.filter(isVerified).length + groupChanges(detail.findings).size;
          return {
            scan_id: detail.id,
            syntax_ok: tier1.every((f) => f.verification_json?.syntax_ok !== false),
            rescan_clean: tier1.every((f) => f.verification_json?.rescan_clean !== false),
            before_score: detail.before_score,
            after_score: detail.after_score,
            fixed_count: verified,
            findings: detail.findings,
          };
        }
      }
      throw new ApiError("Timed out waiting for auto-fix to finish", "FIX_TIMEOUT", 504);
    }
    return normalizeFix(raw, id);
  },

  async getCbom(id: string): Promise<CBOMResponse> {
    if (USE_MOCK) {
      await sleep(300);
      return { ...clone(MOCK_CBOM), scan_id: id };
    }
    const r = obj(await request(`/api/scans/${encodeURIComponent(id)}/cbom`));
    // schemas.py wraps as {scan_id, cbom}; contract PDF returns the raw BOM.
    return { scan_id: id, cbom: r.bomFormat ? r : obj(r.cbom) };
  },

  async openTier2Pr(id: string, change: string): Promise<GitHubPRResponse> {
    if (USE_MOCK) {
      return { ...clone(MOCK_PR_RESPONSE), scan_id: id };
    }
    return normalizePr(await request(`/api/scans/${encodeURIComponent(id)}/tier2-pr`, {
      method: "POST",
      body: JSON.stringify({ change }),
    }), id);
  },

  async openPr(id: string, body: GitHubPRRequest = {}): Promise<GitHubPRResponse> {
    if (USE_MOCK) {
      await sleep(2200);
      mockPr.set(id, MOCK_PR_RESPONSE.pr_url);
      return { ...clone(MOCK_PR_RESPONSE), scan_id: id };
    }
    return normalizePr(
      await request(`/api/scans/${encodeURIComponent(id)}/pr`, {
        method: "POST",
        body: JSON.stringify(body),
      }),
      id,
    );
  },

  async updateProfile(id: string, body: ProfileUpdateRequest): Promise<ScanDetail> {
    if (USE_MOCK) {
      await sleep(300);
      mockProfiles.set(id, body);
      const detail = mockDetail(id);
      const mult = body.compliance_profile === "CNSA_2_0" ? 1.2 : body.compliance_profile === "EU_PQC" ? 1.1 : 1.0;
      const shelfPenalty = Math.max(0, (body.data_shelf_life_years - 5) * 0.45);
      const adjustedBefore = Math.max(5, Math.min(99, Number(((detail.before_score ?? 45) / mult - shelfPenalty * 0.4).toFixed(1))));
      return {
        ...detail,
        compliance_profile: body.compliance_profile,
        data_shelf_life_years: body.data_shelf_life_years,
        before_score: adjustedBefore,
      };
    }
    return normalizeScanDetail(
      await request(`/api/scans/${encodeURIComponent(id)}/profile`, {
        method: "PATCH",
        body: JSON.stringify(body),
      }),
    );
  },

  async refineFinding(scanId: string, findingId: string, body: RefineFindingRequest): Promise<Finding> {
    if (USE_MOCK) {
      await sleep(650);
      const detail = mockDetail(scanId);
      const found = detail.findings.find((f) => f.id === findingId) ?? detail.findings[0];
      const nextDiff =
        found.patch_diff +
        `\n# Refined per instruction: ${body.instruction.trim()}`;
      mockRefinements.set(`${scanId}:${findingId}`, nextDiff);
      return { ...found, patch_diff: nextDiff };
    }
    const raw = await request<unknown>(
      `/api/scans/${encodeURIComponent(scanId)}/findings/${encodeURIComponent(findingId)}/refine`,
      { method: "POST", body: JSON.stringify(body) },
    );
    return normalizeFinding(raw, scanId);
  },

  async probeTls(body: TLSCheckRequest): Promise<TLSProbeResult> {
    if (USE_MOCK) {
      await sleep(550);
      const isPqc = /cloudflare|google|pq\./i.test(body.domain);
      const item: TLSProbeResult = {
        id: `tls_${Math.random().toString(36).slice(2, 8)}`,
        domain: body.domain.trim().toLowerCase(),
        port: body.port ?? 443,
        tls_version: "TLSv1.3",
        cipher: "TLS_AES_256_GCM_SHA384",
        cert_algo: "ECDSA P-256",
        pqc_hybrid_supported: isPqc,
        negotiated_group: isPqc ? "X25519MLKEM768" : "x25519",
        raw_json: {
          quantum_readiness: isPqc ? "pqc-hybrid" : "tls13-classical",
          verdict_level: isPqc ? "quantum-safe-kex" : "classical-tls13",
          verdict: isPqc
            ? "Quantum-safe key exchange (X25519MLKEM768); certificate still classical ECDSA P-256"
            : "TLS 1.3 with classical key exchange (x25519) - vulnerable to harvest-now-decrypt-later",
          recommendation: isPqc
            ? "Key exchange is protected against HNDL. Plan ML-DSA certificates when CAs support them."
            : "Enable X25519MLKEM768 hybrid key exchange (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy).",
          legacy_versions: { "TLSv1.0": false, "TLSv1.1": false, "TLSv1.2": true, "TLSv1.3": true },
          cert: {
            subject_cn: body.domain.trim().toLowerCase(),
            issuer_org: "Let's Encrypt",
            key_type: "ECDSA",
            key_curve: "P-256",
            key_bits: 256,
            signature_algorithm: "ecdsa-with-SHA256",
            days_to_expiry: 64,
            expired: false,
          },
          probe_ms: 210,
        },
        created_at: new Date().toISOString(),
      };
      mockTlsHistory.unshift(item);
      mockTlsEndpoints = mockTlsEndpoints.map((ep) =>
        ep.domain === item.domain.toLowerCase() && ep.port === item.port
          ? {
              ...ep,
              last_pqc_hybrid: item.pqc_hybrid_supported,
              last_status: item.pqc_hybrid_supported ? "quantum-safe-kex" : "classical-tls13",
              last_checked_at: item.created_at,
            }
          : ep,
      );
      return item;
    }
    return request<TLSProbeResult>("/api/tls-check", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async listTlsProbes(limit = 30): Promise<TLSProbeResult[]> {
    if (USE_MOCK) {
      await sleep(150);
      return clone(mockTlsHistory.slice(0, limit));
    }
    return request<TLSProbeResult[]>(`/api/tls-probes?limit=${limit}`);
  },

  async getDependencies(id: string): Promise<DependencyAuditResponse> {
    if (USE_MOCK) {
      await sleep(220);
      return {
        scan_id: id,
        manifests_scanned: ["requirements.txt"],
        total_crypto_deps: 3,
        summary: { pqc_ready: 1, hybrid_capable: 1, classical_only: 1, deprecated_unsafe: 0 },
        dependencies: [
          {
            name: "pyjwt",
            version: "==2.8.0",
            ecosystem: "python",
            manifest_file: "requirements.txt",
            pqc_status: "classical_only",
            risk_level: "high",
            quantum_note: "JWT library using RS256/ES256 (Shor-broken); no finalized ML-DSA JWS yet.",
            recommended_upgrade: "Plan migration to ML-DSA-65 JWS and shorten token lifetimes.",
          },
          {
            name: "cryptography",
            version: ">=42.0",
            ecosystem: "python",
            manifest_file: "requirements.txt",
            pqc_status: "hybrid_capable",
            risk_level: "medium",
            quantum_note: "Classical RSA/ECDSA calls remain Shor-vulnerable; OpenSSL 3.5+ adds X25519MLKEM768.",
            recommended_upgrade: "Upgrade to >=43.0 + OpenSSL 3.5+ and remove MD5/SHA-1 calls.",
          },
          {
            name: "argon2-cffi",
            version: "==23.1.0",
            ecosystem: "python",
            manifest_file: "requirements.txt",
            pqc_status: "pqc_ready",
            risk_level: "low",
            quantum_note: "OWASP memory-hard KDF (Argon2id); quantum-resistant.",
            recommended_upgrade: "No PQC replacement required.",
          },
        ],
      };
    }
    return request<DependencyAuditResponse>(`/api/scans/${encodeURIComponent(id)}/dependencies`);
  },

  async getReport(id: string): Promise<ExecutiveReportResponse> {
    if (USE_MOCK) {
      await sleep(250);
      const detail = mockDetail(id);
      const prof = mockProfiles.get(id);
      const shelf = prof?.data_shelf_life_years ?? detail.data_shelf_life_years;
      const profile = prof?.compliance_profile ?? detail.compliance_profile;
      const deadline = profile === "CNSA_2_0" ? 2030 : profile === "EU_PQC" ? 2032 : 2035;
      const yearsLeft = Math.max(0, deadline - 2026);
      const estMigration = 2;
      const atRisk = shelf + estMigration > yearsLeft;
      const active = detail.findings.filter((f) => !f.is_false_positive);
      const tier1 = active.filter((f) => f.fix_tier === "tier_1_auto").length;
      const tier2 = active.length - tier1;
      return {
        scan_id: id,
        mosca: {
          data_shelf_life_years: shelf,
          estimated_migration_years: estMigration,
          compliance_profile: profile,
          compliance_deadline_year: deadline,
          years_until_deadline: yearsLeft,
          hndl_at_risk: atRisk,
          verdict: atRisk
            ? `AT RISK: ${shelf}y shelf-life + ${estMigration}y migration exceeds ${yearsLeft}y until ${profile} (${deadline}) deadline.`
            : `WITHIN WINDOW: migration fits inside ${profile} (${deadline}) horizon.`,
        },
        summary: {
          before_score: detail.before_score,
          after_score: detail.after_score,
          confirmed_findings: active.length,
          false_positives: detail.findings.length - active.length,
          tier_1_count: tier1,
          tier_2_count: tier2,
          metrics: detail.metrics_json,
        },
        markdown: `# QuantumPatch Executive PQC Readiness Report (\`${id}\`)\n\n- **Repository:** ${detail.repo_url}\n- **Profile:** ${profile} (${deadline})\n- **Score:** \`${detail.before_score}\` -> \`${detail.after_score ?? detail.before_score}\` / 100\n`,
      };
    }
    return request<ExecutiveReportResponse>(`/api/scans/${encodeURIComponent(id)}/report?format=json`);
  },

  async compareScans(a: string, b: string): Promise<ScanCompareResponse> {
    if (USE_MOCK) {
      await sleep(220);
      const da = mockDetail(a);
      const db = MOCK_SCAN_HISTORY[0] ?? da;
      const effA = da.after_score ?? da.before_score ?? 45;
      const effB = db.after_score ?? db.before_score ?? 68;
      return {
        scan_a: {
          id: da.id,
          repo_url: da.repo_url,
          compliance_profile: String(da.compliance_profile),
          data_shelf_life_years: da.data_shelf_life_years,
          before_score: da.before_score,
          after_score: da.after_score,
          confirmed_findings: da.findings.filter((f) => !f.is_false_positive).length,
          false_positives: da.findings.filter((f) => f.is_false_positive).length,
          algorithms: [...new Set(da.findings.filter((f) => !f.is_false_positive).map((f) => f.algorithm))],
          metrics: da.metrics_json,
        },
        scan_b: {
          id: db.id,
          repo_url: db.repo_url,
          compliance_profile: String(db.compliance_profile),
          data_shelf_life_years: db.data_shelf_life_years,
          before_score: db.before_score,
          after_score: db.after_score,
          confirmed_findings: db.metrics_json.confirmed_findings ?? 4,
          false_positives: db.metrics_json.false_positives ?? 2,
          algorithms: ["RSA", "MD5"],
          metrics: db.metrics_json,
        },
        delta: { score_diff: Number((effB - effA).toFixed(1)), confirmed_diff: -2 },
      };
    }
    return request<ScanCompareResponse>(
      `/api/scans/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`,
    );
  },

  async askAdvisor(id: string, question: string): Promise<AskAdvisorResponse> {
    if (USE_MOCK) {
      await sleep(550);
      const detail = mockDetail(id);
      const active = detail.findings.filter((f) => !f.is_false_positive);
      const citations = active.slice(0, 4).map((f) => `${f.file_path}:${f.line_start} (${f.algorithm})`);
      return {
        scan_id: id,
        question,
        answer:
          `Based on this scan (${detail.compliance_profile}, ${detail.data_shelf_life_years}-year shelf life), prioritize Wave 1 Tier-1 fixes first to eliminate classical weaknesses, then plan NIST FIPS 203 (ML-KEM-768) and FIPS 204 (ML-DSA-65) migrations for Tier-2 asymmetric findings.`,
        citations,
        cost_usd: 0.0004,
      };
    }
    return request<AskAdvisorResponse>(`/api/scans/${encodeURIComponent(id)}/ask`, {
      method: "POST",
      body: JSON.stringify({ question }),
    });
  },

  async getCiConfig(id: string): Promise<CIConfigResponse> {
    if (USE_MOCK) {
      await sleep(180);
      const detail = mockDetail(id);
      const score = Math.round(detail.after_score ?? detail.before_score ?? 45);
      return {
        scan_id: id,
        badge_markdown: `![QuantumPatch Readiness](https://img.shields.io/badge/QuantumPatch_PQC-${score}%2F100-e8a948)`,
        workflow_yaml: `name: QuantumPatch PQC Readiness Gate\non:\n  pull_request:\n    branches: [ main ]\njobs:\n  pqc-audit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n      - uses: actions/setup-python@v5\n        with:\n          python-version: "3.13"\n      - run: pip install \"quantumpatch-engine @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine\" \"quantumpatch @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli\"\n      - run: quantumpatch scan . --format sarif --out quantumpatch-results.sarif --fail-on-tier1\n`,
      };
    }
    return request<CIConfigResponse>(`/api/scans/${encodeURIComponent(id)}/ci-config`);
  },

  async getPlans(): Promise<PlanDefinition[]> {
    if (USE_MOCK) {
      await sleep(120);
      return clone(MOCK_PLANS);
    }
    return request<PlanDefinition[]>("/api/plans");
  },

  async getCurrentOrg(): Promise<WorkspaceCurrentResponse> {
    if (USE_MOCK) {
      await sleep(140);
      const limits = MOCK_PLANS.find((p) => p.id === mockOrgState.plan) ?? MOCK_PLANS[0];
      return clone({
        organization: mockOrgState,
        limits,
        monthly_spend_usd: 0.42,
        actor: { role: "admin", auth_method: "mock", actor_id: "mock-admin" },
      });
    }
    return request<WorkspaceCurrentResponse>("/api/orgs/current");
  },

  async createOrg(body: { name: string; slug: string; plan?: PlanTier }): Promise<CreateOrgResponse> {
    if (USE_MOCK) {
      await sleep(220);
      const plan = body.plan ?? "free";
      const limits = MOCK_PLANS.find((p) => p.id === plan) ?? MOCK_PLANS[0];
      const createdOrg: WorkspaceCurrentResponse["organization"] = {
        id: `org_${Math.random().toString(36).slice(2, 10)}`,
        name: body.name.trim(),
        slug: body.slug.trim().toLowerCase(),
        plan,
        monthly_llm_budget_usd: limits.monthly_llm_budget_usd,
        created_at: new Date().toISOString(),
      };
      const apiKey: APIKeyCreated = {
        id: `key_${Math.random().toString(36).slice(2, 10)}`,
        org_id: createdOrg.id,
        name: "Initial Owner Key",
        key_prefix: "qp_owner99",
        role: "owner",
        scopes: ["*"],
        last_used_at: null,
        revoked_at: null,
        created_at: new Date().toISOString(),
        token: `qp_owner99_${Math.random().toString(36).slice(2, 14)}`,
      };
      mockOrgState = createdOrg;
      mockApiKeys = [maskedKey(apiKey)];
      return clone({ organization: createdOrg, limits, api_key: apiKey });
    }
    return request<CreateOrgResponse>("/api/orgs", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async updateOrgPlan(plan: PlanTier): Promise<{ organization: WorkspaceCurrentResponse["organization"]; limits: WorkspaceCurrentResponse["limits"] }> {
    if (USE_MOCK) {
      await sleep(220);
      const planDef = MOCK_PLANS.find((p) => p.id === plan) ?? MOCK_PLANS[0];
      mockOrgState = {
        ...mockOrgState,
        plan,
        monthly_llm_budget_usd: planDef.monthly_llm_budget_usd,
        updated_at: new Date().toISOString(),
      };
      return clone({ organization: mockOrgState, limits: planDef });
    }
    return request("/api/orgs/current/plan", {
      method: "PATCH",
      body: JSON.stringify({ plan }),
    });
  },

  async listApiKeys(): Promise<APIKeyInfo[]> {
    if (USE_MOCK) {
      await sleep(140);
      return clone(mockApiKeys);
    }
    return (await request<APIKeyInfo[]>("/api/api-keys")).map(maskedKey);
  },

  async createApiKey(body: { name: string; role: WorkspaceRole; scopes?: string[] }): Promise<APIKeyCreated> {
    if (USE_MOCK) {
      await sleep(200);
      const created: APIKeyCreated = {
        id: `key_${Math.random().toString(36).slice(2, 10)}`,
        org_id: mockOrgState.id,
        name: body.name,
        key_prefix: "qp_mock1234",
        role: body.role,
        scopes: body.scopes ?? ["read", "scan", "fix"],
        last_used_at: null,
        revoked_at: null,
        created_at: new Date().toISOString(),
        token: `qp_mock1234_${Math.random().toString(36).slice(2, 14)}`,
      };
      mockApiKeys.unshift(maskedKey(created));
      return clone(created);
    }
    return request<APIKeyCreated>("/api/api-keys", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async revokeApiKey(keyId: string): Promise<{ ok: boolean; id: string }> {
    if (USE_MOCK) {
      await sleep(160);
      mockApiKeys = mockApiKeys.map((k) =>
        k.id === keyId ? { ...k, revoked_at: new Date().toISOString() } : k,
      );
      return { ok: true, id: keyId };
    }
    return request(`/api/api-keys/${encodeURIComponent(keyId)}`, { method: "DELETE" });
  },

  async listRepos(): Promise<RepositoryItem[]> {
    if (USE_MOCK) {
      await sleep(150);
      return clone(mockRepos);
    }
    return request<RepositoryItem[]>("/api/repos");
  },

  async onboardRepo(body: {
    repo_url: string;
    is_private?: boolean;
    default_branch?: string;
    compliance_profile?: string;
    data_shelf_life_years?: number;
  }): Promise<RepositoryItem> {
    if (USE_MOCK) {
      await sleep(220);
      const limits = MOCK_PLANS.find((p) => p.id === mockOrgState.plan) ?? MOCK_PLANS[0];
      if (body.is_private && !limits.private_repos) {
        throw new ApiError("Private repositories require Pro plan or higher.", "PRIVATE_REPOS_PLAN_REQUIRED", 403);
      }
      if (mockRepos.length >= limits.max_repos) {
        throw new ApiError(`Repository limit (${limits.max_repos}) reached for plan.`, "QUOTA_EXCEEDED", 403);
      }
      const cleanUrl = body.repo_url.replace(/\.git$/, "").replace(/\/+$/, "");
      const fullName = cleanUrl.replace("https://github.com/", "");
      const item: RepositoryItem = {
        id: `repo_${Math.random().toString(36).slice(2, 10)}`,
        org_id: mockOrgState.id,
        full_name: fullName,
        repo_url: cleanUrl,
        default_branch: body.default_branch ?? "main",
        is_private: Boolean(body.is_private),
        compliance_profile: (body.compliance_profile as RepositoryItem["compliance_profile"]) ?? "NIST_PQC",
        data_shelf_life_years: body.data_shelf_life_years ?? 10,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      mockRepos.unshift(item);
      return clone(item);
    }
    return request<RepositoryItem>("/api/repos", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async deleteRepo(repoId: string): Promise<{ ok: boolean; id: string }> {
    if (USE_MOCK) {
      await sleep(150);
      mockRepos = mockRepos.filter((r) => r.id !== repoId);
      return { ok: true, id: repoId };
    }
    return request(`/api/repos/${encodeURIComponent(repoId)}`, { method: "DELETE" });
  },

  async getPortfolio(): Promise<PortfolioSummary> {
    if (USE_MOCK) {
      await sleep(180);
      const limits = MOCK_PLANS.find((p) => p.id === mockOrgState.plan) ?? MOCK_PLANS[0];
      return clone({
        organization: mockOrgState,
        aggregate_readiness_score: 71.4,
        total_repos: mockRepos.length,
        scanned_repos: MOCK_SCAN_HISTORY.length,
        total_scans: MOCK_SCAN_HISTORY.length,
        active_waves: { wave_1: 4, wave_2: 3, wave_3: 2 },
        active_suppressions: mockSuppressions.length,
        monitored_tls_endpoints: mockTlsEndpoints.length,
        monthly_llm_spend_usd: 0.42,
        monthly_llm_budget_usd: mockOrgState.monthly_llm_budget_usd,
        plan_limits: limits,
        leaderboard: MOCK_SCAN_HISTORY.map((s) => ({
          repo_url: s.repo_url,
          latest_scan_id: s.id,
          before_score: s.before_score,
          after_score: s.after_score,
          effective_score: s.after_score ?? s.before_score,
          compliance_profile: s.compliance_profile,
          pr_url: s.pr_url,
          updated_at: s.updated_at,
        })),
        trend: MOCK_SCAN_HISTORY.map((s) => ({
          scan_id: s.id,
          repo_url: s.repo_url,
          score: s.after_score ?? s.before_score,
          created_at: s.created_at,
        })).reverse(),
      });
    }
    return request<PortfolioSummary>("/api/portfolio");
  },

  async listSuppressions(repoId?: string): Promise<SuppressionItem[]> {
    if (USE_MOCK) {
      await sleep(140);
      return clone(repoId ? mockSuppressions.filter((s) => s.repo_id === repoId) : mockSuppressions);
    }
    const q = repoId ? `?repo_id=${encodeURIComponent(repoId)}` : "";
    return request<SuppressionItem[]>(`/api/suppressions${q}`);
  },

  async createSuppression(body: {
    file_path: string;
    algorithm: string;
    kind?: SuppressionKind;
    reason?: string;
    line_start?: number;
    repo_id?: string | null;
    scan_id?: string;
    finding_id?: string;
  }): Promise<SuppressionItem> {
    if (USE_MOCK) {
      await sleep(180);
      const item: SuppressionItem = {
        id: `sup_${Math.random().toString(36).slice(2, 10)}`,
        org_id: mockOrgState.id,
        repo_id: body.repo_id ?? null,
        fingerprint: `${body.file_path}:${body.algorithm}:${body.line_start ?? 1}`,
        file_path: body.file_path,
        algorithm: body.algorithm,
        kind: body.kind ?? "false_positive",
        reason: body.reason ?? "",
        created_by: "mock-admin",
        expires_at: null,
        created_at: new Date().toISOString(),
        rescored_scan: body.scan_id
          ? { scan_id: body.scan_id, before_score: 68.0, after_score: 84.0 }
          : undefined,
      };
      mockSuppressions.unshift(item);
      return clone(item);
    }
    return request<SuppressionItem>("/api/suppressions", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async deleteSuppression(suppressionId: string): Promise<{ ok: boolean; id: string }> {
    if (USE_MOCK) {
      await sleep(140);
      mockSuppressions = mockSuppressions.filter((s) => s.id !== suppressionId);
      return { ok: true, id: suppressionId };
    }
    return request(`/api/suppressions/${encodeURIComponent(suppressionId)}`, { method: "DELETE" });
  },

  async listTlsEndpoints(): Promise<TLSEndpointItem[]> {
    if (USE_MOCK) {
      await sleep(140);
      return clone(mockTlsEndpoints);
    }
    return request<TLSEndpointItem[]>("/api/tls-endpoints");
  },

  async addTlsEndpoint(body: { domain: string; port?: number }): Promise<TLSEndpointItem> {
    if (USE_MOCK) {
      await sleep(180);
      const item: TLSEndpointItem = {
        id: `tls_${Math.random().toString(36).slice(2, 10)}`,
        org_id: mockOrgState.id,
        domain: body.domain.trim().toLowerCase(),
        port: body.port ?? 443,
        last_status: null,
        last_pqc_hybrid: null,
        last_checked_at: null,
        created_at: new Date().toISOString(),
      };
      mockTlsEndpoints.unshift(item);
      return clone(item);
    }
    return request<TLSEndpointItem>("/api/tls-endpoints", {
      method: "POST",
      body: JSON.stringify(body),
    });
  },

  async deleteTlsEndpoint(endpointId: string): Promise<{ ok: boolean; id: string }> {
    if (USE_MOCK) {
      await sleep(140);
      mockTlsEndpoints = mockTlsEndpoints.filter((e) => e.id !== endpointId);
      return { ok: true, id: endpointId };
    }
    return request(`/api/tls-endpoints/${encodeURIComponent(endpointId)}`, { method: "DELETE" });
  },

  async probeTlsEndpoint(endpointId: string): Promise<TLSProbeResult> {
    if (USE_MOCK) {
      const target = mockTlsEndpoints.find((e) => e.id === endpointId);
      return this.probeTls({ domain: target?.domain ?? "cloudflare.com", port: target?.port ?? 443 });
    }
    return request<TLSProbeResult>(`/api/tls-endpoints/${encodeURIComponent(endpointId)}/probe`, {
      method: "POST",
    });
  },
};

const MOCK_PLANS: PlanDefinition[] = [
  {
    id: "free",
    name: "Free",
    max_repos: 2,
    monthly_llm_budget_usd: 5.0,
    private_repos: false,
    api_keys_limit: 2,
    tls_endpoints_limit: 3,
    features: ["Up to 2 public repos", "$5/mo AI budget", "CycloneDX 1.6 CBOM & SARIF 2.1.0"],
  },
  {
    id: "pro",
    name: "Pro",
    max_repos: 15,
    monthly_llm_budget_usd: 50.0,
    private_repos: true,
    api_keys_limit: 10,
    tls_endpoints_limit: 20,
    features: ["Up to 15 private & public repos", "$50/mo AI budget", "GitHub App PR gates"],
  },
  {
    id: "team",
    name: "Team",
    max_repos: 50,
    monthly_llm_budget_usd: 200.0,
    private_repos: true,
    api_keys_limit: 50,
    tls_endpoints_limit: 100,
    features: ["Up to 50 repos", "$200/mo AI budget", "RBAC API keys & Suppressions"],
  },
  {
    id: "enterprise",
    name: "Enterprise",
    max_repos: 10000,
    monthly_llm_budget_usd: 2500.0,
    private_repos: true,
    api_keys_limit: 500,
    tls_endpoints_limit: 1000,
    features: ["Unlimited repos", "$2,500/mo AI budget", "Dedicated workers"],
  },
];

let mockOrgState: WorkspaceCurrentResponse["organization"] = {
  id: "org_default",
  name: "Default Workspace",
  slug: "default",
  plan: "pro",
  monthly_llm_budget_usd: 50.0,
  created_at: new Date().toISOString(),
};

function maskedKey(key: APIKeyInfo): APIKeyInfo {
  const { id, org_id, name, key_prefix, role, scopes, last_used_at, revoked_at, created_at } = key;
  return { id, org_id, name, key_prefix, role, scopes, last_used_at, revoked_at, created_at };
}

let mockApiKeys: APIKeyInfo[] = [
  {
    id: "key_demo1",
    org_id: "org_default",
    name: "CI GitHub Action Key",
    key_prefix: "qp_ci82a1f",
    role: "developer",
    scopes: ["read", "scan"],
    last_used_at: null,
    revoked_at: null,
    created_at: new Date().toISOString(),
  },
];

let mockRepos: RepositoryItem[] = [
  {
    id: "repo_pygoat",
    org_id: "org_default",
    full_name: "adeyosemanputra/pygoat",
    repo_url: MOCK_SCAN_DETAIL.repo_url,
    default_branch: "main",
    is_private: false,
    compliance_profile: "NIST_PQC",
    data_shelf_life_years: 10,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
  },
];

let mockSuppressions: SuppressionItem[] = [];

let mockTlsEndpoints: TLSEndpointItem[] = [
  {
    id: "tls_cf",
    org_id: "org_default",
    domain: "cloudflare.com",
    port: 443,
    last_status: "pqc_ready",
    last_pqc_hybrid: true,
    last_checked_at: new Date().toISOString(),
    created_at: new Date().toISOString(),
  },
];

// ---------------------------------------------------------------------------
// Live trace (SSE). Backend replays stored events on connect, then streams live
// until scan_complete. Returns an unsubscribe fn.
// ---------------------------------------------------------------------------

export interface TraceHandlers {
  onEvent: (e: TraceEvent) => void;
  onComplete?: () => void;
  onError?: (err: ApiError) => void;
}

export interface TraceOptions {
  /** Keep the stream open past scan_complete (the fix phase reuses the same stream). */
  stayOpen?: boolean;
  /** Backend `?mode=fix`: skip the replayed Graph 1 scan_complete and stay open for Graph 2. */
  mode?: "fix";
}

export function subscribeTrace(scanId: string, h: TraceHandlers, opts: TraceOptions = {}): () => void {
  if (USE_MOCK) {
    let cancelled = false;
    const started = mockStarted.get(scanId);
    (async () => {
      // Yield first so a StrictMode mount→unmount can cancel before anything emits.
      await Promise.resolve();
      if (cancelled) return;
      let clock = 0;
      for (const { delay, ...e } of MOCK_TRACE) {
        clock += delay;
        // Live scans play in real time (resuming on refresh); history replays instantly.
        const wait = started == null ? 0 : started + clock - Date.now();
        if (wait > 0) await sleep(wait);
        if (cancelled) return;
        h.onEvent({ ...e, scan_id: scanId });
      }
      if (!cancelled) h.onComplete?.();
    })();
    return () => {
      cancelled = true;
    };
  }

  const base = `/api/scans/${encodeURIComponent(scanId)}`;
  const seen = new Set<number>();
  let done = false;
  let lastId = 0;
  let es: EventSource | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;

  const finish = () => {
    if (done) return;
    done = true;
    es?.close();
    if (pollTimer) clearTimeout(pollTimer);
    h.onComplete?.();
  };

  // Both transports feed this; events are de-duplicated by id, so whichever
  // delivers first wins and a buffering proxy can never stall the trace.
  const deliver = (raw: unknown) => {
    if (done) return;
    let e: TraceEvent;
    try {
      e = normalizeEvent(raw, scanId);
    } catch {
      return;
    }
    if (e.id != null) {
      if (seen.has(e.id)) return;
      seen.add(e.id);
      if (e.id > lastId) lastId = e.id;
    }
    h.onEvent(e);
    if (!opts.stayOpen && (e.event_type === "scan_complete" || e.event_type === "error")) finish();
  };

  // 1) Server-Sent Events (instant on a direct connection).
  const streamParams = new URLSearchParams();
  if (opts.mode) streamParams.set("mode", opts.mode);
  const qs = streamParams.toString() ? `?${streamParams.toString()}` : "";
  es = new EventSource(`${base}/stream${qs}`);
  es.onmessage = (msg) => {
    try {
      deliver(JSON.parse(msg.data));
    } catch {
      /* ignore malformed frame */
    }
  };
  es.onerror = () => {
    // EventSource auto-reconnects; only surface if the browser gave up and polling is off too.
    if (!done && es?.readyState === EventSource.CLOSED && !pollTimer) {
      h.onError?.(new ApiError("Trace stream disconnected", "SSE_CLOSED", 0));
    }
  };

  // 2) Polled events (works through tunnels and proxies that buffer SSE).
  const poll = async () => {
    pollTimer = null;
    if (done) return;
    try {
      const list = await request<unknown>(`${base}/events?after_id=${lastId}`);
      if (Array.isArray(list)) list.forEach(deliver);
    } catch (err) {
      // Older backends may only support SSE.
      if (err instanceof ApiError && [404, 405].includes(err.status)) return;
    }
    if (!done) pollTimer = setTimeout(poll, 1000);
  };
  pollTimer = setTimeout(poll, 600);

  return () => {
    done = true;
    es?.close();
    if (pollTimer) clearTimeout(pollTimer);
  };
}

/**
 * Fix-phase events while POST /fix runs (it blocks until Graph 2 finishes).
 * The backend streams Graph 2 on the same SSE endpoint, after replaying the
 * stored Graph 1 events, so we keep the stream open and keep only the
 * remediator / verifier / rescore stages. The mock emits the exact same
 * shapes, so FixPanel has one code path.
 */
const FIX_STAGES = new Set(["remediator", "verifier", "rescore"]);

export function subscribeFixEvents(
  scanId: string,
  tier1Ids: string[],
  onEvent: (e: TraceEvent) => void,
): () => void {
  if (USE_MOCK) {
    let cancelled = false;
    (async () => {
      await Promise.resolve();
      for (const { delay, ...e } of buildMockFixEvents(scanId, tier1Ids)) {
        await sleep(delay);
        if (cancelled) return;
        onEvent(e);
      }
    })();
    return () => {
      cancelled = true;
    };
  }
  return subscribeTrace(
    scanId,
    { onEvent: (e) => FIX_STAGES.has(e.stage.toLowerCase()) && onEvent(e) },
    { stayOpen: true, mode: "fix" },
  );
}

/** Scripted Graph 2 run mirroring backend/app/graphs/fix_graph.py emits, incl. one self-heal. */
function buildMockFixEvents(scanId: string, tier1Ids: string[]) {
  const byId = new Map(MOCK_SCAN_DETAIL.findings.map((f) => [f.id, f]));
  const tier2 = MOCK_SCAN_DETAIL.findings.filter((f) => !f.is_false_positive && f.fix_tier === "tier_2_review");
  const healId = tier1Ids[1];
  let id = 1000;
  const out: (TraceEvent & { delay: number })[] = [];
  const ev = (
    delay: number,
    event_type: TraceEvent["event_type"],
    stage: string,
    message: string,
    payload_json: Record<string, unknown> = {},
    tool_name: string | null = null,
  ) =>
    out.push({ delay, id: id++, scan_id: scanId, event_type, stage, message, payload_json, tool_name, created_at: new Date().toISOString() });

  ev(250, "stage", "remediator", `Remediating ${tier1Ids.length} Tier-1 + ${tier2.length} Tier-2 findings in parallel (attempt #1)...`, { attempt: 1, retrying_ids: [] });
  for (const fid of tier1Ids) {
    const f = byId.get(fid)!;
    ev(260, "fix_status", "remediator", `Applied Tier-1 patch to ${f.file_path} (${f.algorithm} -> ${f.recommended_target})`, { finding_id: fid, file_path: f.file_path, fix_tier: f.fix_tier, attempt: 1 });
  }
  for (const f of tier2) {
    ev(160, "fix_status", "remediator", `Generated Tier-2 review diff for ${f.file_path} (${f.algorithm} -> ${f.recommended_target}; not auto-applied)`, { finding_id: f.id, file_path: f.file_path, fix_tier: f.fix_tier, auto_applied: false });
  }
  ev(300, "stage", "verifier", "Running syntax check (py_compile / node --check) + crypto re-scan (attempt #1)...", { attempt: 1 });
  for (const fid of tier1Ids) {
    const f = byId.get(fid)!;
    const bad = fid === healId;
    ev(bad ? 380 : 300, "fix_status", "verifier", `Verify ${f.file_path} [${f.algorithm}]: ${bad ? "✗ syntax" : "✓"}`, {
      finding_id: fid, file_path: f.file_path, syntax_ok: !bad, rescan_clean: !bad, attempt: 1,
      errors: bad ? ["NameError: name 'AES' is not defined"] : [],
    }, "py_compile / node --check");
  }
  if (healId) {
    const f = byId.get(healId)!;
    ev(420, "stage", "remediator", "Self-healing: feeding 1 compiler error back to the model (attempt #2)...", { attempt: 2, retrying_ids: [healId] });
    ev(520, "fix_status", "remediator", `Applied Tier-1 patch to ${f.file_path} (${f.algorithm} -> ${f.recommended_target})`, { finding_id: healId, file_path: f.file_path, fix_tier: f.fix_tier, attempt: 2 });
    ev(300, "stage", "verifier", "Running syntax check (py_compile / node --check) + crypto re-scan (attempt #2)...", { attempt: 2 });
    ev(340, "fix_status", "verifier", `Verify ${f.file_path} [${f.algorithm}]: ✓`, { finding_id: healId, file_path: f.file_path, syntax_ok: true, rescan_clean: true, attempt: 2, errors: [] }, "py_compile / node --check");
  }
  ev(260, "fix_status", "rescore", "Rescored readiness 42 -> 78", { before_score: 42, after_score: 78, fixed_count: tier1Ids.length, syntax_ok: true, rescan_clean: true });
  ev(120, "scan_complete", "rescore", "Remediation verified and rescored (42 -> 78)", { before_score: 42, after_score: 78, fixed_count: tier1Ids.length });
  return out;
}
