/**
 * Mock data used when NEXT_PUBLIC_USE_MOCK=true.
 * Shapes match src/types.ts exactly. Numbers mirror the demo script
 * (before 42 -> after 78, FP reduction, $0.0x cost).
 */
import type {
  CBOMResponse,
  Finding,
  FixResponse,
  GitHubPRResponse,
  ScanDetail,
  ScanSummary,
  TraceEvent,
} from "@/types";

export const MOCK_SCAN_ID = "scn_pygoat_7f3a";
const REPO = "https://github.com/adeyosemanputra/pygoat";

/**
 * Sample repositories for the launcher: upstream OWASP projects (the PR bot opens
 * pull requests from its own fork). The backend can pre-cache them: python -m app.scanner.warm
 *   PyGoat      → Tier-1 story (MD5/SHA-1 password hashes: auto-fix + verify)
 *   Juice Shop  → Tier-2 story (RS256 login tokens and a hard-coded RSA key → ML-DSA plan)
 *   NodeGoat    → JavaScript (RSA TLS key)
 */
export const PRESET_REPOS = [
  { label: "OWASP PyGoat", language: "Python · Django", url: "https://github.com/adeyosemanputra/pygoat" },
  { label: "OWASP Juice Shop", language: "TypeScript · RSA + JWT", url: "https://github.com/juice-shop/juice-shop" },
  { label: "OWASP NodeGoat", language: "Node.js · Express", url: "https://github.com/OWASP/NodeGoat" },
] as const;

const t = (offsetSec: number) =>
  new Date(Date.UTC(2026, 11, 8, 10, 0, offsetSec)).toISOString();

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

const base = { scan_id: MOCK_SCAN_ID, verification_json: {} } as const;

export const MOCK_FINDINGS: Finding[] = [
  {
    ...base,
    id: "fnd_01",
    file_path: "introduction/views.py",
    line_start: 214,
    line_end: 216,
    language: "python",
    algorithm: "MD5",
    standard_ref: "NIST SP 800-131A Rev.2",
    is_false_positive: false,
    severity: "high",
    migration_wave: 1,
    vulnerability_score: 9,
    urgency_score: 7,
    exposure_score: 8,
    risk_score: 50.4,
    data_context: "Password reset token derived from user email + timestamp",
    ai_reasoning:
      "read_file_lines shows md5(email + str(time)) is returned as the reset token in a URL. MD5 is classically collision-broken; the token gates account takeover, so this is security-relevant, not a checksum. Drop-in replacement with SHA-256 preserves the hex-digest interface.",
    code_snippet:
      'def gen_reset_token(email):\n    raw = (email + str(time.time())).encode()\n    return hashlib.md5(raw).hexdigest()',
    fix_tier: "tier_1_auto",
    recommended_target: "SHA-256",
    patch_diff: `--- a/introduction/views.py
+++ b/introduction/views.py
@@ -212,6 +212,6 @@

 def gen_reset_token(email):
     raw = (email + str(time.time())).encode()
-    return hashlib.md5(raw).hexdigest()
+    return hashlib.sha256(raw).hexdigest()


`,
  },
  {
    ...base,
    id: "fnd_02",
    file_path: "introduction/utility.py",
    line_start: 41,
    line_end: 44,
    language: "python",
    algorithm: "3DES",
    standard_ref: "NIST SP 800-131A Rev.2 (3DES disallowed after 2023)",
    is_false_positive: false,
    severity: "high",
    migration_wave: 1,
    vulnerability_score: 8,
    urgency_score: 8,
    exposure_score: 7,
    risk_score: 44.8,
    data_context: "Encrypts session cookie payload at rest",
    ai_reasoning:
      "search_repo('DES3.new') finds a single call site encrypting cookie data with a static key in ECB mode. 64-bit block cipher (Sweet32) plus ECB leaks structure. AES-256-GCM is a symmetric Tier-1 swap with authenticated encryption.",
    code_snippet:
      "cipher = DES3.new(SECRET_KEY[:24], DES3.MODE_ECB)\nct = cipher.encrypt(pad(data, 8))",
    fix_tier: "tier_1_auto",
    recommended_target: "AES-256-GCM",
    patch_diff: `--- a/introduction/utility.py
+++ b/introduction/utility.py
@@ -39,7 +39,8 @@

 def encrypt_cookie(data: bytes) -> bytes:
-    cipher = DES3.new(SECRET_KEY[:24], DES3.MODE_ECB)
-    ct = cipher.encrypt(pad(data, 8))
-    return ct
+    cipher = AES.new(SECRET_KEY[:32], AES.MODE_GCM)
+    ct, tag = cipher.encrypt_and_digest(data)
+    return cipher.nonce + tag + ct


`,
  },
  {
    ...base,
    id: "fnd_03",
    file_path: "pygoat/settings.py",
    line_start: 152,
    line_end: 152,
    language: "python",
    algorithm: "TLS 1.2",
    standard_ref: "NIST SP 800-52 Rev.2",
    is_false_positive: false,
    severity: "medium",
    migration_wave: 1,
    vulnerability_score: 6,
    urgency_score: 7,
    exposure_score: 8,
    risk_score: 33.6,
    data_context: "Outbound SMTP / API client TLS minimum version",
    ai_reasoning:
      "read_manifest + read_file_lines: ssl minimum pinned to TLSv1_2. TLS 1.2 cannot negotiate hybrid PQ key exchange. Raising the floor to TLS 1.3 enables X25519MLKEM768 where the peer supports it. Static analysis cannot see load-balancer negotiation; use the Live TLS Probe to confirm.",
    code_snippet: "SSL_MIN_VERSION = ssl.TLSVersion.TLSv1_2",
    fix_tier: "tier_1_auto",
    recommended_target: "TLS 1.3 + X25519MLKEM768",
    patch_diff: `--- a/pygoat/settings.py
+++ b/pygoat/settings.py
@@ -150,5 +150,5 @@
 # Outbound TLS policy
-SSL_MIN_VERSION = ssl.TLSVersion.TLSv1_2
+SSL_MIN_VERSION = ssl.TLSVersion.TLSv1_3

`,
  },
  {
    ...base,
    id: "fnd_04",
    file_path: "introduction/views.py",
    line_start: 388,
    line_end: 393,
    language: "python",
    algorithm: "RSA-2048 / JWT RS256",
    standard_ref: "NIST FIPS 204 (ML-DSA)",
    is_false_positive: false,
    severity: "critical",
    migration_wave: 2,
    vulnerability_score: 10,
    urgency_score: 9,
    exposure_score: 9,
    risk_score: 81,
    data_context:
      "Signs long-lived auth JWTs (exp=30d); tokens logged by reverse proxy",
    ai_reasoning:
      "RS256 signatures are Shor-breakable. Tokens are long-lived and persisted in proxy logs, so a harvest-now-decrypt-later adversary can forge sessions once a CRQC exists within the 10-year shelf life. Migration to ML-DSA-65 changes key format, token size, and every verifier, so this is a Tier-2 diff for human review and is never auto-applied.",
    code_snippet:
      'private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\ntoken = jwt.encode(payload, private_key, algorithm="RS256")',
    fix_tier: "tier_2_review",
    recommended_target: "ML-DSA-65 (FIPS 204)",
    patch_diff: `--- a/introduction/views.py
+++ b/introduction/views.py
@@ -386,9 +386,10 @@

 def issue_token(payload):
-    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
-    token = jwt.encode(payload, private_key, algorithm="RS256")
+    # PQC: ML-DSA-65 (FIPS 204). Verifiers must be migrated in the same release.
+    signer = oqs.Signature("ML-DSA-65", secret_key=load_mldsa_key())
+    token = pq_jwt.encode(payload, signer, alg="ML-DSA-65")
     return token


`,
  },
  {
    ...base,
    id: "fnd_05",
    file_path: "introduction/crypto_lab.py",
    line_start: 27,
    line_end: 31,
    language: "python",
    algorithm: "ECDH P-256",
    standard_ref: "NIST FIPS 203 (ML-KEM)",
    is_false_positive: false,
    severity: "high",
    migration_wave: 2,
    vulnerability_score: 9,
    urgency_score: 8,
    exposure_score: 9,
    risk_score: 64.8,
    data_context: "Key agreement for encrypted lab-export archives",
    ai_reasoning:
      "ECDH on P-256 is Shor-breakable. Exported archives are stored long-term, which makes them a classic HNDL target. Recommend hybrid X25519MLKEM768 so classical security holds even if ML-KEM is weakened. Tier-2: protocol change.",
    code_snippet:
      "priv = ec.generate_private_key(ec.SECP256R1())\nshared = priv.exchange(ec.ECDH(), peer_pub)",
    fix_tier: "tier_2_review",
    recommended_target: "Hybrid X25519MLKEM768",
    patch_diff: `--- a/introduction/crypto_lab.py
+++ b/introduction/crypto_lab.py
@@ -25,7 +25,7 @@

 def derive_archive_key(peer_pub):
-    priv = ec.generate_private_key(ec.SECP256R1())
-    shared = priv.exchange(ec.ECDH(), peer_pub)
+    kem = HybridKEM("X25519MLKEM768")
+    shared = kem.decapsulate(peer_pub)
     return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"qp").derive(shared)

`,
  },
  {
    ...base,
    id: "fnd_06",
    file_path: "introduction/lab_code/a3.py",
    line_start: 12,
    line_end: 12,
    language: "python",
    algorithm: "SHA-1",
    standard_ref: "NIST SP 800-131A Rev.2",
    is_false_positive: false,
    severity: "medium",
    migration_wave: 3,
    vulnerability_score: 6,
    urgency_score: 5,
    exposure_score: 6,
    risk_score: 18,
    data_context: "HMAC for internal CSRF nonce",
    ai_reasoning:
      "HMAC-SHA1 is not practically broken for MAC use, but SHA-1 is deprecated. Low exposure (internal nonce, short-lived). Upgrade to HMAC-SHA256 opportunistically.",
    code_snippet: "sig = hmac.new(key, msg, hashlib.sha1).hexdigest()",
    fix_tier: "tier_1_auto",
    recommended_target: "HMAC-SHA-256",
    patch_diff: `--- a/introduction/lab_code/a3.py
+++ b/introduction/lab_code/a3.py
@@ -10,5 +10,5 @@

 def sign(key, msg):
-    sig = hmac.new(key, msg, hashlib.sha1).hexdigest()
+    sig = hmac.new(key, msg, hashlib.sha256).hexdigest()
     return sig
`,
  },
  // --- Tier 2c: existing data depends on the algorithm -------------------------
  {
    ...base,
    id: "fnd_09",
    file_path: "introduction/views.py",
    line_start: 212,
    line_end: 212,
    language: "python",
    algorithm: "MD5",
    standard_ref: "NIST SP 800-63B (memorized secret verifiers)",
    is_false_positive: false,
    severity: "high",
    migration_wave: 2,
    vulnerability_score: 9,
    urgency_score: 8,
    exposure_score: 8,
    risk_score: 57.6,
    data_context: "Login password verifier stored in the users table",
    ai_reasoning:
      "Passwords are hashed with unsalted MD5 and compared with the stored value at login. Swapping in SHA-256 would lock every existing user out, so this needs a migration, not a drop-in fix.",
    code_snippet:
      "hashed = hashlib.md5(password.encode()).hexdigest()\nif hashed == user.password_hash:\n    login(request, user)",
    fix_tier: "tier_2_review",
    recommended_target: "Argon2id (rehash on login)",
    patch_diff: "",
    data_impact: "stored",
    data_impact_reason: "it hashes a password (password): stored hashes would stop matching at login",
    data_impact_plan:
      "Rehash on login: keep verifying the old hash, and when a user signs in successfully store a new Argon2id (or bcrypt) hash with an algorithm marker and use it from then on. New accounts get the new hash only. After a set period, force a password reset for accounts never migrated, then remove the old verification path. Rollback: the old hash stays readable until that last step.",
  },
  // --- AI-dismissed false positives -----------------------------------------
  {
    ...base,
    id: "fnd_07",
    file_path: "introduction/static_cache.py",
    line_start: 8,
    line_end: 8,
    language: "python",
    algorithm: "MD5",
    standard_ref: "",
    is_false_positive: true,
    severity: "info",
    migration_wave: 3,
    vulnerability_score: 1,
    urgency_score: 1,
    exposure_score: 1,
    risk_score: 0.1,
    data_context: "ETag for static asset cache busting",
    ai_reasoning:
      "Dismissed: md5 is used only to fingerprint public static files for HTTP ETags. No secret, no authentication decision, no confidentiality. Not a security use of the hash.",
    code_snippet: "etag = hashlib.md5(file_bytes).hexdigest()",
    fix_tier: "tier_1_auto",
    recommended_target: "",
    patch_diff: "",
  },
  {
    ...base,
    id: "fnd_08",
    file_path: "docs/CONTRIBUTING.md",
    line_start: 54,
    line_end: 54,
    language: "markdown",
    algorithm: "SHA-1",
    standard_ref: "",
    is_false_positive: true,
    severity: "info",
    migration_wave: 3,
    vulnerability_score: 0,
    urgency_score: 0,
    exposure_score: 0,
    risk_score: 0,
    data_context: "Git commit hash reference in documentation",
    ai_reasoning:
      "Dismissed: a public Git commit SHA in docs. Commit hashes carry zero confidentiality risk, and SHA-1 collision weakness is classical, not Shor's. Not quantum-vulnerable.",
    code_snippet: "Rebase onto commit `a94a8fe5ccb19ba61c4c0873d391e987982fbbd3`",
    fix_tier: "tier_1_auto",
    recommended_target: "",
    patch_diff: "",
  },
  {
    ...base,
    id: "fnd_11",
    file_path: "requirements.txt",
    line_start: 19,
    line_end: 19,
    language: "text",
    algorithm: "RSA",
    standard_ref: "",
    is_false_positive: true,
    severity: "info",
    migration_wave: 3,
    vulnerability_score: 0,
    urgency_score: 0,
    exposure_score: 0,
    risk_score: 0,
    data_context: "Package name match: 'rsa' dependency",
    ai_reasoning:
      "Dismissed: regex matched the 'rsa' package in requirements.txt. search_repo finds no 'import rsa' anywhere; it is a transitive pin with no call sites.",
    code_snippet: "rsa==4.9",
    fix_tier: "tier_2_review",
    recommended_target: "",
    patch_diff: "",
  },
  {
    ...base,
    id: "fnd_10",
    file_path: "introduction/tests/test_hash.py",
    line_start: 33,
    line_end: 33,
    language: "python",
    algorithm: "MD5",
    standard_ref: "",
    is_false_positive: true,
    severity: "info",
    migration_wave: 3,
    vulnerability_score: 0,
    urgency_score: 0,
    exposure_score: 0,
    risk_score: 0,
    data_context: "Test fixture asserting known-vulnerable behaviour",
    ai_reasoning:
      "Dismissed: test file intentionally asserts MD5 output for the vulnerable lab. Not shipped in the request path.",
    code_snippet: 'assert md5_hex("goat") == "c5f0c5bbd2b3d1b6c3b0e3b0d5e7b7f1"',
    fix_tier: "tier_1_auto",
    recommended_target: "",
    patch_diff: "",
  },
  {
    ...base,
    id: "fnd_config",
    file_path: "deploy/nginx.conf",
    line_start: 4, line_end: 4, language: "nginx",
    algorithm: "ECDH", standard_ref: "TLS 1.3",
    is_false_positive: false, severity: "medium", migration_wave: 2,
    vulnerability_score: 7, urgency_score: 6, exposure_score: 8, risk_score: 33.6,
    data_context: "TLS key exchange",
    ai_reasoning: "The server explicitly lists classical groups. Older clients still need those groups during migration.",
    code_snippet: "ssl_ecdh_curve X25519:prime256v1;",
    fix_tier: "tier_2_review", tier2_class: "config",
    tier2_reason: "This server can offer a hybrid group first while retaining both existing groups.",
    tier2_preconditions: [
      {id:"tls13", label:"TLS 1.3 enabled", status:"met", detail:"TLS 1.3 is permitted by this configuration.", unlock:""},
      {id:"library", label:"OpenSSL 3.5 or newer", status:"unknown", detail:"The deployed version is missing from the repository.", unlock:"Check openssl version on the server before changing the group list."},
      {id:"policy", label:"Tier 2 pull requests allowed", status:"unmet", detail:"The repository has not opted in.", unlock:"Set tier2.auto_pr to true in quantumpatch.yaml after review."}
    ],
    recommended_target:"X25519MLKEM768",
    patch_diff: `--- a/deploy/nginx.conf
+++ b/deploy/nginx.conf
@@ -4 +4 @@
-ssl_ecdh_curve X25519:prime256v1;
+ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
`,
  },
];

// ---------------------------------------------------------------------------
// Scans
// ---------------------------------------------------------------------------

export const MOCK_SCAN_DETAIL: ScanDetail = {
  id: MOCK_SCAN_ID,
  repo_url: REPO,
  repo_local_path: null,
  status: "done",
  compliance_profile: "NIST_PQC",
  data_shelf_life_years: 10,
  before_score: 42,
  after_score: null,
  metrics_json: {
    total_candidates: MOCK_FINDINGS.length,
    confirmed_findings: MOCK_FINDINGS.length - 4,
    false_positives: 4,
    fp_reduction_pct: 400 / MOCK_FINDINGS.length,
    total_cost_usd: 0.034,
    latency_ms: 38_420,
  },
  pr_url: null,
  error_message: null,
  cbom_json: null,
  created_at: t(0),
  updated_at: t(38),
  findings: MOCK_FINDINGS,
};

export const MOCK_SCAN_HISTORY: ScanSummary[] = [
  {
    id: MOCK_SCAN_ID,
    repo_url: REPO,
    status: "done",
    compliance_profile: "NIST_PQC",
    data_shelf_life_years: 10,
    before_score: 42,
    after_score: 78,
    metrics_json: MOCK_SCAN_DETAIL.metrics_json,
    pr_url: "https://github.com/adeyosemanputra/pygoat/pull/1",
    error_message: null,
    created_at: t(0),
    updated_at: t(120),
  },
  {
    id: "scn_nodegoat_2b91",
    repo_url: "https://github.com/OWASP/NodeGoat",
    status: "done",
    compliance_profile: "CNSA_2_0",
    data_shelf_life_years: 15,
    before_score: 37,
    after_score: 71,
    metrics_json: {
      total_candidates: 14,
      confirmed_findings: 8,
      false_positives: 6,
      fp_reduction_pct: 42.9,
      total_cost_usd: 0.041,
      latency_ms: 44_100,
    },
    pr_url: null,
    error_message: null,
    created_at: t(-3600),
    updated_at: t(-3540),
  },
  {
    id: "scn_err_0c12",
    repo_url: "https://github.com/example/huge-monorepo",
    status: "error",
    compliance_profile: "NIST_PQC",
    data_shelf_life_years: 10,
    before_score: null,
    after_score: null,
    metrics_json: {},
    pr_url: null,
    error_message: "Repository exceeds 50 MB clone cap",
    created_at: t(-7200),
    updated_at: t(-7195),
  },
];

// ---------------------------------------------------------------------------
// Trace (SSE) — replayed by the mock stream with delays
// ---------------------------------------------------------------------------

type EvtSeed = Omit<TraceEvent, "id" | "scan_id" | "created_at"> & {
  /** ms after previous event (mock playback only) */
  delay: number;
};

const ev = (
  event_type: TraceEvent["event_type"],
  stage: string,
  message: string,
  delay: number,
  extra: Partial<Pick<TraceEvent, "tool_name" | "payload_json">> = {},
): EvtSeed => ({
  event_type,
  stage,
  message,
  delay,
  tool_name: extra.tool_name ?? null,
  payload_json: extra.payload_json ?? {},
});

const SEEDS: EvtSeed[] = [
  // Mirrors backend/app/graphs/scan_graph.py emits (stages, messages, payload keys).
  ev("stage", "recon", "Starting shallow clone (--depth 1, <50 MB cap) for https://github.com/adeyosemanputra/pygoat", 200, {
    payload_json: { repo_url: REPO },
  }),
  ev("tool_call", "recon", "Inspecting repository manifests and dependency stack", 500, { tool_name: "read_manifest" }),
  ev("observation", "recon", "Repository cloned and manifests inspected (2,481 chars)", 700, { tool_name: "read_manifest" }),
  ev("stage", "scanner", "Running deterministic AST + Regex cryptographic scan (top 15 candidates)...", 300),
  ev("observation", "scanner", "Deterministic scan finished in 1412ms — 10 candidates queued (3DES, ECDH, MD5, RSA, SHA-1, TLS)", 1000, {
    payload_json: { candidate_count: 10, scan_ms: 1412, algorithms: ["3DES", "ECDH", "MD5", "RSA", "SHA-1", "TLS"] },
  }),
  ev("stage", "analyst", "AI Analyst investigating 10 candidates in parallel (Sem=4)...", 400, { payload_json: { candidate_count: 10 } }),
  ev("thought", "analyst", "Investigating MD5 candidate at introduction/static_cache.py:8...", 500),
  ev("tool_call", "analyst", "read_file_lines(introduction/static_cache.py, 1-23)", 400, {
    tool_name: "read_file_lines",
    payload_json: { rel_path: "introduction/static_cache.py", start_line: 1, end_line: 23 },
  }),
  ev("observation", "analyst", "Read context around introduction/static_cache.py:8 (612 chars)", 500, { tool_name: "read_file_lines" }),
  verdict("fnd_07", 400),
  ev("tool_call", "analyst", 'search_repo({"pattern": "import rsa"})', 500, {
    tool_name: "search_repo",
    payload_json: { tool: "search_repo", args: { pattern: "import rsa" } },
  }),
  ev("observation", "analyst", "search_repo returned 0 chars of context", 500, { tool_name: "search_repo" }),
  verdict("fnd_09", 300),
  verdict("fnd_08", 450),
  verdict("fnd_10", 350),
  ev("thought", "analyst", "Investigating RSA-2048 / JWT RS256 candidate at introduction/views.py:388...", 600),
  ev("tool_call", "analyst", "read_file_lines(introduction/views.py, 378-403)", 400, {
    tool_name: "read_file_lines",
    payload_json: { rel_path: "introduction/views.py", start_line: 378, end_line: 403 },
  }),
  ev("observation", "analyst", "Read context around introduction/views.py:388 (1,104 chars)", 500, { tool_name: "read_file_lines" }),
  verdict("fnd_04", 400),
  verdict("fnd_05", 400),
  verdict("fnd_01", 300),
  verdict("fnd_02", 250),
  verdict("fnd_03", 250),
  verdict("fnd_06", 250),
  ev("stage", "planner", "Computing V x U x E risk scores, Waves 1-3 migration plan, unified diffs, and CycloneDX 1.6 CBOM...", 500),
  ev("scan_complete", "planner", "Scan complete: readiness 42/100 · 40% FP reduction · $0.034", 900, {
    payload_json: { before_score: 42, status: "done" },
  }),
];

/** finding_verdict event in the backend's exact message + payload format. */
function verdict(id: string, delay: number): EvtSeed {
  const f = MOCK_FINDINGS.find((x) => x.id === id)!;
  const label = f.is_false_positive ? "FALSE POSITIVE dismissed" : `CONFIRMED (${f.fix_tier})`;
  return ev("finding_verdict", "analyst", `${label}: ${f.algorithm} in ${f.file_path}:${f.line_start} — ${f.ai_reasoning.slice(0, 140)}`, delay, {
    payload_json: {
      finding_id: f.id,
      file_path: f.file_path,
      is_false_positive: f.is_false_positive,
      algorithm: f.algorithm,
      fix_tier: f.fix_tier,
      severity: f.severity,
    },
  });
}

export const MOCK_TRACE: (TraceEvent & { delay: number })[] = (() => {
  let clock = 0;
  return SEEDS.map((s, i) => {
    clock += s.delay;
    return {
      ...s,
      id: i + 1,
      scan_id: MOCK_SCAN_ID,
      created_at: new Date(Date.parse(t(0)) + clock).toISOString(),
    };
  });
})();

// ---------------------------------------------------------------------------
// Fix / CBOM / PR
// ---------------------------------------------------------------------------

const TIER1_IDS = new Set(["fnd_01", "fnd_02", "fnd_03", "fnd_06"]);

export const MOCK_FIX_RESPONSE: FixResponse = {
  scan_id: MOCK_SCAN_ID,
  syntax_ok: true,
  rescan_clean: true,
  before_score: 42,
  after_score: 78,
  fixed_count: TIER1_IDS.size,
  findings: MOCK_FINDINGS.map((f) =>
    TIER1_IDS.has(f.id)
      ? {
          ...f,
          verification_json: {
            syntax_ok: true,
            rescan_clean: true,
            attempts: f.id === "fnd_02" ? 2 : 1,
            errors:
              f.id === "fnd_02"
                ? ["attempt 1: NameError: name 'AES' is not defined (added import, retried)"]
                : [],
          },
        }
      : f,
  ),
};

const algo = (
  name: string,
  primitive: string,
  classical: number,
  nistLevel: number,
  ref: string,
) => ({
  type: "cryptographic-asset",
  "bom-ref": `crypto/algorithm/${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`,
  name,
  cryptoProperties: {
    assetType: "algorithm",
    algorithmProperties: {
      primitive,
      executionEnvironment: "software-plain-ram",
      implementationPlatform: "generic",
      classicalSecurityLevel: classical,
      nistQuantumSecurityLevel: nistLevel,
    },
    oid: undefined,
  },
  evidence: { occurrences: [{ location: ref }] },
});

export const MOCK_CBOM: CBOMResponse = {
  scan_id: MOCK_SCAN_ID,
  cbom: {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
    version: 1,
    metadata: {
      timestamp: t(38),
      tools: { components: [{ type: "application", name: "QuantumPatch", version: "1.0.0" }] },
      component: { type: "application", name: "pygoat", "bom-ref": "app/pygoat" },
    },
    components: [
      algo("RSA-2048", "signature", 112, 0, "introduction/views.py#L388"),
      algo("ECDH-P256", "key-agree", 128, 0, "introduction/crypto_lab.py#L27"),
      algo("3DES", "block-cipher", 112, 0, "introduction/utility.py#L41"),
      algo("MD5", "hash", 0, 0, "introduction/views.py#L214"),
      algo("SHA-1", "hash", 63, 0, "introduction/lab_code/a3.py#L12"),
      algo("ML-DSA-65", "signature", 192, 3, "recommended"),
      algo("AES-256-GCM", "ae", 256, 5, "recommended"),
    ],
  },
};

export const MOCK_PR_RESPONSE: GitHubPRResponse = {
  scan_id: MOCK_SCAN_ID,
  pr_url: "https://github.com/adeyosemanputra/pygoat/pull/1",
  branch_name: "quantumpatch/pqc-tier1-fixes",
  title: "QuantumPatch: migrate 4 Tier-1 crypto findings to quantum-safe primitives",
};

export const SAMPLE_REPOSITORIES = MOCK_SCAN_HISTORY.filter((s) => s.status === "done").map((s) => ({
  key: "url:" + s.repo_url.toLowerCase(),
  repo_url: s.repo_url,
  repo_id: null,
  name: s.repo_url.split("/").slice(-2).join("/"),
  scan_id: s.id,
  scanned_at: s.updated_at,
}));

export const SAMPLE_FINDINGS: Finding[] = [
  ...MOCK_FINDINGS,
  {
    ...MOCK_FINDINGS[0],
    scan_id: "scn_nodegoat_2b91",
    id: "node_demo_01",
    file_path: "app/session.js",
    line_start: 12,
    line_end: 12,
    language: "javascript",
    code_snippet: 'const digest = crypto.createHash("md5").update(token).digest("hex");',
    data_context: "Session token digest",
    ai_reasoning: "This example uses MD5 to generate a session token digest.",
    patch_diff: "",
  },
];
