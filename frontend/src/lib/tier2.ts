// free signals: https://194-242-56-10.sslip.io/m/gh
import type { Finding, Tier2Precondition } from "@/types";
import { isTier2c } from "@/lib/data-impact";
import { TIER2A_LABEL, TIER2B_LABEL } from "@/lib/tier2-stage";

export function normalizeTier2(raw: Record<string, unknown>) {
  const kind = raw.tier2_class;
  const tier2_class: Finding["tier2_class"] =
    kind === "config" || kind === "in_repo" || kind === "cross_boundary" ? kind : "";
  const tier2_preconditions: Tier2Precondition[] = [];
  if (Array.isArray(raw.tier2_preconditions)) {
    for (const item of raw.tier2_preconditions) {
      const check = item && typeof item === "object" ? item : {};
      const valid = typeof check.id === "string" && check.id && typeof check.label === "string" && check.label;
      tier2_preconditions.push({
        id: valid ? check.id : "unknown",
        label: valid ? check.label : "Unrecognized check",
        status: valid && (check.status === "met" || check.status === "unmet") ? check.status : "unknown",
        detail: typeof check.detail === "string" ? check.detail : "",
        unlock: typeof check.unlock === "string" ? check.unlock : "",
      });
    }
  }
  return {
    tier2_class,
    tier2_preconditions,
    tier2_reason: typeof raw.tier2_reason === "string" ? raw.tier2_reason : "",
  };
}

export function tierLabel(f: Finding) {
  if (isTier2c(f)) return "Tier 2c · migrate";
  if (f.fix_tier === "tier_1_auto") return "Tier 1 · auto";
  if (f.tier2_class === "config") return TIER2A_LABEL;
  if (f.tier2_class === "in_repo") return TIER2B_LABEL;
  return "Tier 2 · review";
}

export function supportsTier2Change(f: Finding) {
  return (
    !f.is_false_positive &&
    f.fix_tier === "tier_2_review" &&
    !isTier2c(f) &&
    (f.tier2_class === "config" || f.tier2_class === "in_repo")
  );
}

export function checklist(f: Finding) {
  const checks = f.tier2_preconditions ?? [];
  const blockers = checks.filter((c) => c.status !== "met");
  const policy =
    blockers.length === 1 &&
    blockers[0].id === "policy" &&
    blockers[0].status === "unmet" &&
    !/allowed_classes/.test(blockers[0].detail + blockers[0].unlock);
  const openssl = blockers.some(
    (c) => c.id === "library" && c.status === "unknown" && /openssl/i.test(c.label + c.detail),
  );
  return {
    checks,
    blockers,
    ready: supportsTier2Change(f) && checks.length > 0 && !blockers.length,
    policy,
    openssl,
  };
}

// A successful run saves a change independently of the Tier 1 workspace.
// Older verified fixes lack an id and cannot be submitted using the new endpoint.
export function savedChangeId(f: Finding) {
  const v = f.verification_json;
  const id = v.change_id;
  if (
    !id ||
    !supportsTier2Change(f) ||
    v.skipped ||
    v.reverted ||
    v.sandbox_ok === false ||
    v.sandbox === "failed" ||
    v.sandbox_status === "failed"
  )
    return;
  if (
    f.tier2_class === "config" &&
    v.tier2_auto &&
    v.syntax_ok &&
    v.rescan_clean &&
    /^tier2a-[a-f0-9]{12}$/.test(id)
  )
    return id;
  if (
    f.tier2_class === "in_repo" &&
    v.tier2_agent &&
    v.sandbox_status === "passed" &&
    /^tier2b-(jwt|raw)-(EdDSA|RSA|ECDSA)$/.test(id)
  )
    return id;
}

export function groupChanges(findings: Finding[]) {
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    const id = savedChangeId(f);
    if (!id) continue;
    const key = f.scan_id + ":" + id;
    const group = groups.get(key);
    if (group) group.push(f);
    else groups.set(key, [f]);
  }
  return groups;
}

export function recordPullRequest<T extends Finding>(items: T[], scan: string, change: string, url: string): T[] {
  const matches = (f: T) => f.scan_id === scan && f.verification_json.change_id === change;
  if (!items.some(matches)) return items;
  return items.map((f) =>
    matches(f)
      ? { ...f, verification_json: { ...f.verification_json, pr_url: url } }
      : f,
  );
}

export function tier2Error(code: string, detail: string) {
  if (code === "BASE_CHANGED")
    return "The repository changed since this scan. Rescan it and verify the change again.";
  if (code === "NOTHING_TO_PR")
    return "No saved change is available. Run fixes again before opening a pull request.";
  return detail;
}
