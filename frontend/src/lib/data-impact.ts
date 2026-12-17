// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
/** Engine data impact (stateful-data classifier): would swapping the algorithm break data that exists? */

export type DataImpact = "" | "stored" | "external" | "none";

export function normalizeDataImpact(v: unknown): DataImpact {
  return v === "stored" || v === "external" || v === "none" ? v : "";
}

/** Tier 2c: a Tier-2 finding because existing data ("stored") or another system ("external") depends on
 *  the algorithm. It is migrated with a plan, never auto-patched. */
export function isTier2c(f: { fix_tier: string; data_impact?: string; tier2_class?: string }): boolean {
  return (
    f.tier2_class === "cross_boundary" ||
    (f.fix_tier === "tier_2_review" && (f.data_impact === "stored" || f.data_impact === "external"))
  );
}
