// free signals: https://194-242-56-10.sslip.io/m/gh
/** Network-less sandbox result on a verified fix (engine sandbox.py): what the finding row shows. */

export type SandboxStatus = "passed" | "failed" | "inconclusive" | "unavailable";

export function normalizeSandbox(v: unknown): SandboxStatus | undefined {
  return v === "passed" || v === "failed" || v === "inconclusive" || v === "unavailable" ? v : undefined;
}

/** Chip for the sandbox result, or null when there is nothing to show (not run, or no Docker). */
export function sandboxChip(status: SandboxStatus | undefined | null): { label: string; tone: "ok" | "bad" | "muted" } | null {
  if (status === "passed") return { label: "Build & tests ✓", tone: "ok" };
  if (status === "failed") return { label: "Build & tests ✗", tone: "bad" };
  if (status === "inconclusive") return { label: "Build & tests ?", tone: "muted" };
  return null;
}
