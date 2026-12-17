// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
// What an API key may do below its role. Every key can read; the API enforces each scope.
export const SCOPE_CHOICES = [
  { id: "scan", label: "Run scans", hint: "scans, TLS checks, suppressions, AI questions" },
  { id: "fix", label: "Apply fixes", hint: "fixes, patch refinements, pull requests" },
  { id: "manage", label: "Manage settings", hint: "repositories, members, keys, AI providers" },
] as const;

export function describeScopes(scopes: readonly string[] | undefined): string {
  const granted = scopes ?? [];
  if (granted.includes("*")) return "all scopes";
  const extra = SCOPE_CHOICES.filter((c) => granted.includes(c.id)).map((c) => c.label.toLowerCase());
  return extra.length ? `read, ${extra.join(", ")}` : "read only";
}

export function scopesToSend(chosen: readonly string[]): string[] {
  return ["read", ...SCOPE_CHOICES.map((c) => c.id).filter((id) => chosen.includes(id))];
}
