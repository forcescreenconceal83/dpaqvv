// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { tierLabel } from "@/lib/tier2";
import { sandboxChip } from "@/lib/sandbox";
import { useMemo, useState } from "react";
import { Tabs } from "radix-ui";
import { Check, ChevronRight, Search, ShieldCheck, Sparkles, X } from "lucide-react";
import type { Finding } from "@/types";
import { isVerified, SEVERITY_ORDER, severityTone, splitPath } from "@/lib/format";

export type FindingsFilter = "active" | "1" | "2" | "3" | "dismissed";
type TierFilter = "all" | "tier_1_auto" | "tier_2_review";

export function TierBadge({ finding }: { finding: Finding }) {
  const tone = finding.fix_tier === "tier_1_auto" ? "border-seaglass/30 text-seaglass"
    : finding.tier2_class === "config" || finding.tier2_class === "in_repo"
      ? "border-lattice/35 text-lattice" : "border-brass/35 text-brass";
  return (
    <span title={finding.tier2_reason} className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] ${tone}`}>
      {tierLabel(finding)}
    </span>
  );
}

export function VerifyBadges({ f }: { f: Finding }) {
  const v = f.verification_json;
  if (v.skipped) {
    return (
      <span title={v.skip_reason ?? undefined} className="rounded bg-brass/15 px-1.5 py-0.5 text-[11px] text-brass">
        No safe auto-fix
      </span>
    );
  }
  if (v.reverted) {
    return (
      <span title={v.sandbox_ok === false ? v.sandbox_reason : undefined}
            className="rounded bg-breach/15 px-1.5 py-0.5 text-[11px] text-breach">
        {v.sandbox_ok === false ? "Reverted · broke the build" : "Reverted · needs review"}
      </span>
    );
  }
  if (v.tier2_agent) {
    const result = sandboxChip(v.sandbox_status);
    return result && <span title={v.sandbox_reason} className={`text-xs ${result.tone === "ok" ? "text-seaglass" : "text-brass"}`}>{result.label}</span>;
  }
  if (v.syntax_ok == null && v.rescan_clean == null) return null;
  const chip = sandboxChip(v.sandbox);
  const healed = v.self_healed ?? (v.attempts ?? 0) > 1;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <span className={`rounded px-1.5 py-0.5 text-[11px] ${v.syntax_ok ? "bg-seaglass/15 text-seaglass" : "bg-breach/15 text-breach"}`}>
        Syntax {v.syntax_ok ? "✓" : "✗"}
      </span>
      <span className={`rounded px-1.5 py-0.5 text-[11px] ${v.rescan_clean ? "bg-seaglass/15 text-seaglass" : "bg-breach/15 text-breach"}`}>
        Re-scan {v.rescan_clean ? "✓" : "✗"}
      </span>
      {chip && (
        <span
          title={v.sandbox_reason}
          className={`rounded px-1.5 py-0.5 text-[11px] ${
            chip.tone === "ok" ? "bg-seaglass/15 text-seaglass" : chip.tone === "bad" ? "bg-breach/15 text-breach" : "bg-abyss-3 text-mist"
          }`}
        >
          {chip.label}
        </span>
      )}
      {healed && (
        <span className="inline-flex items-center gap-1 rounded bg-lattice/15 px-1.5 py-0.5 text-[11px] text-lattice">
          <Sparkles className="size-3" /> Self-healed
        </span>
      )}
    </span>
  );
}

function RiskBar({ value }: { value: number }) {
  const color = value >= 60 ? "var(--color-breach)" : value >= 30 ? "var(--color-brass)" : "var(--color-mist)";
  return (
    <div className="flex items-center gap-2">
      <span className="w-8 text-right font-mono text-sm tabular-nums" style={{ color }}>
        {Math.round(value)}
      </span>
      <span className="hidden h-1 w-14 overflow-hidden rounded-full bg-abyss-3 sm:block">
        <span className="block h-full rounded-full" style={{ width: `${Math.min(100, value)}%`, background: color }} />
      </span>
    </div>
  );
}

export function FindingsTable({
  findings,
  onOpen,
  filter: controlledFilter,
  onFilterChange,
}: {
  findings: Finding[];
  onOpen: (f: Finding) => void;
  filter?: FindingsFilter;
  onFilterChange?: (next: FindingsFilter) => void;
}) {
  const [internalFilter, setInternalFilter] = useState<FindingsFilter>("active");
  const filter = controlledFilter ?? internalFilter;
  const setFilter = (next: FindingsFilter) => {
    setInternalFilter(next);
    onFilterChange?.(next);
  };
  const [tierFilter, setTierFilter] = useState<TierFilter>("all");
  const [query, setQuery] = useState("");

  const counts = useMemo(() => {
    const active = findings.filter((f) => !f.is_false_positive);
    return {
      active: active.length,
      "1": active.filter((f) => f.migration_wave === 1).length,
      "2": active.filter((f) => f.migration_wave === 2).length,
      "3": active.filter((f) => f.migration_wave === 3).length,
      dismissed: findings.length - active.length,
    };
  }, [findings]);

  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const list = findings.filter((f) => {
      const waveMatch =
        filter === "dismissed"
          ? f.is_false_positive
          : !f.is_false_positive && (filter === "active" || String(f.migration_wave) === filter);
      if (!waveMatch) return false;
      if (filter !== "dismissed" && tierFilter !== "all" && f.fix_tier !== tierFilter) return false;
      if (!needle) return true;
      return (
        f.algorithm.toLowerCase().includes(needle) ||
        f.file_path.toLowerCase().includes(needle) ||
        f.recommended_target.toLowerCase().includes(needle)
      );
    });
    // Open issues first; verified fixes sink to the bottom.
    return list.sort(
      (a, b) =>
        Number(isVerified(a)) - Number(isVerified(b)) ||
        b.risk_score - a.risk_score ||
        SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity],
    );
  }, [findings, filter, tierFilter, query]);

  const TABS: { v: FindingsFilter; label: string }[] = [
    { v: "active", label: "Confirmed" },
    { v: "1", label: "Wave 1" },
    { v: "2", label: "Wave 2" },
    { v: "3", label: "Wave 3" },
    { v: "dismissed", label: "Dismissed by AI" },
  ];

  return (
    <section aria-labelledby="findings-title" className="rounded-lg border border-abyss-3 bg-abyss-2/70">
      <div className="flex flex-col gap-3 border-b border-abyss-3 px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 id="findings-title" className="text-base font-semibold">
            Findings
          </h2>
          <Tabs.Root value={filter} onValueChange={(v) => setFilter(v as FindingsFilter)} className="min-w-0 max-w-full">
            <Tabs.List aria-label="Filter findings" className="qp-scroll flex gap-1 overflow-x-auto">
              {TABS.map((t) => (
                <Tabs.Trigger
                  key={t.v}
                  value={t.v}
                  className="whitespace-nowrap rounded-md px-2.5 py-1 text-[13px] text-mist outline-none hover:text-vellum focus-visible:ring-1 focus-visible:ring-lattice data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
                >
                  {t.label} <span className="font-mono text-[11px] opacity-70">{counts[t.v]}</span>
                </Tabs.Trigger>
              ))}
            </Tabs.List>
          </Tabs.Root>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-mist" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search algorithm, file path, or PQC target…"
              className="w-full rounded-md border border-abyss-3 bg-abyss py-1.5 pl-8 pr-7 text-xs text-vellum placeholder:text-mist/60 outline-none focus:border-lattice"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                aria-label="Clear search"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-mist hover:text-vellum"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>
          {filter !== "dismissed" && (
            <div className="inline-flex rounded-md border border-abyss-3 bg-abyss p-0.5 text-[11px]">
              {(
                [
                  ["all", "All tiers"],
                  ["tier_1_auto", "Tier 1 auto"],
                  ["tier_2_review", "All Tier 2"],
                ] as const
              ).map(([val, lbl]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => setTierFilter(val)}
                  className={`rounded px-2.5 py-1 transition-colors ${
                    tierFilter === val ? "bg-abyss-3 text-vellum" : "text-mist hover:text-vellum"
                  }`}
                >
                  {lbl}
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {rows.length === 0 ? (
        <div className="flex flex-col items-center gap-2 px-4 py-12 text-center text-sm text-mist">
          <ShieldCheck className="size-6 text-seaglass" />
          {filter === "dismissed" ? "The AI dismissed nothing in this scan." : "Nothing in this wave."}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] text-left text-sm">
            <thead className="text-xs text-mist">
              <tr className="border-b border-abyss-3">
                <th className="px-4 py-2 font-normal">Risk</th>
                <th className="px-2 py-2 font-normal">Algorithm</th>
                <th className="px-2 py-2 font-normal">Location</th>
                <th className="px-2 py-2 font-normal">{filter === "dismissed" ? "Why dismissed" : "Target"}</th>
                <th className="px-2 py-2 font-normal">{filter === "dismissed" ? "" : "Fix"}</th>
                <th className="w-8" />
              </tr>
            </thead>
            <tbody>
              {rows.map((f) => (
                <tr
                  key={f.id}
                  onClick={() => onOpen(f)}
                  onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && (e.preventDefault(), onOpen(f))}
                  tabIndex={0}
                  className="group cursor-pointer border-b border-abyss-3/60 last:border-0 hover:bg-abyss-3/40 focus-visible:bg-abyss-3/40 focus-visible:outline-none"
                >
                  <td className="px-4 py-3">
                    {isVerified(f) ? (
                      <span className="inline-flex items-center gap-1 text-[13px] text-seaglass">
                        <Check className="size-3.5" /> {f.verification_json.tier2_auto ? "Verified" : "Fixed"}
                      </span>
                    ) : (
                      <RiskBar value={f.risk_score} />
                    )}
                  </td>
                  <td className="px-2 py-3">
                    <div className={`font-medium ${f.is_false_positive || (isVerified(f) && !f.verification_json.tier2_auto) ? "text-vellum/60 line-through decoration-mist/50" : severityTone[f.severity]}`}>
                      {f.algorithm}
                    </div>
                    <div className="text-xs capitalize text-mist">{f.severity}</div>
                  </td>
                  <td className="max-w-[220px] px-2 py-3">
                    <div className="flex font-mono text-[13px] text-vellum/90" title={f.file_path}>
                      <span className="truncate text-mist">{splitPath(f.file_path).dir}</span>
                      <span className="shrink-0">{splitPath(f.file_path).base}</span>
                    </div>
                    <div className="font-mono text-xs text-mist">L{f.line_start}{f.line_end > f.line_start ? `–${f.line_end}` : ""}</div>
                  </td>
                  <td className="max-w-[260px] px-2 py-3">
                    {f.is_false_positive ? (
                      <span className="line-clamp-2 text-[13px] text-mist">{f.data_context}</span>
                    ) : (
                      <span className="text-[13px] text-lattice">{f.recommended_target || "—"}</span>
                    )}
                  </td>
                  <td className="px-2 py-3">
                    {!f.is_false_positive && (
                      <div className="flex flex-col items-start gap-1">
                        <TierBadge finding={f} />
                        <VerifyBadges f={f} />
                      </div>
                    )}
                  </td>
                  <td className="pr-3">
                    <ChevronRight className="size-4 text-mist opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100" />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
