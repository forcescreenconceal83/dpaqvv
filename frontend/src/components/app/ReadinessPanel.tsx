// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import NumberFlow from "@number-flow/react";
import type { Finding, ScanDetail } from "@/types";
import { fmtDuration, isVerified, PROFILE_LABEL, scoreColor } from "@/lib/format";
import { ScoreGauge } from "./ScoreGauge";
import { FindingsTable, type FindingsFilter } from "./FindingsTable";
import { FindingDrawer } from "./FindingDrawer";
import { Tier2Changes } from "./Tier2Changes";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { FixPanel } from "./FixPanel";
import { PrPanel } from "./PrPanel";
import { ProfileSimulator } from "./ProfileSimulator";

function Metric({
  label,
  children,
  sub,
}: {
  label: string;
  children: React.ReactNode;
  sub?: React.ReactNode;
}) {
  return (
    <div className="min-w-0 px-4 py-3.5 last:col-span-2 xl:last:col-span-1">
      <div className="text-xs text-mist">{label}</div>
      <div className="mt-1 font-mono text-2xl font-medium tabular-nums text-vellum">{children}</div>
      {sub && <div className="mt-0.5 text-xs text-mist">{sub}</div>}
    </div>
  );
}

function Waves({
  findings,
  activeFilter,
  onSelectWave,
}: {
  findings: Finding[];
  activeFilter: FindingsFilter;
  onSelectWave: (wave: FindingsFilter) => void;
}) {
  const active = findings.filter((f) => !f.is_false_positive);
  const waves = [
    { w: 1 as const, label: "Wave 1", desc: "Auto-fix now", color: "var(--color-seaglass)" },
    { w: 2 as const, label: "Wave 2", desc: "High-risk asymmetric", color: "var(--color-breach)" },
    { w: 3 as const, label: "Wave 3", desc: "Scheduled", color: "var(--color-brass)" },
  ].map((x) => ({ ...x, n: active.filter((f) => f.migration_wave === x.w).length }));
  const total = Math.max(1, active.length);

  return (
    <section aria-labelledby="waves-title" className="rounded-lg border border-abyss-3 bg-abyss-2/70 px-4 py-4 sm:px-5">
      <div className="flex items-baseline justify-between gap-2">
        <h2 id="waves-title" className="text-base font-semibold">
          Migration plan
        </h2>
        <span className="text-[11px] text-mist">Click a wave to filter</span>
      </div>
      <div className="mt-3 flex h-2 gap-1 overflow-hidden rounded-full" role="img" aria-label="Findings per migration wave">
        {waves.map((x) =>
          x.n ? (
            <div key={x.w} className="h-full rounded-full" style={{ flexGrow: x.n / total, background: x.color, opacity: 0.85 }} />
          ) : null,
        )}
      </div>
      <div className="mt-3 grid grid-cols-3 gap-2">
        {waves.map((x) => {
          const waveKey = String(x.w) as FindingsFilter;
          const isSelected = activeFilter === waveKey;
          return (
            <button
              key={x.w}
              type="button"
              onClick={() => onSelectWave(isSelected ? "active" : waveKey)}
              className={`rounded-md border px-2.5 py-2 text-left transition-colors outline-none focus-visible:ring-1 focus-visible:ring-lattice ${
                isSelected
                  ? "border-lattice/60 bg-abyss-3/70"
                  : "border-transparent hover:border-abyss-3 hover:bg-abyss-3/35"
              }`}
            >
              <div className="flex items-center gap-1.5 text-[13px] text-vellum/90">
                <span className="size-2 rounded-full" style={{ background: x.color }} />
                {x.label}
              </div>
              <div className="mt-0.5 text-xs text-mist">
                <span className="font-mono text-vellum">{x.n}</span> · {x.desc}
              </div>
            </button>
          );
        })}
      </div>
    </section>
  );
}

export function ReadinessPanel({
  scan,
  onOpenFinding,
  openFinding,
}: {
  scan: ScanDetail;
  openFinding?: Finding | null;
  onOpenFinding?: (f: Finding | null) => void;
}) {
  const [internalOpen, setInternalOpen] = useState<Finding | null>(null);
  const open = openFinding !== undefined ? openFinding : internalOpen;
  const setOpen = (f: Finding | null) => {
    setInternalOpen(f);
    onOpenFinding?.(f);
  };
  const [tableFilter, setTableFilter] = useState<FindingsFilter>("active");
  const m = scan.metrics_json;
  const active = scan.findings.filter((f) => !f.is_false_positive);
  const { run } = useWorkspaceAccess();
  const tier1 = active.filter((f) => f.fix_tier === "tier_1_auto").length;
  const tier2 = active.length - tier1;
  const candidates = m.total_candidates ?? scan.findings.length;
  const confirmed = m.confirmed_findings ?? active.length;
  const fps = m.false_positives ?? scan.findings.length - active.length;
  const fpPct = m.fp_reduction_pct ?? (candidates ? (fps / candidates) * 100 : 0);
  const score = scan.after_score ?? scan.before_score;
  const lift = scan.after_score != null && scan.before_score != null ? scan.after_score - scan.before_score : 0;
  const fixedCount = active.filter(isVerified).length;
  // Tier-1 findings with no verified fix (no safe codemod and no AI, or a reverted patch).
  const tier1Open = active.filter((f) => f.fix_tier === "tier_1_auto" && !isVerified(f)).length;
  const remaining = [
    tier1Open > 0 && `${tier1Open} Tier-1 ${tier1Open === 1 ? "finding needs" : "findings need"} an AI patch or a manual fix.`,
    tier2 > 0 && `${tier2} Tier-2 ${tier2 === 1 ? "migration remains" : "migrations remain"} for review.`,
  ].filter(Boolean).join(" ");

  // Keep the drawer in sync with fresh data after a fix.
  const openFresh = open ? scan.findings.find((f) => f.id === open.id) ?? open : null;

  return (
    <div className="grid items-start gap-5 lg:grid-cols-[300px_minmax(0,1fr)]">
      <aside className="rounded-lg border border-abyss-3 bg-abyss-2/70 px-5 py-6 lg:sticky lg:top-20">
        <h2 className="text-center text-base font-semibold">Quantum readiness</h2>
        <div className="mt-4">
          <ScoreGauge before={scan.before_score} after={lift >= 1 ? scan.after_score : null} />
        </div>
        <p className="mx-auto mt-4 max-w-[30ch] text-center text-sm text-mist">
          {lift >= 1 ? (
            <>
              {fixedCount} verified {fixedCount === 1 ? "fix" : "fixes"} lifted readiness by{" "}
              <span className="font-mono" style={{ color: scoreColor(score) }}>
                +{Math.round(lift)}
              </span>
              . {remaining || "Every confirmed finding is fixed."}
            </>
          ) : tier1 === 0 && tier2 > 0 ? (
            <>
              Review each Tier 2 finding for migration requirements and available changes.
            </>
          ) : (
            <>Scored against {PROFILE_LABEL[scan.compliance_profile] ?? scan.compliance_profile} with a {scan.data_shelf_life_years}-year data shelf life.</>
          )}
        </p>
        <dl className="mt-5 space-y-2 border-t border-abyss-3 pt-4 text-[13px]">
          <div className="flex justify-between">
            <dt className="text-mist">Profile</dt>
            <dd>{PROFILE_LABEL[scan.compliance_profile] ?? scan.compliance_profile}</dd>
          </div>
          <div className="flex justify-between">
            <dt className="text-mist">Data shelf life</dt>
            <dd className="font-mono">{scan.data_shelf_life_years} yrs</dd>
          </div>
        </dl>
        <ProfileSimulator key={scan.id} scan={scan} />
      </aside>

      <div className="flex min-w-0 flex-col gap-5">
        <section
          aria-label="Scan metrics"
          className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-abyss-3 bg-abyss-3 sm:grid-cols-3 xl:grid-cols-5 [&>*]:bg-abyss-2"
        >
          <Metric label="Candidates → confirmed" sub="Deterministic scan, then AI">
            {candidates} <span className="text-mist">→</span> <NumberFlow value={confirmed} />
          </Metric>
          <Metric
            label="False positives removed"
            sub={fps > 0 ? `${fps} dismissed with evidence` : "AI confirmed every candidate"}
          >
            <span className={fps > 0 ? "text-seaglass" : "text-mist"}>
              <NumberFlow value={fpPct} format={{ maximumFractionDigits: 1 }} suffix="%" />
            </span>
          </Metric>
          <Metric label="Auto-fix · review" sub="Tier 1 · Tier 2">
            <span className="text-seaglass">{tier1}</span> <span className="text-mist">·</span>{" "}
            <span className="text-brass">{tier2}</span>
          </Metric>
          <Metric label="AI cost" sub={scan.after_score != null ? "Scan + fixes, from token usage" : "This scan, from token usage"}>
            <NumberFlow
              value={m.total_cost_usd ?? 0}
              format={{ style: "currency", currency: "USD", minimumFractionDigits: 3, maximumFractionDigits: 3 }}
            />
          </Metric>
          <Metric label="Latency" sub="Clone to plan">
            {fmtDuration(m.latency_ms)}
          </Metric>
        </section>

        <FixPanel scan={scan} />
        <Tier2Changes findings={scan.findings} onInspect={setOpen} fixing={scan.status === "fixing"} />
        <FindingsTable
          findings={scan.findings}
          onOpen={setOpen}
          filter={tableFilter}
          onFilterChange={setTableFilter}
        />
        <div className="grid gap-5 xl:grid-cols-2">
          <Waves
            findings={scan.findings}
            activeFilter={tableFilter}
            onSelectWave={(wave) => {
              setTableFilter(wave);
              document.getElementById("findings-title")?.scrollIntoView({ behavior: "smooth", block: "start" });
            }}
          />
          <PrPanel scan={scan} />
        </div>
      </div>

      <FindingDrawer readOnly={!run || scan.status === "fixing"} finding={openFresh} shelfLife={scan.data_shelf_life_years} onClose={() => setOpen(null)} />
    </div>
  );
}
