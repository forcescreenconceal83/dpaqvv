// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import NumberFlow from "@number-flow/react";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight, GitCompareArrows, Loader2 } from "lucide-react";
import { api } from "@/lib/api";
import { fmtDuration, fmtUsd, repoSlug, scoreColor } from "@/lib/format";

export function ComparePanel({ currentScanId }: { currentScanId: string }) {
  const [selectedB, setSelectedB] = useState<string | null>(null);

  const history = useQuery({
    queryKey: ["scans"],
    queryFn: api.listScans,
  });

  const candidates = (history.data ?? []).filter((s) => s.status === "done");
  const defaultOther = candidates.find((s) => s.id !== currentScanId)?.id ?? candidates[0]?.id ?? currentScanId;
  const targetB = selectedB ?? defaultOther;

  const cmp = useQuery({
    queryKey: ["compare", currentScanId, targetB],
    queryFn: () => api.compareScans(currentScanId, targetB),
    enabled: Boolean(targetB),
  });

  return (
    <div className="space-y-5">
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-abyss-3 bg-abyss-2/70 p-5">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <GitCompareArrows className="size-4 text-lattice" /> Side-by-Side Scan Comparison
          </h2>
          <p className="mt-1 text-sm text-mist">
            Compare quantum readiness scores, confirmed findings, and algorithms across repositories or runs.
          </p>
        </div>

        <label className="flex items-center gap-2 text-xs text-mist">
          <span>Compare against:</span>
          <select
            value={targetB}
            onChange={(e) => setSelectedB(e.target.value)}
            className="rounded-md border border-abyss-3 bg-abyss px-3 py-2 font-mono text-xs text-vellum outline-none focus:border-lattice"
          >
            {candidates.map((s) => (
              <option key={s.id} value={s.id}>
                {repoSlug(s.repo_url)} ({s.id})
              </option>
            ))}
          </select>
        </label>
      </section>

      {cmp.isPending && (
        <div className="flex items-center gap-2 rounded-lg border border-abyss-3 bg-abyss-2/70 p-8 text-sm text-mist">
          <Loader2 className="size-4 animate-spin text-lattice" /> Computing comparison delta…
        </div>
      )}

      {cmp.data && (
        <>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="rounded-lg border border-abyss-3 bg-abyss-2/75 p-4">
              <div className="text-xs text-mist">Score Delta (B − A)</div>
              <div
                className="mt-1 font-mono text-3xl font-semibold tabular-nums"
                style={{
                  color:
                    cmp.data.delta.score_diff > 0
                      ? "var(--color-seaglass)"
                      : cmp.data.delta.score_diff < 0
                        ? "var(--color-breach)"
                        : "var(--color-mist)",
                }}
              >
                {cmp.data.delta.score_diff > 0 ? "+" : ""}
                <NumberFlow value={cmp.data.delta.score_diff} format={{ maximumFractionDigits: 1 }} />
              </div>
            </div>
            <div className="rounded-lg border border-abyss-3 bg-abyss-2/75 p-4">
              <div className="text-xs text-mist">Confirmed Findings Delta (B − A)</div>
              <div className="mt-1 font-mono text-3xl font-semibold tabular-nums text-vellum">
                {cmp.data.delta.confirmed_diff > 0 ? "+" : ""}
                <NumberFlow value={cmp.data.delta.confirmed_diff} />
              </div>
            </div>
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            {[
              { label: "Baseline (A)", data: cmp.data.scan_a },
              { label: "Comparison (B)", data: cmp.data.scan_b },
            ].map(({ label, data }) => {
              const effScore = data.after_score ?? data.before_score;
              return (
                <article key={label} className="rounded-lg border border-abyss-3 bg-abyss-2/75 p-5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="font-mono text-[11px] text-lattice">{label}</span>
                      <h3 className="mt-0.5 font-mono text-base font-semibold text-vellum">
                        {repoSlug(data.repo_url)}
                      </h3>
                      <p className="text-xs text-mist">
                        {data.compliance_profile} · {data.data_shelf_life_years}y shelf life
                      </p>
                    </div>
                    <div className="text-right font-mono">
                      <div className="text-2xl font-semibold" style={{ color: scoreColor(effScore) }}>
                        {effScore != null ? Math.round(effScore) : "—"}
                      </div>
                      {data.after_score != null && data.before_score != null && (
                        <div className="inline-flex items-center gap-1 text-[11px] text-mist">
                          {Math.round(data.before_score)} <ArrowRight className="size-3" /> {Math.round(data.after_score)}
                        </div>
                      )}
                    </div>
                  </div>

                  <dl className="mt-4 grid grid-cols-2 gap-3 border-t border-abyss-3 pt-3 text-xs sm:grid-cols-4">
                    <div>
                      <dt className="text-mist">Confirmed</dt>
                      <dd className="mt-0.5 font-mono text-sm text-vellum">{data.confirmed_findings}</dd>
                    </div>
                    <div>
                      <dt className="text-mist">FP Filtered</dt>
                      <dd className="mt-0.5 font-mono text-sm text-seaglass">{data.false_positives}</dd>
                    </div>
                    <div>
                      <dt className="text-mist">Latency</dt>
                      <dd className="mt-0.5 font-mono text-sm text-vellum">
                        {fmtDuration(data.metrics.latency_ms)}
                      </dd>
                    </div>
                    <div>
                      <dt className="text-mist">AI Cost</dt>
                      <dd className="mt-0.5 font-mono text-sm text-vellum">
                        {fmtUsd(data.metrics.total_cost_usd)}
                      </dd>
                    </div>
                  </dl>

                  <div className="mt-4 flex flex-wrap gap-1.5">
                    {data.algorithms.length === 0 ? (
                      <span className="text-xs text-mist">No active weak algorithms</span>
                    ) : (
                      data.algorithms.map((alg) => (
                        <span
                          key={alg}
                          className="rounded border border-abyss-3 bg-abyss px-2 py-0.5 font-mono text-[11px] text-vellum/90"
                        >
                          {alg}
                        </span>
                      ))
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        </>
      )}
    </div>
  );
}
