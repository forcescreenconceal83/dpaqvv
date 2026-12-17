"use client";

import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Loader2, Package, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { api } from "@/lib/api";
import type { CryptoDepStatus } from "@/types";

const STATUS_META: Record<
  CryptoDepStatus,
  { label: string; tone: string; bar: string; border: string }
> = {
  deprecated_unsafe: {
    label: "Deprecated / Unsafe",
    tone: "text-breach",
    bar: "var(--color-breach)",
    border: "border-breach/35 bg-breach/[0.06]",
  },
  classical_only: {
    label: "Classical only",
    tone: "text-brass",
    bar: "var(--color-brass)",
    border: "border-brass/35 bg-brass/[0.06]",
  },
  hybrid_capable: {
    label: "Hybrid capable",
    tone: "text-lattice",
    bar: "var(--color-lattice)",
    border: "border-lattice/35 bg-lattice/[0.06]",
  },
  pqc_ready: {
    label: "PQC ready",
    tone: "text-seaglass",
    bar: "var(--color-seaglass)",
    border: "border-seaglass/35 bg-seaglass/[0.06]",
  },
};

export function DependenciesPanel({ scanId }: { scanId: string }) {
  const [filter, setFilter] = useState<CryptoDepStatus | "all">("all");
  const audit = useQuery({
    queryKey: ["dependencies", scanId],
    queryFn: () => api.getDependencies(scanId),
  });

  const deps = useMemo(() => {
    const list = audit.data?.dependencies ?? [];
    return filter === "all" ? list : list.filter((d) => d.pqc_status === filter);
  }, [audit.data, filter]);

  if (audit.isPending) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-abyss-3 bg-abyss-2/70 p-8 text-sm text-mist">
        <Loader2 className="size-4 animate-spin text-lattice" /> Auditing manifests and lockfiles…
      </div>
    );
  }

  if (audit.isError || !audit.data) {
    return (
      <div className="rounded-lg border border-breach/40 bg-breach/10 p-6 text-sm text-breach">
        Could not load cryptographic dependency audit for this scan.
      </div>
    );
  }

  const { summary, manifests_scanned, total_crypto_deps } = audit.data;
  const denom = Math.max(1, total_crypto_deps);

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-abyss-3 bg-abyss-2/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold">Cryptographic Dependencies & Lockfiles</h2>
            <p className="mt-1 text-sm text-mist">
              {total_crypto_deps} crypto packages classified across{" "}
              <span className="font-mono text-vellum">{manifests_scanned.length}</span> manifest(s).
            </p>
          </div>
          {manifests_scanned.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {manifests_scanned.map((m) => (
                <span
                  key={m}
                  className="rounded border border-abyss-3 bg-abyss px-2 py-0.5 font-mono text-[11px] text-mist"
                >
                  {m}
                </span>
              ))}
            </div>
          )}
        </div>

        <div className="mt-4 flex h-2.5 gap-1 overflow-hidden rounded-full bg-abyss-3">
          {(Object.keys(STATUS_META) as CryptoDepStatus[]).map((key) => {
            const count = summary[key] ?? 0;
            if (!count) return null;
            return (
              <div
                key={key}
                style={{ flexGrow: count / denom, background: STATUS_META[key].bar }}
                title={`${STATUS_META[key].label}: ${count}`}
              />
            );
          })}
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => setFilter("all")}
            className={`rounded-md border px-3 py-1.5 text-xs transition-colors ${
              filter === "all"
                ? "border-lattice bg-abyss-3 text-vellum"
                : "border-abyss-3 bg-abyss text-mist hover:text-vellum"
            }`}
          >
            All <span className="ml-1 font-mono">{total_crypto_deps}</span>
          </button>
          {(Object.keys(STATUS_META) as CryptoDepStatus[]).map((key) => {
            const meta = STATUS_META[key];
            const active = filter === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setFilter(active ? "all" : key)}
                className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs transition-colors ${
                  active ? meta.border : "border-abyss-3 bg-abyss text-mist hover:text-vellum"
                }`}
              >
                <span className="size-2 rounded-full" style={{ background: meta.bar }} />
                {meta.label}
                <span className="font-mono">{summary[key] ?? 0}</span>
              </button>
            );
          })}
        </div>
      </section>

      {deps.length === 0 ? (
        <div className="flex flex-col items-center gap-2 rounded-lg border border-abyss-3 bg-abyss-2/70 px-6 py-12 text-center text-sm text-mist">
          <Package className="size-6 text-lattice" />
          No matching cryptographic packages found in the scanned manifests.
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {deps.map((dep) => {
            const meta = STATUS_META[dep.pqc_status];
            return (
              <article
                key={`${dep.name}-${dep.manifest_file}`}
                className="qp-card-interactive flex flex-col justify-between gap-3 rounded-lg border border-abyss-3 bg-abyss-2/75 p-4"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex flex-wrap items-baseline gap-2">
                        <h3 className="font-mono text-sm font-semibold text-vellum">{dep.name}</h3>
                        <span className="font-mono text-xs text-mist">{dep.version}</span>
                      </div>
                      <div className="mt-0.5 font-mono text-[11px] text-mist">
                        {dep.ecosystem} · {dep.manifest_file}
                      </div>
                    </div>
                    <span className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] ${meta.border} ${meta.tone}`}>
                      {dep.pqc_status === "pqc_ready" ? (
                        <ShieldCheck className="size-3" />
                      ) : dep.pqc_status === "deprecated_unsafe" ? (
                        <ShieldAlert className="size-3" />
                      ) : (
                        <TriangleAlert className="size-3" />
                      )}
                      {meta.label}
                    </span>
                  </div>
                  <p className="mt-3 text-[13px] leading-relaxed text-vellum/90">{dep.quantum_note}</p>
                </div>

                <div className="rounded-md border border-abyss-3 bg-abyss px-3 py-2 text-xs text-mist">
                  <span className="font-medium text-lattice">Upgrade path: </span>
                  {dep.recommended_upgrade}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
