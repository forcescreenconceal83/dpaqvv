// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { useSearchParams } from "next/navigation";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { motion } from "motion/react";
import { Globe, Loader2, Lock, Radio, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { toastError } from "@/app/providers";
import type { TLSProbeResult } from "@/types";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { MonitoredEndpoints } from "./MonitoredEndpoints";
import { AppHeader } from "./AppHeader";

const PRESETS = ["cloudflare.com", "google.com", "github.com", "pq.cloudflareresearch.com"];

function verdictStyle(level: string | undefined, pqc: boolean) {
  if (pqc || level === "quantum-safe-kex") {
    return {
      label: "Quantum-safe hybrid KEX",
      badge: "border-seaglass/40 bg-seaglass/10 text-seaglass",
      border: "border-seaglass/35 bg-seaglass/[0.04]",
      Icon: ShieldCheck,
    };
  }
  if (level === "weak" || level === "legacy-tls-accepted") {
    return {
      label: level === "weak" ? "Weak TLS / Certificate" : "Classical · Legacy TLS accepted",
      badge: "border-breach/40 bg-breach/10 text-breach",
      border: "border-breach/35 bg-breach/[0.04]",
      Icon: ShieldAlert,
    };
  }
  return {
    label: "TLS 1.3 Classical (HNDL exposed)",
    badge: "border-brass/40 bg-brass/10 text-brass",
    border: "border-brass/35 bg-brass/[0.04]",
    Icon: TriangleAlert,
  };
}

export function TlsProbeView() {
  const searchParams = useSearchParams();
  return <ProbeForm key={searchParams.toString()} />;
}

function ProbeForm() {
  const { run } = useWorkspaceAccess();
  const qc = useQueryClient();
  const searchParams = useSearchParams();
  const [domain, setDomain] = useState(() => searchParams.get("domain")?.trim() || "cloudflare.com");
  const [port, setPort] = useState(() => {
    const p = Number(searchParams.get("port"));
    return Number.isFinite(p) && p >= 1 && p <= 65535 ? p : 443;
  });
  const [selected, setSelected] = useState<TLSProbeResult | null>(null);

  const history = useQuery({
    queryKey: ["tls-probes"],
    queryFn: () => api.listTlsProbes(30),
  });

  const probe = useMutation({
    mutationFn: (vars: { domain: string; port: number }) => api.probeTls(vars),
    onSuccess: (res) => {
      setSelected(res);
      qc.setQueryData<TLSProbeResult[]>(["tls-probes"], (old) => {
        const list = old ?? [];
        return [res, ...list.filter((x) => x.id !== res.id)].slice(0, 30);
      });
      qc.invalidateQueries({ queryKey: ["tls-endpoints"] });
      qc.invalidateQueries({ queryKey: ["portfolio"] });
      toast.success(
        res.pqc_hybrid_supported
          ? `${res.domain} supports ${res.negotiated_group}`
          : `${res.domain} probed (${res.tls_version ?? "TLS"})`,
      );
    },
    onError: toastError,
  });

  const active = selected ?? history.data?.[0] ?? null;
  const raw = (active?.raw_json ?? {}) as Record<string, unknown>;
  const legacy = (raw.legacy_versions ?? {}) as Record<string, boolean | null>;
  const cert = (raw.cert ?? {}) as Record<string, unknown>;
  const style = active ? verdictStyle(String(raw.verdict_level ?? ""), active.pqc_hybrid_supported) : null;

  const runProbe = (targetDomain: string, targetPort: number) => {
    const cleaned = targetDomain.trim();
    if (!run || !cleaned || probe.isPending) return;
    setDomain(cleaned);
    probe.mutate({ domain: cleaned, port: targetPort });
  };

  return (
    <div className="qp-lattice-ground flex min-h-dvh flex-col">
      <AppHeader />

      <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-6 px-4 py-6 sm:px-6 sm:py-8">
        <section className="rounded-xl border border-abyss-3 bg-abyss-2/75 p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight sm:text-2xl">
                <Radio className="size-5 text-lattice" /> Live TLS 1.3 & ML-KEM Endpoint Probe
              </h1>
              <p className="mt-1 max-w-[70ch] text-sm text-mist">
                Sends a raw TLS 1.3 ClientHello offering <span className="font-mono text-lattice">X25519MLKEM768</span>{" "}
                plus legacy TLS 1.0–1.2 handshakes and inspects the leaf certificate for classical RSA/ECDSA exposure.
              </p>
            </div>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              runProbe(domain, port);
            }}
            className="mt-5 flex flex-wrap gap-2.5"
          >
            <div className="relative min-w-[240px] flex-1">
              <Globe className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-mist" />
              <input
                type="text"
                aria-label="Domain"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="cloudflare.com"
                disabled={!run || probe.isPending}
                className="w-full rounded-md border border-abyss-3 bg-abyss py-2.5 pl-9 pr-3 font-mono text-sm text-vellum placeholder:text-mist/60 outline-none focus:border-lattice"
              />
            </div>
            <input
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(Math.max(1, Math.min(65535, Number(e.target.value) || 443)))}
              aria-label="Port"
              className="w-24 rounded-md border border-abyss-3 bg-abyss px-3 py-2.5 font-mono text-sm text-vellum outline-none focus:border-lattice"
            />
            <button
              type="submit"
              disabled={!run || probe.isPending || !domain.trim()}
              className="inline-flex items-center gap-2 rounded-md bg-signal px-5 py-2.5 text-sm font-semibold text-[#031019] hover:bg-[#6dd5ff] disabled:cursor-not-allowed disabled:opacity-50"
            >
              {probe.isPending ? <Loader2 className="size-4 animate-spin" /> : <Radio className="size-4" />}
              {probe.isPending ? "Probing TLS…" : "Probe endpoint"}
            </button>
          </form>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-xs text-mist">Quick targets:</span>
            {PRESETS.map((host) => (
              <button
                key={host}
                type="button"
                disabled={!run || probe.isPending}
                onClick={() => runProbe(host, 443)}
                className="rounded-full border border-abyss-3 bg-abyss px-3 py-1 font-mono text-xs text-mist transition-colors hover:border-lattice/50 hover:text-vellum"
              >
                {host}
              </button>
            ))}
          </div>
        </section>

        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,1fr)_360px]">
          <section className="min-w-0">
            {active && style ? (
              <motion.div
                key={`${active.domain}:${active.port}:${active.created_at ?? ""}`}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.25 }}
                className="space-y-5 rounded-xl border border-abyss-3 bg-abyss-2/75 p-5 sm:p-6"
              >
                <div className={`rounded-lg border p-4 ${style.border}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${style.badge}`}>
                      <style.Icon className="size-3.5" />
                      {style.label}
                    </span>
                    <span className="font-mono text-xs text-mist">
                      {active.domain}:{active.port}
                      {raw.probe_ms ? ` · ${String(raw.probe_ms)} ms` : ""}
                    </span>
                  </div>
                  <p className="mt-2.5 text-sm leading-relaxed text-vellum">
                    {String(raw.verdict ?? "Handshake completed.")}
                  </p>
                </div>

                <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
                  <div className="rounded-lg border border-abyss-3 bg-abyss p-3.5">
                    <div className="text-xs text-mist">Negotiated TLS</div>
                    <div className="mt-1 font-mono text-base font-medium text-vellum">
                      {active.tls_version ?? "—"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-abyss-3 bg-abyss p-3.5">
                    <div className="text-xs text-mist">Key Exchange Group</div>
                    <div
                      className={`mt-1 font-mono text-base font-medium ${
                        active.pqc_hybrid_supported ? "text-seaglass" : "text-brass"
                      }`}
                    >
                      {active.negotiated_group ?? "classical ECDHE"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-abyss-3 bg-abyss p-3.5">
                    <div className="text-xs text-mist">Cipher Suite</div>
                    <div className="mt-1 truncate font-mono text-sm font-medium text-vellum" title={active.cipher ?? ""}>
                      {active.cipher ?? "—"}
                    </div>
                  </div>
                  <div className="rounded-lg border border-abyss-3 bg-abyss p-3.5">
                    <div className="text-xs text-mist">Leaf Certificate Key</div>
                    <div className="mt-1 font-mono text-base font-medium text-vellum">
                      {active.cert_algo ?? "—"}
                    </div>
                  </div>
                </div>

                <div className="grid gap-4 md:grid-cols-2">
                  <div className="rounded-lg border border-abyss-3 bg-abyss p-4">
                    <h2 className="text-sm font-semibold">Protocol Acceptance Matrix</h2>
                    <div className="mt-3 grid grid-cols-2 gap-2">
                      {(["TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"] as const).map((ver) => {
                        const accepted = legacy[ver];
                        const isLegacy = ver === "TLSv1.0" || ver === "TLSv1.1";
                        const tone =
                          accepted == null
                            ? "border-abyss-3 text-mist"
                            : ver === "TLSv1.3"
                              ? accepted
                                ? "border-seaglass/40 bg-seaglass/10 text-seaglass"
                                : "border-breach/40 bg-breach/10 text-breach"
                              : isLegacy && accepted
                                ? "border-breach/40 bg-breach/10 text-breach"
                                : "border-abyss-3 text-vellum/80";
                        return (
                          <div key={ver} className={`flex items-center justify-between rounded-md border px-3 py-2 text-xs ${tone}`}>
                            <span className="font-mono font-medium">{ver}</span>
                            <span>{accepted === true ? "Accepted" : accepted === false ? "Rejected" : "—"}</span>
                          </div>
                        );
                      })}
                    </div>
                  </div>

                  <div className="rounded-lg border border-abyss-3 bg-abyss p-4">
                    <h2 className="flex items-center gap-1.5 text-sm font-semibold">
                      <Lock className="size-3.5 text-lattice" /> Leaf Certificate Details
                    </h2>
                    <dl className="mt-3 space-y-1.5 text-xs">
                      <div className="flex justify-between gap-3">
                        <dt className="text-mist">Subject CN</dt>
                        <dd className="truncate font-mono text-vellum">{String(cert.subject_cn ?? active.domain)}</dd>
                      </div>
                      <div className="flex justify-between gap-3">
                        <dt className="text-mist">Issuer</dt>
                        <dd className="truncate font-mono text-vellum">{String(cert.issuer_org ?? cert.issuer_cn ?? "—")}</dd>
                      </div>
                      <div className="flex justify-between gap-3">
                        <dt className="text-mist">Signature</dt>
                        <dd className="truncate font-mono text-vellum">{String(cert.signature_algorithm ?? "—")}</dd>
                      </div>
                      <div className="flex justify-between gap-3">
                        <dt className="text-mist">Expiry</dt>
                        <dd className={`font-mono ${cert.expired ? "text-breach" : "text-seaglass"}`}>
                          {cert.days_to_expiry != null ? `${String(cert.days_to_expiry)} days left` : "—"}
                        </dd>
                      </div>
                    </dl>
                  </div>
                </div>

                {Boolean(raw.recommendation) && (
                  <div className="rounded-lg border border-lattice/25 bg-lattice/[0.04] px-4 py-3 text-sm text-vellum/90">
                    <span className="font-medium text-lattice">Recommendation: </span>
                    {String(raw.recommendation)}
                  </div>
                )}
              </motion.div>
            ) : (
              <div className="flex flex-col items-center gap-2 rounded-xl border border-abyss-3 bg-abyss-2/70 px-6 py-16 text-center text-sm text-mist">
                <Radio className="size-7 text-lattice" />
                Probe any public domain above to inspect live hybrid PQC (`X25519MLKEM768`) negotiation.
              </div>
            )}
          </section>

          <aside className="rounded-xl border border-abyss-3 bg-abyss-2/75 p-4">
            <h2 className="text-sm font-semibold">Recent Endpoint Probes</h2>
            <p className="mt-0.5 text-xs text-mist">Persisted history · click to inspect</p>
            <div className="mt-3 space-y-2">
              {history.isPending && (
                <div className="flex items-center gap-2 py-4 text-xs text-mist">
                  <Loader2 className="size-3.5 animate-spin" /> Loading probe history…
                </div>
              )}
              {history.data?.length === 0 && (
                <p className="py-4 text-xs text-mist">No probes recorded yet.</p>
              )}
              {history.data?.map((item, idx) => {
                const isSelected = active?.id ? active.id === item.id : active?.domain === item.domain && idx === 0;
                return (
                  <button
                    key={item.id ?? `${item.domain}-${idx}`}
                    type="button"
                    onClick={() => setSelected(item)}
                    className={`w-full rounded-lg border px-3 py-2.5 text-left transition-colors ${
                      isSelected
                        ? "border-lattice/50 bg-abyss-3/60"
                        : "border-abyss-3 bg-abyss/70 hover:border-lattice/30"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-medium text-vellum">
                        {item.domain}:{item.port}
                      </span>
                      <span
                        className={`shrink-0 rounded px-1.5 py-0.5 font-mono text-[10px] ${
                          item.pqc_hybrid_supported
                            ? "bg-seaglass/15 text-seaglass"
                            : "bg-brass/15 text-brass"
                        }`}
                      >
                        {item.pqc_hybrid_supported ? "PQC hybrid" : item.tls_version ?? "TLS"}
                      </span>
                    </div>
                    <div className="mt-1 flex items-center justify-between text-[11px] text-mist">
                      <span className="truncate font-mono">{item.negotiated_group ?? "classical"}</span>
                      <span>{item.created_at ? fmtRelative(item.created_at) : "just now"}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>
        </div>
        <h2 className="text-xl font-semibold">Monitored endpoints</h2>
        <MonitoredEndpoints />
      </main>
    </div>
  );
}
