"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Plus, RefreshCw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { toastError } from "@/app/providers";
import { useRefreshWorkspace } from "./useRefreshWorkspace";
export function MonitoredEndpoints() {
  const { manage, run } = useWorkspaceAccess();
  const invalidateAll = useRefreshWorkspace(); // Monitored TLS endpoint form
  const [tlsDomain, setTlsDomain] = useState("");
  const [tlsPort, setTlsPort] = useState(443);
  const [probingEndpointId, setProbingEndpointId] = useState<string | null>(null);
  const tlsEndpointsQ = useQuery({
    queryKey: ["tls-endpoints"],
    queryFn: () => api.listTlsEndpoints(),
  });
  const addTlsEndpointMut = useMutation({
    mutationFn: () => api.addTlsEndpoint({ domain: tlsDomain.trim(), port: tlsPort }),
    onSuccess: (ep) => {
      toast.success(`Monitoring ${ep.domain}:${ep.port}`);
      setTlsDomain("");
      invalidateAll();
    },
    onError: toastError,
  });

  const deleteTlsEndpointMut = useMutation({
    mutationFn: (id: string) => api.deleteTlsEndpoint(id),
    onSuccess: () => {
      toast.success("TLS endpoint removed");
      invalidateAll();
    },
    onError: toastError,
  });

  const probeEndpointMut = useMutation({
    mutationFn: async (endpointId: string) => {
      setProbingEndpointId(endpointId);
      try {
        return await api.probeTlsEndpoint(endpointId);
      } finally {
        setProbingEndpointId(null);
      }
    },
    onSuccess: (res) => {
      toast.success(
        res.pqc_hybrid_supported
          ? `${res.domain} verified PQC hybrid (${res.negotiated_group})`
          : `${res.domain} probed (${res.tls_version ?? "TLS"})`,
      );
      invalidateAll();
    },
    onError: toastError,
  });

  return (
    <section className="space-y-4">
      {manage && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (tlsDomain.trim()) addTlsEndpointMut.mutate();
          }}
          className="flex flex-wrap items-center gap-2.5 rounded-xl border border-abyss-3 bg-abyss-2/40 p-4"
        >
          <input
            type="text"
            aria-label="Monitored domain"
            value={tlsDomain}
            onChange={(e) => setTlsDomain(e.target.value)}
            placeholder="api.example.com"
            className="min-w-[220px] flex-1 rounded-md border border-abyss-3 bg-abyss px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
          />
          <input
            type="number"
            aria-label="Monitored port"
            value={tlsPort}
            min={1}
            max={65535}
            onChange={(e) => setTlsPort(Number(e.target.value) || 443)}
            className="w-24 rounded-md border border-abyss-3 bg-abyss px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
          />
          <button
            type="submit"
            disabled={addTlsEndpointMut.isPending || !tlsDomain.trim()}
            className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-3.5 py-2 text-sm font-medium text-abyss disabled:opacity-50"
          >
            <Plus className="size-4" />
            Add Endpoint
          </button>
        </form>
      )}

      <div className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
        <table className="w-full min-w-[680px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
              <th className="px-4 py-3 font-medium">Endpoint</th>
              <th className="px-4 py-3 font-medium">PQC Status</th>
              <th className="px-4 py-3 font-medium">Last Checked</th>
              <th className="px-4 py-3 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-abyss-3/70">
            {(tlsEndpointsQ.data ?? []).map((ep) => {
              const isProbing = probingEndpointId === ep.id;
              return (
                <tr key={ep.id} className="hover:bg-abyss-3/30">
                  <td className="px-4 py-3 font-mono text-vellum">
                    {ep.domain}:{ep.port}
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {ep.last_pqc_hybrid ? (
                      <span className="rounded border border-seaglass/40 bg-seaglass/10 px-2 py-0.5 text-seaglass">
                        PQC Hybrid Verified
                      </span>
                    ) : ep.last_status ? (
                      <span className="rounded border border-brass/40 bg-brass/10 px-2 py-0.5 text-brass">
                        {ep.last_status}
                      </span>
                    ) : (
                      <span className="rounded border border-abyss-3 px-2 py-0.5 text-mist">Ready to probe</span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-mist">
                    {ep.last_checked_at ? fmtRelative(ep.last_checked_at) : "Never"}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <div className="inline-flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!run || isProbing}
                        onClick={() => probeEndpointMut.mutate(ep.id)}
                        className="inline-flex items-center gap-1 rounded border border-seaglass/40 bg-seaglass/10 px-2.5 py-1 text-xs text-seaglass hover:bg-seaglass/20 disabled:opacity-50"
                      >
                        <RefreshCw className={`size-3 ${isProbing ? "animate-spin" : ""}`} />
                        Run Probe
                      </button>
                      <Link
                        href={`/tls?domain=${encodeURIComponent(ep.domain)}&port=${ep.port}`}
                        className="rounded border border-lattice/40 bg-lattice/10 px-2.5 py-1 text-xs text-lattice hover:bg-lattice/20"
                      >
                        Inspect
                      </Link>
                      <button
                        type="button"
                        disabled={!manage}
                        onClick={() => deleteTlsEndpointMut.mutate(ep.id)}
                        className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                        title="Delete TLS endpoint"
                      >
                        <Trash2 className="size-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
            {(tlsEndpointsQ.data?.length ?? 0) === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-sm text-mist">
                  No monitored endpoints yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
