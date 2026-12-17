// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Trash2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { fmtRelative } from "@/lib/format";
import { toastError } from "@/app/providers";
import { useRefreshWorkspace } from "./useRefreshWorkspace";
export function Suppressions() {
  const { run } = useWorkspaceAccess();
  const invalidateAll = useRefreshWorkspace();
  const suppressionsQ = useQuery({
    queryKey: ["suppressions"],
    queryFn: () => api.listSuppressions(),
  });
  const deleteSuppressionMut = useMutation({
    mutationFn: (id: string) => api.deleteSuppression(id),
    onSuccess: () => {
      toast.success("Suppression deleted");
      invalidateAll();
    },
    onError: toastError,
  });

  if (suppressionsQ.isError) return <p role="alert">Could not load suppressions.</p>;
  if (suppressionsQ.isPending) return <p>Loading suppressions…</p>;
  return (
    <section className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
      <table className="w-full min-w-[700px] border-collapse text-left text-sm">
        <thead>
          <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
            <th className="px-4 py-3 font-medium">Location & Algorithm</th>
            <th className="px-4 py-3 font-medium">Kind</th>
            <th className="px-4 py-3 font-medium">Justification</th>
            <th className="px-4 py-3 font-medium">Created</th>
            <th className="px-4 py-3 text-right font-medium">Remove</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-abyss-3/70">
          {(suppressionsQ.data ?? []).map((s) => (
            <tr key={s.id} className="hover:bg-abyss-3/30">
              <td className="px-4 py-3">
                <div className="font-mono text-vellum">{s.file_path}</div>
                <div className="font-mono text-xs text-lattice">
                  {s.algorithm} · fp {s.fingerprint.slice(0, 12)}
                </div>
              </td>
              <td className="px-4 py-3">
                <span className="rounded border border-brass/40 bg-brass/10 px-2 py-0.5 font-mono text-xs text-brass">
                  {s.kind}
                </span>
              </td>
              <td className="px-4 py-3 text-sm text-vellum/85">{s.reason || "—"}</td>
              <td className="px-4 py-3 text-xs text-mist">{fmtRelative(s.created_at)}</td>
              <td className="px-4 py-3 text-right">
                <button
                  type="button"
                  disabled={!run || deleteSuppressionMut.isPending}
                  onClick={() => deleteSuppressionMut.mutate(s.id)}
                  className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                  title="Delete suppression"
                >
                  <Trash2 className="size-3.5" />
                </button>
              </td>
            </tr>
          ))}
          {(suppressionsQ.data?.length ?? 0) === 0 && (
            <tr>
              <td colSpan={5} className="px-4 py-8 text-center text-sm text-mist">
                No suppressions recorded. Open any finding drawer on a scan page to suppress or accept risk.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </section>
  );
}
