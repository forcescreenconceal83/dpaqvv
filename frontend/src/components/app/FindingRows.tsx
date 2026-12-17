// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import Link from "next/link";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { severityTone } from "@/lib/format";
import type { OrgFinding } from "@/lib/findings";
import { FindingDrawer } from "./FindingDrawer";
import { TierBadge } from "./FindingsTable";

export function FindingRows({ items, demo = false }: { items: OrgFinding[]; demo?: boolean }) {
  const { run } = useWorkspaceAccess();
  const [selected, setSelected] = useState<string | null>(null);
  const current = items.find((f) => f.id === selected);
  const id = current?.scan_id;
  const scan = useQuery({ queryKey: ["scan", id], queryFn: () => api.getScan(id!), enabled: !!id && !demo });
  return (
    <>
      <div className="overflow-x-auto rounded-xl border border-abyss-3">
        <table className="w-full text-left text-sm whitespace-nowrap">
          <thead className="bg-abyss-2 text-xs text-mist">
            <tr>
              {["Risk", "Algorithm & location", "Repository", "Severity", "Wave", "Remediation", "Status"].map(
                (h) => (
                  <th className="px-4 py-3 font-medium" key={h}>
                    {h}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody className="divide-y divide-abyss-3">
            {items.map((f) => (
              <tr
                key={f.id}
                onClick={() => setSelected(f.id)}
                className="cursor-pointer hover:bg-abyss-2 focus-within:bg-abyss-2"
              >
                <td className={"px-4 font-mono font-semibold " + severityTone[f.severity]}>
                  {f.risk_score.toFixed(1)}
                </td>
                <td className="px-4">
                  <button
                    className="block py-3 text-left font-medium hover:text-lattice"
                    onClick={() => setSelected(f.id)}
                  >
                    {f.algorithm}
                    <span title={f.file_path} className="mt-1 block max-w-64 truncate font-mono text-xs text-mist">
                      {f.file_path}:{f.line_start}
                    </span>
                  </button>
                </td>
                <td className="px-4">
                  {demo ? (
                    f.repo_name
                  ) : (
                    <Link
                      onClick={(e) => e.stopPropagation()}
                      href={"/scan/" + encodeURIComponent(f.scan_id)}
                      className="text-lattice hover:underline"
                    >
                      {f.repo_name}
                    </Link>
                  )}
                </td>
                <td className={"px-4 capitalize " + severityTone[f.severity]}>{f.severity}</td>
                <td className="px-4 font-mono text-mist">W{f.migration_wave}</td>
                <td className="px-4">
                  <TierBadge finding={f} />
                </td>
                <td className="px-4 text-mist capitalize">{f.status === "fixed" && f.verification_json.tier2_auto ? "Verified" : f.status}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <FindingDrawer
        finding={current ?? null}
        shelfLife={demo ? undefined : scan.data?.data_shelf_life_years}
        readOnly={demo || !run || scan.data?.status === "fixing"}
        onClose={() => setSelected(null)}
      />
    </>
  );
}
