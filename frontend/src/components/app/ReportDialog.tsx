// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { Dialog } from "radix-ui";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Download, FileText, Loader2, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { api } from "@/lib/api";
import { CodeBlock } from "./CodeBlock";

export function ReportDialog({ scanId, repoName }: { scanId: string; repoName: string }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);

  const report = useQuery({
    queryKey: ["report", scanId],
    queryFn: () => api.getReport(scanId),
    enabled: open,
  });

  const markdown = report.data?.markdown ?? "";
  const mosca = report.data?.mosca;
  const summary = report.data?.summary;

  const downloadMd = () => {
    if (!markdown) return;
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `quantumpatch-report-${repoName.replace(/[^\w.-]+/g, "-")}-${scanId}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copyMd = async () => {
    if (!markdown) return;
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard blocked */
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger className="inline-flex items-center gap-2 rounded-md border border-abyss-3 bg-abyss-2 px-3.5 py-2.5 text-sm font-medium text-vellum/90 hover:border-lattice/50 hover:text-vellum focus-visible:outline focus-visible:outline-lattice">
        <FileText className="size-4 text-lattice" /> Executive report
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px] data-[state=open]:animate-[qp-fade_.2s_ease-out]" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed left-1/2 top-1/2 z-50 flex max-h-[86dvh] w-[min(94vw,820px)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-xl border border-abyss-3 bg-abyss shadow-2xl shadow-black outline-none data-[state=open]:animate-[qp-pop_.22s_cubic-bezier(.16,1,.3,1)]"
        >
          <header className="flex items-center justify-between gap-4 border-b border-abyss-3 px-5 py-4">
            <div className="min-w-0">
              <Dialog.Title className="text-base font-semibold">Executive PQC & Mosca HNDL Report</Dialog.Title>
              <p className="mt-0.5 truncate font-mono text-xs text-mist">{repoName}</p>
            </div>
            <div className="flex items-center gap-2">
              {markdown && (
                <>
                  <button
                    type="button"
                    onClick={copyMd}
                    className="inline-flex items-center gap-1.5 rounded-md border border-abyss-3 px-2.5 py-1.5 text-xs text-vellum/90 hover:border-lattice/50"
                  >
                    {copied ? <Check className="size-3.5 text-seaglass" /> : <Copy className="size-3.5 text-mist" />}
                    {copied ? "Copied" : "Copy MD"}
                  </button>
                  <button
                    type="button"
                    onClick={downloadMd}
                    className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-2.5 py-1.5 text-xs font-semibold text-abyss hover:bg-lattice/90"
                  >
                    <Download className="size-3.5" /> Download .md
                  </button>
                </>
              )}
              <Dialog.Close
                className="rounded-md p-1.5 text-mist hover:bg-abyss-3 hover:text-vellum"
                aria-label="Close"
              >
                <X className="size-4" />
              </Dialog.Close>
            </div>
          </header>

          <div className="qp-scroll flex-1 space-y-4 overflow-y-auto p-5">
            {report.isPending && (
              <div className="flex items-center gap-2 py-12 text-sm text-mist">
                <Loader2 className="size-4 animate-spin text-lattice" /> Building executive report…
              </div>
            )}

            {report.isError && (
              <div className="rounded-md border border-breach/40 bg-breach/10 px-4 py-3 text-sm text-breach">
                Could not load executive report for this scan.
              </div>
            )}

            {mosca && summary && (
              <>
                <div
                  className={`rounded-lg border px-4 py-3.5 ${
                    mosca.hndl_at_risk
                      ? "border-breach/40 bg-breach/[0.06]"
                      : "border-seaglass/40 bg-seaglass/[0.06]"
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span
                      className={`inline-flex items-center gap-2 text-sm font-semibold ${
                        mosca.hndl_at_risk ? "text-breach" : "text-seaglass"
                      }`}
                    >
                      {mosca.hndl_at_risk ? <ShieldAlert className="size-4" /> : <ShieldCheck className="size-4" />}
                      Mosca’s Theorem: X ({mosca.data_shelf_life_years}y) + Y ({mosca.estimated_migration_years}y) vs Z (
                      {mosca.years_until_deadline}y)
                    </span>
                    <span className="rounded bg-abyss/70 px-2 py-0.5 font-mono text-xs text-vellum">
                      {mosca.compliance_profile} · {mosca.compliance_deadline_year}
                    </span>
                  </div>
                  <p className="mt-1.5 text-sm text-vellum/90">{mosca.verdict}</p>
                </div>

                <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                  <div className="rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2.5">
                    <div className="text-[11px] text-mist">Before → After</div>
                    <div className="mt-0.5 font-mono text-base font-medium text-vellum">
                      {summary.before_score ?? "—"} → {summary.after_score ?? summary.before_score ?? "—"}
                    </div>
                  </div>
                  <div className="rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2.5">
                    <div className="text-[11px] text-mist">Confirmed</div>
                    <div className="mt-0.5 font-mono text-base font-medium text-vellum">
                      {summary.confirmed_findings}
                    </div>
                  </div>
                  <div className="rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2.5">
                    <div className="text-[11px] text-mist">Tier 1 · Tier 2</div>
                    <div className="mt-0.5 font-mono text-base font-medium text-vellum">
                      <span className="text-seaglass">{summary.tier_1_count}</span> ·{" "}
                      <span className="text-brass">{summary.tier_2_count}</span>
                    </div>
                  </div>
                  <div className="rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2.5">
                    <div className="text-[11px] text-mist">FPs filtered</div>
                    <div className="mt-0.5 font-mono text-base font-medium text-seaglass">
                      {summary.false_positives}
                    </div>
                  </div>
                </div>

                <div className="overflow-hidden rounded-lg border border-abyss-3 bg-[#0d1117]">
                  <CodeBlock code={markdown} lang="markdown" />
                </div>
              </>
            )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
