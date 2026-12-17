// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { Dialog } from "radix-ui";
import { useQuery } from "@tanstack/react-query";
import { Check, Copy, Download, FileJson, Loader2, X } from "lucide-react";
import { api } from "@/lib/api";
import { CodeBlock } from "./CodeBlock";

type Comp = {
  name?: string;
  cryptoProperties?: { algorithmProperties?: { nistQuantumSecurityLevel?: number } };
  properties?: Array<{ name?: string; value?: string }>;
};

function isVulnerableComponent(c: Comp): boolean {
  const props = c.properties ?? [];
  const vulnFlag = props.find((p) => p.name === "quantumpatch:quantum_vulnerable")?.value;
  if (vulnFlag === "true") return true;
  if (vulnFlag === "false") return false;
  const role = props.find((p) => p.name === "quantumpatch:role")?.value;
  if (role === "migration-target") return false;
  return (c.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? 0) === 0;
}

export function CbomDialog({ scanId, repoName }: { scanId: string; repoName: string }) {
  const [open, setOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const cbom = useQuery({
    queryKey: ["cbom", scanId],
    queryFn: () => api.getCbom(scanId),
    enabled: open,
  });

  const json = cbom.data ? JSON.stringify(cbom.data.cbom, null, 2) : "";
  const comps = ((cbom.data?.cbom.components as Comp[] | undefined) ?? []).filter(Boolean);
  const vulnerable = comps.filter(isVulnerableComponent).length;

  const download = () => {
    const blob = new Blob([json], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cbom-${repoName.replace(/[^\w.-]+/g, "-")}-${scanId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(json);
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard blocked */
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger className="inline-flex items-center gap-2 rounded-md border border-lattice/40 px-4 py-2.5 text-sm font-medium text-lattice hover:bg-lattice/10 focus-visible:outline focus-visible:outline-lattice">
        <FileJson className="size-4" /> Export CycloneDX 1.6 CBOM
      </Dialog.Trigger>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px] data-[state=open]:animate-[qp-fade_.2s_ease-out]" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 flex max-h-[86vh] w-[min(94vw,820px)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-xl border border-abyss-3 bg-abyss shadow-2xl shadow-black outline-none data-[state=open]:animate-[qp-pop_.3s_cubic-bezier(.16,1,.3,1)]">
          <div className="flex items-start justify-between gap-4 border-b border-abyss-3 px-5 py-4">
            <div>
              <Dialog.Title className="text-lg font-semibold">Cryptographic bill of materials</Dialog.Title>
              <Dialog.Description className="mt-0.5 text-sm text-mist">
                CycloneDX 1.6 with <span className="font-mono text-vellum/80">nistQuantumSecurityLevel</span> per
                algorithm. Drop it into any SBOM pipeline.
              </Dialog.Description>
            </div>
            <Dialog.Close className="rounded-md p-1.5 text-mist hover:bg-abyss-3 hover:text-vellum" aria-label="Close">
              <X className="size-5" />
            </Dialog.Close>
          </div>

          {cbom.data && (
            <div className="flex flex-wrap gap-x-6 gap-y-1 border-b border-abyss-3 px-5 py-2.5 font-mono text-xs text-mist">
              <span>
                <span className="text-vellum">{comps.length}</span> crypto assets
              </span>
              <span>
                <span className="text-breach">{vulnerable}</span> quantum-vulnerable
              </span>
              <span>
                <span className="text-seaglass">{comps.length - vulnerable}</span> quantum-safe targets
              </span>
            </div>
          )}

          <div className="qp-scroll min-h-[240px] flex-1 overflow-y-auto bg-[#0d1117]">
            {cbom.isPending && (
              <div className="flex h-60 items-center justify-center gap-2 text-sm text-mist">
                <Loader2 className="size-4 animate-spin" /> Generating CBOM…
              </div>
            )}
            {cbom.isError && (
              <div className="flex h-60 flex-col items-center justify-center gap-3 text-sm">
                <span className="text-breach">Couldn’t generate the CBOM.</span>
                <button onClick={() => cbom.refetch()} className="rounded-md border border-abyss-3 px-3 py-1.5 text-vellum hover:border-lattice/50">
                  Try again
                </button>
              </div>
            )}
            {cbom.data && <CodeBlock code={json} lang="json" />}
          </div>

          <div className="flex justify-end gap-2 border-t border-abyss-3 px-5 py-3">
            <button
              onClick={copy}
              disabled={!cbom.data}
              className="inline-flex items-center gap-2 rounded-md border border-abyss-3 px-3.5 py-2 text-sm hover:border-lattice/50 disabled:opacity-40"
            >
              {copied ? <Check className="size-4 text-seaglass" /> : <Copy className="size-4" />}
              {copied ? "Copied" : "Copy"}
            </button>
            <button
              onClick={download}
              disabled={!cbom.data}
              className="inline-flex items-center gap-2 rounded-md bg-lattice px-3.5 py-2 text-sm font-semibold text-abyss hover:bg-lattice/90 disabled:opacity-40"
            >
              <Download className="size-4" /> Download .json
            </button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
