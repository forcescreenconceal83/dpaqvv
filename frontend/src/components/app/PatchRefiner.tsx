// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Loader2, Sparkles, Wand2 } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { toastError } from "@/app/providers";
import type { Finding, ScanDetail } from "@/types";

function quickPromptsFor(finding: Finding): string[] {
  if (finding.fix_tier === "tier_2_review") {
    return [
      "Add hybrid X25519MLKEM768 / ML-KEM-768 wrapper with fallback",
      "Add dual-verify ML-DSA-65 migration path + review TODOs",
      "Minimize diff to isolated crypto helper module",
    ];
  }
  if (/MD5|SHA-?1/i.test(finding.algorithm)) {
    return [
      "Use hashlib.sha256 with UTF-8 encoding check",
      "Use Argon2id via argon2-cffi for password hashing",
      "Add dual-read migration helper for legacy digests",
    ];
  }
  return [
    "Keep zero extra runtime dependencies",
    "Enforce TLS 1.3 minimum with strong ciphers",
    "Add inline docstring explaining NIST target",
  ];
}

export function PatchRefiner({ scanId, finding }: { scanId: string; finding: Finding }) {
  const qc = useQueryClient();
  const [instruction, setInstruction] = useState("");
  const suggestions = quickPromptsFor(finding);

  const refine = useMutation({
    mutationFn: (text: string) => api.refineFinding(scanId, finding.id, { instruction: text }),
    onSuccess: (updatedFinding) => {
      void qc.invalidateQueries({ queryKey: ["org-findings"] });
      qc.setQueryData<ScanDetail>(["scan", scanId], (old) => {
        if (!old) return old;
        return {
          ...old,
          findings: old.findings.map((item) => (item.id === updatedFinding.id ? updatedFinding : item)),
        };
      });
      setInstruction("");
      toast.success("Patch diff updated and re-verified.");
    },
    onError: toastError,
  });

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = instruction.trim();
    if (cleaned.length < 3 || refine.isPending) return;
    refine.mutate(cleaned);
  };

  return (
    <div className="mt-4 rounded-lg border border-lattice/25 bg-lattice/[0.04] p-3.5 sm:p-4">
      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-lattice">
          <Wand2 className="size-3.5" /> Interactive AI Patch Refiner
        </span>
        <span className="font-mono text-[10.5px] text-mist">
          {finding.fix_tier === "tier_1_auto" ? "Re-runs syntax + scan check" : "Updates review diff only"}
        </span>
      </div>

      <div className="mt-2.5 flex flex-wrap gap-1.5">
        {suggestions.map((prompt) => (
          <button
            key={prompt}
            type="button"
            disabled={refine.isPending}
            onClick={() => setInstruction(prompt)}
            className="rounded-full border border-abyss-3 bg-abyss-2 px-2.5 py-1 text-[11px] text-mist transition-colors hover:border-lattice/50 hover:text-vellum"
          >
            {prompt}
          </button>
        ))}
      </div>

      <form onSubmit={handleSubmit} className="mt-3 flex gap-2">
        <input
          type="text"
          value={instruction}
          onChange={(e) => setInstruction(e.target.value)}
          placeholder="Refine this patch (e.g. 'use Argon2id' or 'target Go 1.24 crypto/mlkem')..."
          disabled={refine.isPending}
          className="min-w-0 flex-1 rounded-md border border-abyss-3 bg-abyss px-3 py-2 text-xs text-vellum placeholder:text-mist/60 outline-none focus:border-lattice"
        />
        <button
          type="submit"
          disabled={refine.isPending || instruction.trim().length < 3}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-lattice px-3.5 py-2 text-xs font-semibold text-abyss transition-colors hover:bg-lattice/90 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {refine.isPending ? <Loader2 className="size-3.5 animate-spin" /> : <Sparkles className="size-3.5" />}
          {refine.isPending ? "Refining…" : "Refine patch"}
        </button>
      </form>
    </div>
  );
}
