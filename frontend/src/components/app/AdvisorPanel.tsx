// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { motion } from "motion/react";
import { Bot, Loader2, Send, Sparkles, User } from "lucide-react";
import { api } from "@/lib/api";
import { fmtUsd } from "@/lib/format";
import { toastError } from "@/app/providers";
import type { AskAdvisorResponse, Finding, ScanDetail } from "@/types";

const STARTER_QUESTIONS = [
  "Which finding poses the highest Harvest-Now-Decrypt-Later risk?",
  "Are we compliant under NSA CNSA 2.0 given our data shelf life?",
  "What can we safely auto-fix in Wave 1 without breaking APIs?",
  "How should we migrate our Tier-2 asymmetric crypto to NIST FIPS 203/204?",
];

interface ChatTurn {
  id: string;
  role: "user" | "assistant";
  text: string;
  citations?: string[];
  costUsd?: number;
}

export function AdvisorPanel({
  scan,
  onSelectFinding,
}: {
  scan: ScanDetail;
  onSelectFinding: (finding: Finding) => void;
}) {
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [draft, setDraft] = useState("");

  const ask = useMutation({
    mutationFn: (q: string) => api.askAdvisor(scan.id, q),
    onSuccess: (res: AskAdvisorResponse) => {
      setTurns((prev) => [
        ...prev,
        {
          id: `a_${Date.now()}`,
          role: "assistant",
          text: res.answer,
          citations: res.citations,
          costUsd: res.cost_usd,
        },
      ]);
    },
    onError: toastError,
  });

  const submitQuestion = (raw: string) => {
    const q = raw.trim();
    if (q.length < 2 || ask.isPending) return;
    setTurns((prev) => [...prev, { id: `u_${Date.now()}`, role: "user", text: q }]);
    setDraft("");
    ask.mutate(q);
  };

  const openCitation = (citation: string) => {
    const filePart = citation.split(":")[0]?.trim();
    if (!filePart) return;
    const match = scan.findings.find((f) => f.file_path === filePart && !f.is_false_positive);
    if (match) onSelectFinding(match);
  };

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <section className="rounded-lg border border-abyss-3 bg-abyss-2/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold">
              <Sparkles className="size-4 text-lattice" /> Scan-Grounded PQC Advisor
            </h2>
            <p className="mt-1 text-sm text-mist">
              Ask migration, Mosca HNDL, or NIST FIPS 203/204/205 questions grounded in this repository’s findings.
            </p>
          </div>
          <span className="rounded-full border border-abyss-3 bg-abyss px-3 py-1 font-mono text-xs text-lattice">
            {scan.compliance_profile} · {scan.data_shelf_life_years}y shelf life
          </span>
        </div>

        <div className="mt-4 flex flex-wrap gap-2">
          {STARTER_QUESTIONS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={ask.isPending}
              onClick={() => submitQuestion(q)}
              className="rounded-full border border-abyss-3 bg-abyss px-3 py-1.5 text-left text-xs text-mist transition-colors hover:border-lattice/50 hover:text-vellum"
            >
              {q}
            </button>
          ))}
        </div>
      </section>

      <section className="rounded-lg border border-abyss-3 bg-abyss-2/70 p-5">
        {turns.length === 0 ? (
          <div className="py-10 text-center text-sm text-mist">
            Pick a question above or ask anything about the crypto inventory in{" "}
            <span className="font-mono text-vellum">{scan.repo_url.replace("https://github.com/", "")}</span>.
          </div>
        ) : (
          <div className="space-y-4">
            {turns.map((t) => (
              <motion.div
                key={t.id}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.2 }}
                className={`rounded-lg border p-4 ${
                  t.role === "user"
                    ? "ml-auto max-w-[85%] border-abyss-3 bg-abyss"
                    : "border-lattice/25 bg-lattice/[0.04]"
                }`}
              >
                <div className="mb-1.5 flex items-center justify-between gap-2 text-xs text-mist">
                  <span className="inline-flex items-center gap-1.5 font-medium text-vellum/90">
                    {t.role === "user" ? <User className="size-3.5 text-signal" /> : <Bot className="size-3.5 text-lattice" />}
                    {t.role === "user" ? "You" : "QuantumPatch PQC Advisor"}
                  </span>
                  {t.costUsd != null && t.costUsd > 0 && (
                    <span className="font-mono text-[11px] text-mist">{fmtUsd(t.costUsd)}</span>
                  )}
                </div>
                <p className="whitespace-pre-wrap text-sm leading-relaxed text-vellum/95">{t.text}</p>
                {t.citations && t.citations.length > 0 && (
                  <div className="mt-3 flex flex-wrap gap-1.5 border-t border-abyss-3/60 pt-2.5">
                    {t.citations.map((cit) => (
                      <button
                        key={cit}
                        type="button"
                        onClick={() => openCitation(cit)}
                        className="rounded border border-abyss-3 bg-abyss px-2 py-0.5 font-mono text-[11px] text-lattice hover:border-lattice/60"
                      >
                        {cit}
                      </button>
                    ))}
                  </div>
                )}
              </motion.div>
            ))}

            {ask.isPending && (
              <div className="flex items-center gap-2 rounded-lg border border-lattice/20 bg-lattice/[0.04] p-4 text-sm text-mist">
                <Loader2 className="size-4 animate-spin text-lattice" /> Consulting scan findings and Mosca timeline…
              </div>
            )}
          </div>
        )}

        <form
          onSubmit={(e) => {
            e.preventDefault();
            submitQuestion(draft);
          }}
          className="mt-4 flex gap-2 border-t border-abyss-3 pt-4"
        >
          <input
            type="text"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Ask about a finding, HNDL urgency, or FIPS 203/204 migration steps…"
            disabled={ask.isPending}
            className="min-w-0 flex-1 rounded-md border border-abyss-3 bg-abyss px-3.5 py-2.5 text-sm text-vellum placeholder:text-mist/60 outline-none focus:border-lattice"
          />
          <button
            type="submit"
            disabled={ask.isPending || draft.trim().length < 2}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-signal px-4 py-2.5 text-sm font-semibold text-[#031019] hover:bg-[#6dd5ff] disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Send className="size-4" /> Ask
          </button>
        </form>
      </section>
    </div>
  );
}
