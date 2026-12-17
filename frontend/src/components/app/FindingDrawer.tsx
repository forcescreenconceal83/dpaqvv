"use client";

import { useState } from "react";
import Link from "next/link";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Dialog } from "radix-ui";
import { BookOpen, Clock, Loader2, ShieldCheck, ShieldOff, TriangleAlert, X } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { toastError } from "@/app/providers";
import type { Finding, SuppressionKind } from "@/types";
import { isVerified, severityTone, shikiLang, snippetStartLine, WAVE_LABEL } from "@/lib/format";
import { CodeBlock } from "./CodeBlock";
import { DiffView } from "./DiffView";
import { Tier2Checklist } from "./Tier2Checklist";
import { Tier2Change } from "./Tier2Changes";
import { savedChangeId, supportsTier2Change } from "@/lib/tier2";
import { isTier2c } from "@/lib/data-impact";
import { TierBadge, VerifyBadges } from "./FindingsTable";
import { PatchRefiner } from "./PatchRefiner";

function FindingSuppressionPanel({ finding }: { finding: Finding }) {
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const [kind, setKind] = useState<SuppressionKind>("risk_accepted");
  const [reason, setReason] = useState("");
  const [savedId, setSavedId] = useState<string | null>(null);

  const suppressMut = useMutation({
    mutationFn: () =>
      api.createSuppression({
        file_path: finding.file_path,
        algorithm: finding.algorithm,
        kind,
        reason: reason.trim(),
        line_start: finding.line_start,
        scan_id: finding.scan_id,
        finding_id: finding.id,
      }),
    onSuccess: (res) => {
      setSavedId(res.id);
      setOpen(false);
      qc.invalidateQueries({ queryKey: ["scan", finding.scan_id] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["suppressions"] });
      qc.invalidateQueries({ queryKey: ["portfolio"] });
      qc.invalidateQueries({ queryKey: ["org-findings"] });
      const newScore = res.rescored_scan?.after_score ?? res.rescored_scan?.before_score;
      toast.success(
        newScore != null
          ? `Suppressed ${finding.algorithm} · Readiness rescored to ${newScore.toFixed(1)}/100`
          : `Recorded ${res.kind.replace("_", " ")} suppression for ${finding.algorithm}`,
      );
    },
    onError: toastError,
  });

  return (
    <section aria-labelledby="suppress-h" className="rounded-lg border border-abyss-3 bg-abyss-2/50 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldOff className="size-4 text-brass" />
          <h3 id="suppress-h" className="text-sm font-medium text-vellum/90">
            Suppress / Accept Risk
          </h3>
        </div>
        {savedId ? (
          <Link href="/app/findings?status=suppressed" className="text-xs text-seaglass underline-offset-2 hover:underline">
            Suppressed ({savedId.slice(0, 8)}) · View in Findings →
          </Link>
        ) : (
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="rounded border border-abyss-3 px-2.5 py-1 text-xs text-vellum/85 transition-colors hover:border-brass/50 hover:text-brass"
          >
            {open ? "Cancel" : "Record exception"}
          </button>
        )}
      </div>

      {open && (
        <form
          className="mt-3 space-y-2.5 border-t border-abyss-3 pt-3"
          onSubmit={(e) => {
            e.preventDefault();
            suppressMut.mutate();
          }}
        >
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={kind}
              onChange={(e) => setKind(e.target.value as SuppressionKind)}
              className="rounded border border-abyss-3 bg-abyss px-2.5 py-1.5 text-xs text-vellum outline-none focus:border-lattice"
            >
              <option value="risk_accepted">risk_accepted</option>
              <option value="false_positive">false_positive</option>
              <option value="wont_fix">wont_fix</option>
            </select>
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Justification (e.g. non-secret checksum, migrating in Q3)..."
              className="min-w-[220px] flex-1 rounded border border-abyss-3 bg-abyss px-2.5 py-1.5 text-xs text-vellum outline-none focus:border-lattice"
            />
            <button
              type="submit"
              disabled={suppressMut.isPending}
              className="inline-flex items-center gap-1 rounded bg-brass px-3 py-1.5 text-xs font-medium text-abyss disabled:opacity-50"
            >
              {suppressMut.isPending && <Loader2 className="size-3 animate-spin" />}
              Save Suppression
            </button>
          </div>
        </form>
      )}
    </section>
  );
}

function Factor({ label, value, hint }: { label: string; value: number; hint: string }) {
  return (
    <div>
      <div className="flex items-baseline justify-between">
        <span className="text-[13px] text-vellum/90">{label}</span>
        <span className="font-mono text-sm tabular-nums text-vellum">{value.toFixed(1)}</span>
      </div>
      <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-abyss-3">
        <div className="h-full rounded-full bg-lattice" style={{ width: `${value * 10}%` }} />
      </div>
      <div className="mt-1 text-[11px] text-mist">{hint}</div>
    </div>
  );
}

function capitalize(text: string): string {
  return text ? text[0].toUpperCase() + text.slice(1) : text;
}

export function FindingDrawer({
  finding,
  shelfLife,
  readOnly = false,
  onClose,
}: {
  finding: Finding | null;
  shelfLife?: number;
  readOnly?: boolean;
  onClose: () => void;
}) {
  const f = finding;
  return (
    <Dialog.Root open={!!f} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/60 backdrop-blur-[2px] data-[state=open]:animate-[qp-fade_.2s_ease-out]" />
        <Dialog.Content
          className="qp-scroll fixed inset-y-0 right-0 z-50 flex w-full max-w-[880px] flex-col overflow-y-auto border-l border-abyss-3 bg-abyss shadow-2xl shadow-black outline-none data-[state=open]:animate-[qp-slide_.35s_cubic-bezier(.16,1,.3,1)]"
          aria-describedby={undefined}
        >
          {f && (
            <>
              <header className="sticky top-0 z-10 border-b border-abyss-3 bg-abyss/95 px-5 py-4 backdrop-blur sm:px-7">
                <div className="flex items-start justify-between gap-4">
                  <div className="min-w-0">
                    <Dialog.Title className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-xl font-semibold tracking-tight">
                      <span className={f.is_false_positive ? "text-vellum/60 line-through" : severityTone[f.severity]}>
                        {f.algorithm}
                      </span>
                      {f.recommended_target && !f.is_false_positive && (
                        <span className="text-base font-normal text-mist">
                          migrate to <span className="text-lattice">{f.recommended_target}</span>
                        </span>
                      )}
                    </Dialog.Title>
                    <p className="mt-1 truncate font-mono text-[13px] text-mist">
                      {f.file_path}:{f.line_start}
                      {f.line_end > f.line_start ? `–${f.line_end}` : ""}
                    </p>
                  </div>
                  <Dialog.Close
                    className="rounded-md p-1.5 text-mist outline-none hover:bg-abyss-3 hover:text-vellum focus-visible:ring-1 focus-visible:ring-lattice"
                    aria-label="Close"
                  >
                    <X className="size-5" />
                  </Dialog.Close>
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
                  {f.is_false_positive ? (
                    <span className="inline-flex items-center gap-1 rounded border border-seaglass/30 px-1.5 py-0.5 text-seaglass">
                      <ShieldCheck className="size-3" /> Dismissed by AI
                    </span>
                  ) : (
                    <>
                      <span className="rounded border border-abyss-3 px-1.5 py-0.5 capitalize text-vellum/80">{f.severity}</span>
                      <span className="rounded border border-abyss-3 px-1.5 py-0.5 text-vellum/80">
                        {isTier2c(f) ? `Wave ${f.migration_wave} · Data migration` : WAVE_LABEL[f.migration_wave]}
                      </span>
                      <TierBadge finding={f} />
                      <VerifyBadges f={f} />
                    </>
                  )}
                </div>
              </header>

              <div className="space-y-7 px-5 py-6 sm:px-7">
                <section aria-labelledby="code-h">
                  <h3 id="code-h" className="mb-2 text-sm font-medium text-vellum/90">
                    Vulnerable code
                  </h3>
                  <div className="overflow-hidden rounded-md border border-abyss-3 bg-[#0d1117]">
                    <CodeBlock
                      code={f.code_snippet || "// snippet unavailable"}
                      lang={shikiLang(f.language)}
                      startLine={snippetStartLine(f)}
                      highlightLines={f.is_false_positive ? undefined : [f.line_start, f.line_end]}
                    />
                  </div>
                </section>

                <Tier2Checklist finding={f} />
                <Tier2Change findings={[f]} readOnly={readOnly} />
                {!f.is_false_positive && f.fix_tier === "tier_2_review" && f.verification_json.skipped && (
                  <p className="rounded-lg border border-brass/30 bg-brass/5 p-4 text-sm text-brass">
                    {f.verification_json.skip_reason || "No change passed verification."}
                  </p>
                )}

                {!f.is_false_positive && isTier2c(f) && (
                  <section aria-labelledby="impact-h" className="rounded-lg border border-brass/30 bg-brass/[0.05] p-4 sm:p-5">
                    <h3 id="impact-h" className="text-sm font-medium text-brass">
                      {f.data_impact === "stored" ? "Existing data depends on this" : f.data_impact === "external" ? "Another system depends on this" : "Coordinated migration required"}
                    </h3>
                    <p className="mt-2 max-w-[72ch] text-[15px] leading-relaxed text-vellum/90">
                      {capitalize(f.data_impact_reason || f.tier2_reason || "This change crosses a trust boundary.")}
                      {" "}Tier 2c requires a migration plan and is never auto-patched.
                    </p>
                    {f.data_impact_plan && (
                      <>
                        <h4 className="mt-4 text-[13px] text-mist">Migration plan</h4>
                        <p className="mt-1 max-w-[72ch] text-[14px] leading-relaxed text-vellum/90">{f.data_impact_plan}</p>
                      </>
                    )}
                  </section>
                )}

                <section aria-labelledby="ai-h" className="rounded-lg border border-lattice/20 bg-lattice/[0.04] p-4 sm:p-5">
                  <h3 id="ai-h" className="text-sm font-medium text-lattice">
                    AI reasoning
                  </h3>
                  <p className="mt-2 max-w-[72ch] text-[15px] leading-relaxed text-vellum/90">{f.ai_reasoning}</p>
                  <dl className="mt-4 grid gap-3 text-[13px] sm:grid-cols-2">
                    {f.data_context && (
                      <div>
                        <dt className="text-mist">What it protects</dt>
                        <dd className="mt-0.5 text-vellum/90">{f.data_context}</dd>
                      </div>
                    )}
                    {f.standard_ref && (
                      <div>
                        <dt className="flex items-center gap-1 text-mist">
                          <BookOpen className="size-3.5" /> Standard
                        </dt>
                        <dd className="mt-0.5 text-vellum/90">{f.standard_ref}</dd>
                      </div>
                    )}
                    {!f.is_false_positive && f.fix_tier === "tier_2_review" && !isTier2c(f) && f.tier2_class !== "in_repo" && (
                      <div>
                        <dt className="flex items-center gap-1 text-mist">
                          <Clock className="size-3.5" /> Harvest-now, decrypt-later window
                        </dt>
                        <dd className="mt-0.5 text-vellum/90">
                          Anything this key protects can be recorded now and broken later. {shelfLife != null && <>This scan assumes a {shelfLife}-year data shelf life.</>}
                        </dd>
                      </div>
                    )}
                  </dl>
                </section>

                {!f.is_false_positive && (
                  <section aria-labelledby="risk-h">
                    <div className="mb-3 flex items-baseline justify-between">
                      <h3 id="risk-h" className="text-sm font-medium text-vellum/90">
                        Risk = Vulnerability × Urgency × Exposure
                      </h3>
                      <span className="font-mono text-lg tabular-nums text-vellum">{Math.round(f.risk_score)}<span className="text-sm text-mist">/100</span></span>
                    </div>
                    <div className="grid gap-5 sm:grid-cols-3">
                      <Factor label="Vulnerability" value={f.vulnerability_score} hint="How broken the primitive is" />
                      <Factor label="Urgency" value={f.urgency_score} hint="Shelf life vs. quantum timeline" />
                      <Factor label="Exposure" value={f.exposure_score} hint="Reachability of the data" />
                    </div>
                  </section>
                )}

                {!f.is_false_positive && (
                  <section aria-labelledby="patch-h">
                    <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                      <h3 id="patch-h" className="text-sm font-medium text-vellum/90">
                        {supportsTier2Change(f)
                          ? savedChangeId(f) ? "Verified change for review" : f.verification_json.reverted ? "Change reverted" : "Proposed change (not applied)"
                          : f.fix_tier === "tier_2_review"
                          ? "Proposed migration"
                          : isVerified(f)
                            ? "Verified patch"
                            : f.verification_json.reverted
                              ? "Patch reverted"
                              : f.verification_json.skipped
                                ? "No automatic fix"
                                : "Proposed patch"}
                      </h3>
                      {f.fix_tier === "tier_1_auto" && f.verification_json.skipped && (
                        <span className="text-xs text-brass">{f.verification_json.skip_reason}</span>
                      )}
                      {f.fix_tier === "tier_1_auto" && !isVerified(f) && !f.verification_json.reverted &&
                        !f.verification_json.skipped && (
                        <span className="text-xs text-mist">Not applied yet. Auto-fix compiles and re-scans it first.</span>
                      )}
                      {f.fix_tier === "tier_2_review" && !supportsTier2Change(f) && (
                        <span className="inline-flex items-center gap-1.5 text-xs text-brass">
                          <TriangleAlert className="size-3.5" />{" "}
                          {isTier2c(f)
                            ? "Coordinate this migration with the affected systems."
                            : "Requires human review."}
                        </span>
                      )}
                    </div>
                    <DiffView diff={f.patch_diff} />
                    {(f.verification_json.errors?.length ?? 0) > 0 && (
                      <div className="mt-3 rounded-md border border-lattice/20 bg-abyss-2 px-3 py-2 font-mono text-xs text-mist">
                        {f.verification_json.errors!.map((e) => (
                          <div key={e}>
                            <span className="text-lattice">self-heal · </span>
                            {e}
                          </div>
                        ))}
                      </div>
                    )}
                    {!readOnly && !supportsTier2Change(f) && !isTier2c(f) && <PatchRefiner scanId={f.scan_id} finding={f} />}
                  </section>
                )}
                {!readOnly && !f.is_false_positive && <FindingSuppressionPanel key={f.id} finding={f} />}
              </div>
            </>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
