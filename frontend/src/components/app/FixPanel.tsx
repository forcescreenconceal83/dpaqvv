// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useRef, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { Check, CircleSlash, Loader2, RotateCcw, Sparkles, Wand2, X } from "lucide-react";
import { toast } from "sonner";
import type { FixResponse, ScanDetail, TraceEvent } from "@/types";
import { api, ApiError, subscribeFixEvents } from "@/lib/api";
import { checklist, savedChangeId } from "@/lib/tier2";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { isVerified } from "@/lib/format";
import { toastError } from "@/app/providers";

/* ------------------------------------------------------------------ model */

type Phase = "queued" | "patching" | "patched" | "verifying" | "self_heal" | "verified" | "failed" | "skipped";
type Row = {
  phase: Phase;
  syntax?: boolean;
  rescan?: boolean;
  healed?: boolean;
  attempt?: number;
  note?: string;
  /** "codemod: …" or "AI patch (model)" */
  method?: string;
};
type Rows = Record<string, Row>;
type LogLine = { id: string; stage: string; message: string };

const num = (v: unknown) => (typeof v === "number" ? v : undefined);

/**
 * Reduce one Graph 2 event (backend/app/graphs/fix_graph.py shapes) into row state.
 *   stage remediator {attempt, retrying_ids}      → patching / self-heal retry
 *   fix_status remediator {finding_id, attempt}   → patch applied (payload.method: codemod or AI)
 *   fix_status remediator {finding_id, skipped}   → no safe automatic fix (payload.reason)
 *   stage verifier                                 → verifying
 *   fix_status verifier {syntax_ok, rescan_clean}  → verified, or failed attempt
 *   fix_status rescore {reverted}                  → reverted (failed)
 */
function reduce(rows: Rows, e: TraceEvent): Rows {
  const p = e.payload_json;
  const fid = typeof p.finding_id === "string" ? p.finding_id : null;
  const stage = e.stage.toLowerCase();
  const next = { ...rows };

  if (e.event_type === "stage" && stage === "remediator") {
    const retrying = Array.isArray(p.retrying_ids) ? (p.retrying_ids as string[]) : [];
    if (retrying.length) {
      for (const id of retrying) if (next[id]) next[id] = { ...next[id], phase: "self_heal", healed: true };
    } else {
      for (const id of Object.keys(next)) if (next[id].phase === "queued") next[id] = { ...next[id], phase: "patching" };
    }
    return next;
  }
  if (e.event_type === "stage" && stage === "verifier") {
    for (const id of Object.keys(next))
      if (next[id].phase === "patched") next[id] = { ...next[id], phase: "verifying", syntax: undefined, rescan: undefined };
    return next;
  }
  if (!fid || !next[fid]) return next; // tier-2 diffs and rescore summaries have no tier-1 row
  const row = next[fid];

  if (p.skipped === true) {
    next[fid] = { ...row, phase: "skipped", note: typeof p.reason === "string" ? p.reason : undefined };
  } else if (p.reverted === true) {
    next[fid] = { ...row, phase: "failed", note: "Reverted: no verified patch after retries" };
  } else if (typeof p.syntax_ok === "boolean" || typeof p.rescan_clean === "boolean") {
    const ok = p.syntax_ok === true && p.rescan_clean === true;
    const errors = Array.isArray(p.errors) ? (p.errors as unknown[]).map(String) : [];
    next[fid] = {
      ...row,
      phase: ok ? "verified" : "self_heal",
      syntax: p.syntax_ok === true,
      rescan: p.rescan_clean === true,
      attempt: num(p.attempt) ?? row.attempt,
      note: ok ? row.note : errors[0] ? `${errors[0]}. Feeding the error back to the model` : row.note,
    };
  } else if (stage === "remediator" && p.auto_applied !== false) {
    const attempt = num(p.attempt) ?? 1;
    const method = typeof p.method === "string" ? p.method : row.method;
    next[fid] = { ...row, phase: "patched", attempt, method, healed: row.healed || attempt > 1 };
  }
  return next;
}

/* -------------------------------------------------------------- component */

function MethodBadge({ method }: { method: string }) {
  const codemod = method.startsWith("codemod");
  return (
    <span
      title={method}
      className={`rounded px-1.5 py-0.5 text-[11px] ${codemod ? "bg-seaglass/10 text-seaglass" : "bg-lattice/10 text-lattice"}`}
    >
      {codemod ? "Codemod" : "AI patch"}
    </span>
  );
}

function Step({ label, state }: { label: string; state: "idle" | "run" | "ok" | "fail" }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] transition-colors duration-500 ${
        state === "ok"
          ? "bg-seaglass/15 text-seaglass"
          : state === "fail"
            ? "bg-breach/15 text-breach"
            : state === "run"
              ? "bg-lattice/10 text-lattice"
              : "bg-abyss-3/60 text-mist/60"
      }`}
    >
      {state === "run" ? (
        <Loader2 className="size-3 animate-spin" />
      ) : state === "ok" ? (
        <Check className="size-3" />
      ) : state === "fail" ? (
        <X className="size-3" />
      ) : null}
      {label}
    </span>
  );
}

const STAGE_TONE: Record<string, string> = {
  remediator: "text-brass",
  verifier: "text-lattice",
  rescore: "text-seaglass",
};

export function FixPanel({ scan }: { scan: ScanDetail }) {
  const qc = useQueryClient();
  const reduceMotion = useReducedMotion();
  const tier1 = scan.findings.filter((f) => !f.is_false_positive && f.fix_tier === "tier_1_auto");
  const tier2 = scan.findings.filter((f) => !f.is_false_positive && f.fix_tier === "tier_2_review");
  const { run } = useWorkspaceAccess();
  const ready = tier2.filter(f => checklist(f).ready && !savedChangeId(f));
  // A blocked configuration can still produce a proposed diff on the first run.
  const needsPreview = tier2.some(f => f.tier2_class === "config" && !f.patch_diff && !f.verification_json.skipped && !f.verification_json.reverted && !savedChangeId(f));
  const eligible = tier1.length + ready.length > 0 || needsPreview;
  const alreadyFixed = tier1.length > 0 && tier1.every(isVerified) && !ready.length && !needsPreview;

  const [rows, setRows] = useState<Rows>({});
  const [log, setLog] = useState<LogLine[]>([]);
  const unsub = useRef<(() => void) | null>(null);
  useEffect(() => () => unsub.current?.(), []);

  const fix = useMutation({
    mutationKey: ["fix", scan.id],
    mutationFn: () => api.fixScan(scan.id),
    onMutate: () => {
      setRows(Object.fromEntries(tier1.map((f) => [f.id, { phase: "queued" as Phase }])));
      setLog([]);
      unsub.current = subscribeFixEvents(
        scan.id,
        tier1.map((f) => f.id),
        (e) => {
          setRows((r) => reduce(r, e));
          setLog((l) => [...l.slice(-5), { id: String(e.id ?? `${e.stage}-${l.length}`), stage: e.stage, message: e.message }]);
        },
      );
    },
    onSuccess: (res: FixResponse) => {
      unsub.current?.();
      // The response is the source of truth for the final badges.
      setRows((r) => {
        const next = { ...r };
        for (const f of res.findings) {
          if (!next[f.id]) continue;
          const v = f.verification_json;
          if (v.skipped) {
            next[f.id] = { ...next[f.id], phase: "skipped", note: v.skip_reason ?? next[f.id].note };
            continue;
          }
          if (v.syntax_ok == null && !v.reverted) continue;
          const ok = !!v.syntax_ok && !!v.rescan_clean && !v.reverted;
          next[f.id] = {
            ...next[f.id],
            phase: ok ? "verified" : "failed",
            syntax: v.syntax_ok,
            rescan: v.rescan_clean,
            healed: next[f.id].healed || !!v.self_healed || (v.attempts ?? 0) > 1,
            method: v.method ?? next[f.id].method,
            note: v.reverted ? "Reverted: no verified patch after retries" : next[f.id].note,
          };
        }
        return next;
      });
      qc.setQueryData<ScanDetail>(["scan", scan.id], (old) => {
        if (!old) return old;
        const byId = new Map(res.findings.map((f) => [f.id, f]));
        return {
          ...old,
          status: "done",
          after_score: res.after_score,
          before_score: res.before_score ?? old.before_score,
          findings: old.findings.map((f) => {
            const u = byId.get(f.id);
            return u ?? f;
          }),
        };
      });
      qc.invalidateQueries({ queryKey: ["scan", scan.id] });
      qc.invalidateQueries({ queryKey: ["scans"] });
      qc.invalidateQueries({ queryKey: ["org-findings"] });
      qc.invalidateQueries({ queryKey: ["portfolio"] });
      toast.success(`${res.fixed_count} ${res.fixed_count === 1 ? "fix" : "fixes"} verified`, {
        description: `Readiness ${Math.round(res.before_score ?? 0)} → ${Math.round(res.after_score ?? 0)}`,
      });
    },
    onError: (e) => {
      unsub.current?.();
      setRows({});
      // Long sandbox runs can outlive the foreground wait. ScanView polls while fixing.
      qc.invalidateQueries({ queryKey: ["scan", scan.id] });
      if (e instanceof ApiError && e.code === "FIX_TIMEOUT") {
        toast.info("Verification is taking longer than expected. The report will refresh as it finishes.");
        return;
      }
      toastError(e);
    },
  });

  const showRows = fix.isPending || Object.keys(rows).length > 0;

  return (
    <section aria-labelledby="autofix-title" className="rounded-lg border border-abyss-3 bg-abyss-2/70">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-5">
        <div className="max-w-[60ch]">
          <h2 id="autofix-title" className="text-base font-semibold">
            Auto-fix and self-verify
          </h2>
          <p className="mt-1 text-sm text-mist">
            {tier1.length > 0 && "Tier 1 patches must pass syntax checks and a re-scan. "}
            {ready.length > 0 && `${ready.length} Tier 2 ${ready.length === 1 ? "finding is" : "findings are"} ready for isolated verification. `}
            {tier2.length > 0 && (ready.length ? "Verified Tier 2 changes get separate pull requests." : "Open a Tier 2 finding to review its migration requirements.")}

            {!tier1.length && !tier2.length && "No active findings."}
          </p>
        </div>
        <button
          onClick={() => fix.mutate()}
          disabled={!run || fix.isPending || scan.status === "fixing" || alreadyFixed || !eligible}
          className="inline-flex items-center gap-2 rounded-md bg-signal px-4 py-2.5 text-sm font-semibold text-[#031019] transition-colors hover:bg-[#6dd5ff] disabled:cursor-not-allowed disabled:bg-abyss-3 disabled:text-mist"
        >
          {fix.isPending || scan.status === "fixing" ? (
            <>
              <Loader2 className="size-4 animate-spin" /> Patching and verifying…
            </>
          ) : alreadyFixed ? (
            <>
              <Check className="size-4" /> Fixes verified
            </>
          ) : !eligible ? (
            <>Review-only repo</>
          ) : (
            <>
              <Wand2 className="size-4" /> {!tier1.length && !ready.length ? "Generate review diffs" : "Auto-fix verifiable issues"}
            </>
          )}
        </button>
      </div>

      <AnimatePresence initial={false}>
        {showRows && (
          <motion.div
            initial={reduceMotion ? false : { height: 0, opacity: 0 }}
            animate={{ height: "auto", opacity: 1 }}
            transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
            className="overflow-hidden border-t border-abyss-3"
          >
            <ul>
              {tier1.map((f) => {
                const r = rows[f.id] ?? { phase: "queued" as Phase };
                const syntaxState =
                  r.syntax === true ? "ok" : r.syntax === false ? "fail" : r.phase === "verifying" ? "run" : "idle";
                const rescanState =
                  r.rescan === true ? "ok" : r.rescan === false && r.phase !== "self_heal" ? "fail" : r.phase === "verifying" ? "run" : "idle";
                return (
                  <li
                    key={f.id}
                    className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-b border-abyss-3/60 px-4 py-2.5 last:border-0 sm:px-5"
                  >
                    <span className="w-5">
                      {r.phase === "verified" ? (
                        <Check className="size-4 text-seaglass" />
                      ) : r.phase === "failed" ? (
                        <RotateCcw className="size-4 text-breach" />
                      ) : r.phase === "skipped" ? (
                        <CircleSlash className="size-4 text-brass" />
                      ) : r.phase === "queued" ? (
                        <span className="block size-1.5 rounded-full bg-mist/40" />
                      ) : (
                        <Loader2 className={`size-4 animate-spin ${r.phase === "self_heal" ? "text-brass" : "text-lattice"}`} />
                      )}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="text-sm">
                        {f.algorithm} <span className="text-mist">→</span>{" "}
                        <span className="text-lattice">{f.recommended_target}</span>
                      </span>
                      <span className="ml-2 font-mono text-xs text-mist">{f.file_path}</span>
                      {r.note && (r.phase === "self_heal" || r.healed || r.phase === "failed" || r.phase === "skipped") && (
                        <span className={`mt-0.5 block font-mono text-[11px] ${r.phase === "failed" ? "text-breach/90" : "text-brass/90"}`}>
                          {r.note}
                        </span>
                      )}
                    </span>
                    <span className="flex flex-wrap gap-1">
                      <Step label="Syntax" state={syntaxState} />
                      <Step label="Re-scan" state={rescanState} />
                      {r.healed && r.phase !== "failed" && (
                        <span className="inline-flex items-center gap-1 rounded bg-lattice/15 px-1.5 py-0.5 text-[11px] text-lattice">
                          <Sparkles className="size-3" /> {r.phase === "verified" ? "AI self-healed" : "Self-healing"}
                        </span>
                      )}
                      {r.phase === "failed" && (
                        <span className="rounded bg-breach/15 px-1.5 py-0.5 text-[11px] text-breach">Reverted</span>
                      )}
                      {r.phase === "skipped" && (
                        <span className="rounded bg-brass/15 px-1.5 py-0.5 text-[11px] text-brass">Needs AI or review</span>
                      )}
                      {r.method && r.phase !== "skipped" && <MethodBadge method={r.method} />}
                    </span>
                  </li>
                );
              })}
            </ul>

            {log.length > 0 && (
              <div className="border-t border-abyss-3 bg-[#070a11] px-4 py-2.5 font-mono text-[12px] sm:px-5" aria-live="polite">
                {log.map((l) => (
                  <div key={l.id} className="flex gap-3 truncate py-0.5">
                    <span className={`w-[76px] shrink-0 ${STAGE_TONE[l.stage.toLowerCase()] ?? "text-mist"}`}>{l.stage}</span>
                    <span className="truncate text-vellum/80">{l.message}</span>
                  </div>
                ))}
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>
    </section>
  );
}
