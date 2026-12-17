"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import NumberFlow from "@number-flow/react";
import {
  Brain,
  CheckCircle2,
  CircleDot,
  Eye,
  FileSearch,
  Flag,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Wrench,
} from "lucide-react";
import type { ScanStatus, TraceEvent } from "@/types";
import { fmtTime } from "@/lib/format";

// ---------------------------------------------------------------------------

const STAGES = [
  { key: "recon", label: "Recon", hint: "Shallow clone · manifests" },
  { key: "scanner", label: "Scanner", hint: "AST + regex sweep" },
  { key: "analyst", label: "AI Analyst", hint: "Tools · FP filter · HNDL" },
  { key: "planner", label: "Planner", hint: "V×U×E · waves · CBOM" },
] as const;
type StageKey = (typeof STAGES)[number]["key"];

/** Accept both schemas.py stage names and the contract PDF's ("scanning", "analyzing", ...). */
export function stageKey(stage: string): StageKey | "fix" | null {
  const s = stage.toLowerCase();
  if (s.includes("recon")) return "recon";
  if (s.includes("scan")) return "scanner";
  if (s.includes("analy")) return "analyst";
  if (s.includes("plan")) return "planner";
  if (s.includes("fix") || s.includes("remed") || s.includes("verif")) return "fix";
  return null;
}

type Verdict = { id: string; kind: "confirmed" | "dismissed"; text: string; detail?: string };

function verdictOf(e: TraceEvent): Verdict | null {
  if (e.event_type !== "finding_verdict") return null;
  // Backend sends payload.is_false_positive; the mock sends payload.verdict.
  const p = e.payload_json;
  const v = String(p.verdict ?? "").toLowerCase();
  const dismissed =
    typeof p.is_false_positive === "boolean"
      ? p.is_false_positive
      : v.includes("false") || v.includes("dismiss") || /false positive|^dismiss/i.test(e.message);
  // Backend messages are "LABEL: ALGO in file:line — reasoning"; build a compact title from the payload.
  const algo = typeof p.algorithm === "string" ? p.algorithm : null;
  const file = typeof p.file_path === "string" ? p.file_path : null;
  const sep = e.message.indexOf(" — ");
  const detail = sep >= 0 ? e.message.slice(sep + 3).trim() : undefined;
  const text = algo && file ? `${dismissed ? "Dismissed" : "Confirmed"} ${algo} · ${file}` : e.message;
  return { id: String(e.id ?? e.message), kind: dismissed ? "dismissed" : "confirmed", text, detail };
}

function confirmedCount(e: TraceEvent) {
  const ids = e.payload_json.finding_ids;
  return Array.isArray(ids) ? ids.length : 1;
}

// ---------------------------------------------------------------------------

export function TracePanel({
  events,
  complete,
  failed,
  status,
  quietFor = 0,
  onViewReport,
}: {
  events: TraceEvent[];
  complete: boolean;
  failed: boolean;
  /** Scan status from polling: keeps the rail moving even if the stream is delayed. */
  status?: ScanStatus;
  /** Seconds since the last event while the scan is running. */
  quietFor?: number;
  onViewReport: () => void;
}) {
  const reduce = useReducedMotion();

  const { current, candidates, dismissed, confirmed, verdicts } = useMemo(() => {
    let current: StageKey = "recon";
    let candidates = 0;
    let dismissed = 0;
    let confirmed = 0;
    const verdicts: Verdict[] = [];
    for (const e of events) {
      const k = stageKey(e.stage);
      if (k && k !== "fix") current = k;
      const c = e.payload_json.candidate_count ?? e.payload_json.candidates ?? e.payload_json.raw_candidates;
      if (typeof c === "number") candidates = c;
      const v = verdictOf(e);
      if (v) {
        verdicts.push(v);
        if (v.kind === "dismissed") dismissed += 1;
        else confirmed += confirmedCount(e);
      }
    }
    return { current, candidates, dismissed, confirmed, verdicts };
  }, [events]);

  const fromEvents = STAGES.findIndex((s) => s.key === current);
  const fromStatus = status === "analyzing" ? 2 : status === "scanning" ? 1 : 0;
  const currentIdx = complete ? STAGES.length : Math.max(fromEvents, fromStatus);

  return (
    <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_340px]">
      <section aria-labelledby="trace-title" className="min-w-0">
        <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
          <div>
            <h2 id="trace-title" className="text-xl font-semibold tracking-tight">
              Live agent trace
            </h2>
            <p className="mt-1 max-w-[62ch] text-sm text-mist">
              A deterministic scan finds candidates in seconds. Then the AI analyst reads the
              surrounding code with tools and decides what is real and how urgent it is.
            </p>
          </div>
          {complete && !failed && (
            <button
              onClick={onViewReport}
              className="rounded-md bg-signal px-4 py-2 text-sm font-semibold text-[#031019] hover:bg-[#6dd5ff]"
            >
              View readiness report
            </button>
          )}
        </div>

        <StageRail currentIdx={currentIdx} failed={failed} reduce={!!reduce} />
        <Terminal events={events} complete={complete} reduce={!!reduce} quietFor={quietFor} stage={STAGES[Math.min(currentIdx, STAGES.length - 1)].label} />
      </section>

      <aside aria-label="Evidence board" className="flex min-w-0 flex-col gap-4">
        <div className="grid grid-cols-3 divide-x divide-abyss-3 rounded-lg border border-abyss-3 bg-abyss-2/70">
          <Counter label="Candidates" value={candidates} tone="text-vellum" />
          <Counter label="Dismissed" value={dismissed} tone="text-seaglass" />
          <Counter label="Confirmed" value={confirmed} tone="text-breach" />
        </div>

        <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-abyss-3 bg-abyss-2/70">
          <div className="border-b border-abyss-3 px-4 py-2.5 text-sm font-medium">
            AI verdicts
          </div>
          <ul className="qp-scroll max-h-[420px] flex-1 space-y-px overflow-y-auto p-2">
            {verdicts.length === 0 && (
              <li className="px-2 py-6 text-center text-sm text-mist">
                Verdicts appear here as the analyst rules on each candidate.
              </li>
            )}
            <AnimatePresence initial={false}>
              {verdicts.map((v) => (
                <motion.li
                  key={v.id}
                  initial={reduce ? false : { opacity: 0, x: 12 }}
                  animate={{ opacity: 1, x: 0 }}
                  transition={{ duration: 0.35, ease: [0.16, 1, 0.3, 1] }}
                  className="flex gap-2.5 rounded-md px-2 py-2 text-[13px] leading-snug"
                >
                  {v.kind === "dismissed" ? (
                    <ShieldCheck className="mt-0.5 size-4 shrink-0 text-seaglass" aria-label="Dismissed" />
                  ) : (
                    <ShieldAlert className="mt-0.5 size-4 shrink-0 text-breach" aria-label="Confirmed" />
                  )}
                  <span className="min-w-0">
                    <span className={`block break-words ${v.kind === "dismissed" ? "text-vellum/70" : "text-vellum"}`}>
                      {v.text}
                    </span>
                    {v.detail && <span className="mt-0.5 line-clamp-2 block text-xs text-mist">{v.detail}</span>}
                  </span>
                </motion.li>
              ))}
            </AnimatePresence>
          </ul>
        </div>
      </aside>
    </div>
  );
}

// ---------------------------------------------------------------------------

function Counter({ label, value, tone }: { label: string; value: number; tone: string }) {
  return (
    <div className="px-3 py-3 text-center">
      <div className={`font-display text-5xl font-extrabold tabular-nums ${tone}`}>
        <NumberFlow value={value} />
      </div>
      <div className="mt-0.5 text-xs text-mist">{label}</div>
    </div>
  );
}

function StageRail({ currentIdx, failed, reduce }: { currentIdx: number; failed: boolean; reduce: boolean }) {
  const pct = Math.min(1, Math.max(0, currentIdx / (STAGES.length - 1)));
  return (
    <ol className="relative mb-4 grid grid-cols-4 gap-2 rounded-lg border border-abyss-3 bg-abyss-2/70 px-3 py-4 sm:px-5">
      {/* beam */}
      <div className="pointer-events-none absolute left-[12.5%] right-[12.5%] top-[27px] h-px bg-abyss-3" aria-hidden>
        <motion.div
          className={`h-px origin-left ${failed ? "bg-breach" : "bg-lattice"}`}
          style={{ boxShadow: failed ? "0 0 10px var(--color-breach)" : "0 0 10px var(--color-lattice)" }}
          initial={false}
          animate={{ scaleX: pct }}
          transition={{ duration: reduce ? 0 : 0.9, ease: [0.16, 1, 0.3, 1] }}
        />
      </div>
      {STAGES.map((s, i) => {
        const state = i < currentIdx ? "done" : i === currentIdx ? "active" : "todo";
        return (
          <li key={s.key} className="relative flex flex-col items-center text-center">
            <span
              className={`relative z-10 flex size-[22px] items-center justify-center rounded-full border bg-abyss ${
                state === "done"
                  ? "border-seaglass text-seaglass"
                  : state === "active"
                    ? failed
                      ? "border-breach text-breach"
                      : "border-lattice text-lattice"
                    : "border-abyss-3 text-mist/50"
              }`}
            >
              {state === "done" ? (
                <CheckCircle2 className="size-3.5" />
              ) : state === "active" ? (
                <span className={`size-2 rounded-full ${failed ? "bg-breach" : "animate-pulse bg-lattice"}`} />
              ) : (
                <span className="size-1.5 rounded-full bg-current" />
              )}
            </span>
            <span className={`mt-2 text-[13px] font-medium ${state === "todo" ? "text-mist" : "text-vellum"}`}>
              {s.label}
            </span>
            <span className="hidden text-[11px] text-mist sm:block">{s.hint}</span>
          </li>
        );
      })}
    </ol>
  );
}

const EVENT_STYLE: Record<
  TraceEvent["event_type"],
  { Icon: typeof Brain; tone: string; label: string }
> = {
  stage: { Icon: Flag, tone: "text-lattice", label: "stage" },
  thought: { Icon: Brain, tone: "text-brass", label: "think" },
  tool_call: { Icon: Wrench, tone: "text-lattice", label: "tool" },
  observation: { Icon: Eye, tone: "text-mist", label: "obs" },
  finding_verdict: { Icon: FileSearch, tone: "text-vellum", label: "verdict" },
  fix_status: { Icon: Wrench, tone: "text-seaglass", label: "fix" },
  scan_complete: { Icon: CheckCircle2, tone: "text-seaglass", label: "done" },
  error: { Icon: TriangleAlert, tone: "text-breach", label: "error" },
};

function Terminal({
  events,
  complete,
  reduce,
  quietFor,
  stage,
}: {
  events: TraceEvent[];
  complete: boolean;
  reduce: boolean;
  quietFor: number;
  stage: string;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pinned, setPinned] = useState(true);

  useEffect(() => {
    const el = scroller.current;
    if (el && pinned) el.scrollTo({ top: el.scrollHeight, behavior: reduce ? "auto" : "smooth" });
  }, [events.length, pinned, reduce]);

  return (
    <div className="overflow-hidden rounded-lg border border-abyss-3 bg-[#070a11]">
      <div className="flex items-center justify-between border-b border-abyss-3 px-4 py-2">
        <span className="font-mono text-xs text-mist">langgraph · scan-and-plan</span>
        <span className="flex items-center gap-1.5 font-mono text-xs text-mist">
          {complete ? (
            <>
              <CheckCircle2 className="size-3.5 text-seaglass" /> stream closed
            </>
          ) : (
            <>
              <CircleDot className="size-3.5 animate-pulse text-lattice" /> streaming
            </>
          )}
        </span>
      </div>
      <div
        ref={scroller}
        onScroll={(e) => {
          const el = e.currentTarget;
          setPinned(el.scrollHeight - el.scrollTop - el.clientHeight < 40);
        }}
        className="qp-scroll h-[460px] overflow-y-auto px-2 py-2 font-mono text-[13px]"
        role="log"
        aria-live="polite"
      >
        {events.length === 0 && (
          <div className="flex h-full items-center justify-center text-mist">
            <span className="animate-pulse">
              {complete ? "No trace recorded for this scan." : quietFor >= 2 ? `${stage} working · ${quietFor}s` : "Connecting to agent stream…"}
            </span>
          </div>
        )}
        {events.map((e, i) => {
          const st = EVENT_STYLE[e.event_type] ?? EVENT_STYLE.observation;
          const v = verdictOf(e);
          const tone = v ? (v.kind === "dismissed" ? "text-seaglass" : "text-breach") : st.tone;
          const isStage = e.event_type === "stage";
          return (
            <motion.div
              key={e.id ?? i}
              initial={reduce ? false : { opacity: 0, y: 4 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25, ease: "easeOut" }}
              className={`grid grid-cols-[auto_auto_minmax(0,1fr)] items-start gap-x-3 rounded px-2 py-1 ${
                isStage ? "mt-2 bg-lattice/5" : ""
              }`}
            >
              <span className="hidden text-mist/50 sm:inline">{fmtTime(e.created_at)}</span>
              <span className={`flex w-[68px] items-center gap-1.5 ${tone}`}>
                <st.Icon className="size-3.5 shrink-0" />
                {st.label}
              </span>
              <span
                className={`break-words ${
                  isStage ? "font-medium text-vellum" : e.event_type === "thought" ? "italic text-vellum/80" : "text-vellum/90"
                }`}
              >
                {e.event_type === "tool_call" && e.tool_name && !e.message.startsWith(e.tool_name) && (
                  <span className="text-lattice">{e.tool_name} · </span>
                )}
                {v && e.message.includes(" — ") ? (
                  <>
                    <span className={tone}>{e.message.slice(0, e.message.indexOf(" — "))}</span>
                    <span className="block truncate text-mist">{e.message.slice(e.message.indexOf(" — ") + 3)}</span>
                  </>
                ) : (
                  e.message
                )}
              </span>
            </motion.div>
          );
        })}
        {!complete && events.length > 0 && (
          <div className="flex items-center gap-2 px-2 py-1 text-lattice">
            <span className="animate-pulse">▍</span>
            {quietFor >= 3 && (
              <span className="text-mist">
                {stage} working · {quietFor}s
              </span>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
