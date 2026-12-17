"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Tabs } from "radix-ui";
import { Loader2, SearchX, TriangleAlert, WifiOff } from "lucide-react";
import { api, ApiError, subscribeTrace } from "@/lib/api";
import type { Finding, TraceEvent } from "@/types";
import { AppHeader } from "./AppHeader";
import { TracePanel } from "./TracePanel";
import { ReadinessPanel } from "./ReadinessPanel";
import { DependenciesPanel } from "./DependenciesPanel";
import { AdvisorPanel } from "./AdvisorPanel";
import { ComparePanel } from "./ComparePanel";

type Tab = "trace" | "report" | "dependencies" | "advisor" | "compare";

export function ScanView() {
  const { id } = useParams<{ id: string }>();
  // Keyed so all per-scan state resets when navigating between scans.
  return <ScanViewInner key={id} id={id} />;
}

function ScanViewInner({ id }: { id: string }) {
  const qc = useQueryClient();

  const scan = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api.getScan(id),
    refetchInterval: (q) => {
      const s = q.state.data?.status;
      return s && ["done", "error"].includes(s) ? false : 2000;
    },
    retry: (n, err) => !(err instanceof ApiError && err.status === 404) && n < 2,
  });

  // --- Live trace -----------------------------------------------------------
  const [events, setEvents] = useState<TraceEvent[]>([]);
  const [streamDone, setStreamDone] = useState(false);
  const [streamError, setStreamError] = useState<string | null>(null);
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);

  useEffect(() => {
    const unsub = subscribeTrace(id, {
      onEvent: (e) => {
        setLastEventAt(Date.now());
        setStreamError(null);
        setEvents((prev) => (e.id != null && prev.some((p) => p.id === e.id) ? prev : [...prev, e]));
      },
      onComplete: () => {
        setStreamDone(true);
        qc.invalidateQueries({ queryKey: ["scan", id] });
        qc.invalidateQueries({ queryKey: ["scans"] });
      },
      onError: (err) => setStreamError(err.detail),
    });
    return unsub;
  }, [id, qc]);

  // --- Tabs: history replays open on the report; live scans on the trace ---
  const status = scan.data?.status;
  // "fixing" = Graph 2 running on a finished scan: the report stays available.
  const done = status === "done" || status === "fixing";
  const [choice, setTab] = useState<Tab | null>(null);
  const running = status === "queued" || status === "scanning" || status === "analyzing";

  // Seconds since the last trace event, so quiet stretches read as "working", not "frozen".
  const [now, setNow] = useState(0);
  useEffect(() => {
    if (!running) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [running]);
  const [firstTick, setFirstTick] = useState<number | null>(null);
  if (running && now && firstTick == null) setFirstTick(now);
  const since = lastEventAt ?? firstTick;
  const quietFor = running && since && now ? Math.max(0, Math.round((now - since) / 1000)) : 0;
  // Remember whether we watched this scan run (vs. opening a finished one).
  const [sawRunning, setSawRunning] = useState(false);
  if (running && !sawRunning) setSawRunning(true);
  // After a live run completes, hold on the finished trace briefly, then reveal the report.
  const [revealReport, setRevealReport] = useState(false);
  useEffect(() => {
    if (!(done && sawRunning && streamDone)) return;
    const t = setTimeout(() => setRevealReport(true), 1400);
    return () => clearTimeout(t);
  }, [done, sawRunning, streamDone]);

  const tab: Tab | null =
    choice ?? (!status ? null : done && (!sawRunning || revealReport) ? "report" : "trace");
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  // --- Render ---------------------------------------------------------------
  const err = scan.error;
  const notFound = err instanceof ApiError && err.status === 404;

  return (
    <div className="qp-lattice-ground flex min-h-dvh flex-col">
      <AppHeader repoUrl={scan.data?.repo_url} status={status} scanId={id} />

      <main className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 sm:py-8">
        <h1 className="sr-only">QuantumPatch scan {id}</h1>

        {scan.isPending && (
          <div className="flex h-[60vh] flex-col items-center justify-center gap-3 text-mist">
            <Loader2 className="size-6 animate-spin text-lattice" />
            <span className="text-sm">Loading scan…</span>
          </div>
        )}

        {err && !scan.data && (
          <StateCard
            icon={notFound ? <SearchX className="size-7 text-mist" /> : <TriangleAlert className="size-7 text-breach" />}
            title={notFound ? "Scan not found" : "Couldn’t reach the engine"}
            body={
              notFound
                ? "This scan ID doesn’t exist. It may have been cleared from the local database."
                : err instanceof ApiError
                  ? `${err.detail} (${err.code})`
                  : "Unexpected error."
            }
            action={
              notFound ? undefined : (
                <button onClick={() => scan.refetch()} className="rounded-md border border-abyss-3 px-3.5 py-2 text-sm hover:border-lattice/50">
                  Retry
                </button>
              )
            }
          />
        )}

        {scan.data && (err || scan.failureCount > 0) && (
          <div role="status" className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-brass/30 bg-brass/5 px-4 py-2.5 text-sm text-brass">
            <WifiOff className="size-4 shrink-0" />
            <span>
              Lost connection to the engine. Retrying automatically{running ? "; your scan keeps running on the server" : ""}.
            </span>
            <button onClick={() => scan.refetch()} className="ml-auto rounded border border-brass/40 px-2.5 py-1 text-xs hover:bg-brass/10">
              Retry now
            </button>
          </div>
        )}

        {scan.data && status === "error" && (
          <StateCard
            icon={<TriangleAlert className="size-7 text-breach" />}
            title="This scan failed"
            body={friendlyScanError(scan.data.error_message)}
            detail={scan.data.error_message ?? undefined}
          />
        )}

        {scan.data && status !== "error" && tab && (
          <Tabs.Root value={tab} onValueChange={(v) => setTab(v as Tab)}>
            <Tabs.List
              aria-label="Scan views"
              className="qp-scroll mb-6 flex w-fit max-w-full overflow-x-auto rounded-lg border border-abyss-3 bg-abyss-2/80 p-1"
            >
              <Tabs.Trigger
                value="trace"
                className="whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm text-mist outline-none focus-visible:ring-1 focus-visible:ring-lattice data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
              >
                Agent trace
              </Tabs.Trigger>
              <Tabs.Trigger
                value="report"
                disabled={!done}
                className="inline-flex items-center gap-2 whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm text-mist outline-none focus-visible:ring-1 focus-visible:ring-lattice disabled:cursor-not-allowed disabled:opacity-50 data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
              >
                {!done && <Loader2 className="size-3.5 animate-spin" />}
                Readiness report
              </Tabs.Trigger>
              <Tabs.Trigger
                value="dependencies"
                disabled={!done}
                className="whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm text-mist outline-none focus-visible:ring-1 focus-visible:ring-lattice disabled:cursor-not-allowed disabled:opacity-50 data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
              >
                Dependencies
              </Tabs.Trigger>
              <Tabs.Trigger
                value="advisor"
                disabled={!done}
                className="whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm text-mist outline-none focus-visible:ring-1 focus-visible:ring-lattice disabled:cursor-not-allowed disabled:opacity-50 data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
              >
                PQC Advisor
              </Tabs.Trigger>
              <Tabs.Trigger
                value="compare"
                disabled={!done}
                className="whitespace-nowrap rounded-md px-3.5 py-1.5 text-sm text-mist outline-none focus-visible:ring-1 focus-visible:ring-lattice disabled:cursor-not-allowed disabled:opacity-50 data-[state=active]:bg-abyss-3 data-[state=active]:text-vellum"
              >
                Compare
              </Tabs.Trigger>
            </Tabs.List>

            <Tabs.Content value="trace" className="outline-none">
              {streamError && (
                <div className="mb-4 rounded-md border border-brass/30 bg-brass/5 px-4 py-2.5 text-sm text-brass">
                  {streamError}. Reconnecting; stored events will replay.
                </div>
              )}
              <TracePanel
                events={events}
                complete={streamDone || done}
                failed={events.some((e) => e.event_type === "error" && e.stage !== "github_pr")}
                status={status}
                quietFor={quietFor}
                onViewReport={() => setTab("report")}
              />
            </Tabs.Content>

            <Tabs.Content value="report" className="outline-none">
              {done && (
                <ReadinessPanel
                  scan={scan.data}
                  openFinding={selectedFinding}
                  onOpenFinding={setSelectedFinding}
                />
              )}
            </Tabs.Content>

            <Tabs.Content value="dependencies" className="outline-none">
              {done && <DependenciesPanel scanId={id} />}
            </Tabs.Content>

            <Tabs.Content value="advisor" className="outline-none">
              {done && (
                <AdvisorPanel
                  scan={scan.data}
                  onSelectFinding={(f) => {
                    setSelectedFinding(f);
                    setTab("report");
                  }}
                />
              )}
            </Tabs.Content>

            <Tabs.Content value="compare" className="outline-none">
              {done && <ComparePanel currentScanId={id} />}
            </Tabs.Content>
          </Tabs.Root>
        )}
      </main>
    </div>
  );
}

/** Turn raw engine errors into something a person can act on. */
function friendlyScanError(raw: string | null | undefined) {
  const m = raw ?? "";
  if (/not found|could not read|authentication|permission denied/i.test(m))
    return "That repository doesn’t exist or is private. QuantumPatch scans public GitHub repositories.";
  if (/too large|50 ?mb/i.test(m)) return "That repository is over the 50 MB clone limit.";
  if (/timed? ?out/i.test(m)) return "Cloning took too long. Check the connection and try again.";
  if (/invalid.*url/i.test(m)) return "That doesn’t look like a GitHub repository URL.";
  return m || "The engine reported an error.";
}

function StateCard({
  icon,
  title,
  body,
  detail,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  body: string;
  detail?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="mx-auto mt-16 flex max-w-md flex-col items-center gap-3 rounded-lg border border-abyss-3 bg-abyss-2/80 px-6 py-10 text-center">
      {icon}
      <h2 className="text-lg font-semibold">{title}</h2>
      <p className="text-sm text-mist">{body}</p>
      {detail && detail !== body && (
        <p className="max-w-full break-words rounded bg-abyss px-2.5 py-1.5 font-mono text-[11px] text-mist/80">{detail}</p>
      )}
      <div className="mt-2 flex gap-2">
        {action}
        <Link href="/#launch" className="rounded-md bg-signal px-3.5 py-2 text-sm font-semibold text-[#031019] hover:bg-[#6dd5ff]">
          Start a new scan
        </Link>
      </div>
    </div>
  );
}
