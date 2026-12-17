// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { api, USE_MOCK } from "@/lib/api";
import { getLlmSettings } from "@/lib/llm-providers";
import { fmtRelative, fmtUsd, repoSlug, scoreColor, severityTone, STATUS_LABEL } from "@/lib/format";
import { useOrgFindings } from "./useOrgFindings";
import { ReadinessTrend } from "./ReadinessTrend";
import { FirstScan } from "./FirstScan";
import { WorkspacePlan } from "./WorkspacePlan";
import { StatusDot } from "./AppHeader";

const panel = "min-w-0 rounded-xl border border-abyss-3 bg-abyss-2/50 p-5";
export function Overview() {
  const router = useRouter();
  const portfolio = useQuery({ queryKey: ["portfolio"], queryFn: () => api.getPortfolio(), staleTime: 0 });
  const scans = useQuery({ queryKey: ["scans"], queryFn: api.listScans, staleTime: 0 });
  const ai = useQuery({
    queryKey: ["llm-settings"],
    queryFn: ({ signal }) => getLlmSettings(signal),
    enabled: !USE_MOCK,
  });
  const open = useOrgFindings("status=open&limit=5");
  const p = portfolio.data;
  const org = useQuery({ queryKey: ["current-org"], queryFn: () => api.getCurrentOrg() });
  const limits = org.data?.limits ?? p?.plan_limits;
  const budget = ai.data ? ai.data.in_use.budget_usd : p?.monthly_llm_budget_usd;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">Overview</h1>
          <p className="mt-2 text-sm text-mist">
            {p?.organization?.name} {p?.organization && "· " + p.organization.plan + " plan"}
            {org.data?.actor && " · " + org.data.actor.role + " (" + org.data.actor.auth_method + ")"}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <WorkspacePlan />
          <Link className="rounded-lg bg-lattice px-4 py-2 text-sm font-medium text-abyss" href="/app/repos">
            Manage repositories
          </Link>
        </div>
      </div>
      {portfolio.isError && <p role="alert">Could not load workspace totals.</p>}
      {scans.data && !scans.data.some((s) => s.status !== "error") && <FirstScan />}
      {p && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <section className={panel}>
              <h2 className="text-sm text-mist">Readiness</h2>
              <p className={"my-2 font-mono text-3xl " + scoreColor(p.aggregate_readiness_score)}>
                {p.scanned_repos ? p.aggregate_readiness_score.toFixed(1) : "—"}
                <small className="text-sm text-mist"> / 100</small>
              </p>
              <p className="text-xs text-mist">
                {p.scanned_repos} {p.scanned_repos === 1 ? "repository" : "repositories"} scanned
              </p>
            </section>
            <Link href="/app/findings" className={panel}>
              <h2 className="text-sm text-mist">Open findings</h2>
              <p className="my-2 font-mono text-3xl text-brass">{open.data?.total ?? "—"}</p>
              <p className="text-xs text-mist">
                {open.data &&
                  [1, 2, 3].map((w) => "W" + w + " · " + (open.data.facets.wave[w] ?? 0)).join("   /   ")}
              </p>
            </Link>
            <Link className={panel} href="/app/repos">
              <h2 className="text-sm text-mist">Repository quota</h2>
              <p className="my-2 font-mono text-3xl">
                {p.total_repos}
                <small className="text-sm text-mist"> / {limits?.max_repos ?? "—"}</small>
              </p>
              <p className="text-xs text-mist">
                {limits?.private_repos ? "Public and private" : "Public only"} · {p.total_scans}{" "}
                {p.total_scans === 1 ? "scan" : "scans"}
              </p>
            </Link>
            <section className={panel}>
              <h2 className="text-sm text-mist">AI spend this month</h2>
              <p className="my-2 font-mono text-2xl">
                {fmtUsd(ai.data?.budget.spent_this_month_usd ?? p.monthly_llm_spend_usd)}
              </p>
              <p className="text-xs text-mist">
                {ai.data?.in_use.source === "none"
                  ? "AI inactive"
                  : budget
                    ? "Monthly cap · $" + budget
                    : "No monthly cap"}
              </p>
            </section>
          </div>
          <div className="grid gap-4 xl:grid-cols-[3fr_2fr]">
            <section className={panel}>
              <h2 className="font-semibold">Readiness trend</h2>
              <p className="mb-3 text-xs text-mist">Select a point to inspect a completed scan.</p>
              <ReadinessTrend points={p.trend} onSelect={(id) => router.push("/scan/" + encodeURIComponent(id))} />
            </section>
            <section className={panel}>
              <div className="mb-3 flex justify-between">
                <h2 className="font-semibold">Highest risk</h2>
                <Link href="/app/findings" className="text-sm text-lattice">
                  All findings →
                </Link>
              </div>
              {open.isError
                ? "Findings unavailable"
                : open.data?.total === 0
                  ? "No open findings"
                  : open.data?.items.map((f) => (
                      <Link
                        className="flex items-center gap-3 border-t border-abyss-3 py-2 text-sm hover:text-lattice"
                        key={f.id}
                        href={
                          "/app/findings?" +
                          new URLSearchParams({ repo: f.repo_key, algorithm: f.algorithm, status: "open" })
                        }
                      >
                        <span className={"font-mono " + severityTone[f.severity]}>{f.risk_score.toFixed(1)}</span>
                        <span className="truncate">{f.algorithm}</span>
                        <span className="ml-auto truncate text-xs text-mist">{f.repo_name}</span>
                      </Link>
                    ))}
            </section>
          </div>
          <div className="flex flex-wrap gap-5 text-sm text-lattice">
            <Link href="/app/findings?status=suppressed">{p.active_suppressions} active suppressions</Link>
            <Link href="/tls">{p.monitored_tls_endpoints} monitored TLS endpoints</Link>
          </div>
        </>
      )}
      <section className={panel}>
        <h2 className="mb-3 font-semibold">Recent scans</h2>
        {scans.isError
          ? "Scan history unavailable"
          : scans.data?.length === 0
            ? "No scans yet"
            : scans.data?.slice(0, 5).map((s) => (
                <Link
                  key={s.id}
                  href={"/scan/" + encodeURIComponent(s.id)}
                  className="flex items-center gap-3 border-t border-abyss-3 py-3 text-sm hover:text-lattice"
                >
                  <StatusDot status={s.status} />
                  <span className="truncate">{repoSlug(s.repo_url)}</span>
                  <span className="ml-auto text-xs text-mist">{STATUS_LABEL[s.status]}</span>
                  <time className="shrink-0 text-xs text-mist" dateTime={s.created_at}>
                    {fmtRelative(s.created_at)}
                  </time>
                </Link>
              ))}
      </section>
    </div>
  );
}
