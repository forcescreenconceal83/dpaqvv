// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, GitPullRequest } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import {
  byRepository,
  canOpenTier2,
  changeNote,
  getFixes,
  KIND_LABELS,
  STATUS_LABELS,
  type FixItem,
  type FixStatus,
} from "@/lib/fixes";
import { ApiError } from "@/lib/http";
import { StageNote } from "./StageNote";
import { useWorkspaceAccess } from "./useWorkspaceAccess";

const queryKey = ["org-fixes"];
const tone: Record<FixStatus, string> = {
  ready: "border-brass/50 bg-brass/10 text-brass",
  pr_open: "border-seaglass/50 bg-seaglass/10 text-seaglass",
  blocked: "border-abyss-3 bg-abyss-3/40 text-mist",
  done: "border-abyss-3 bg-abyss-3/40 text-mist",
};

function FixCard({ item }: { item: FixItem }) {
  const client = useQueryClient();
  const { run } = useWorkspaceAccess();
  const open = useMutation({
    mutationFn: () => api.openTier2Pr(item.scan_id, item.change_id),
    onSuccess: (res) => {
      toast.success("Tier 2 pull request opened");
      if (res.pr_url) window.open(res.pr_url, "_blank", "noopener");
    },
    onError: (err) => toast.error(err instanceof ApiError ? err.detail : "Couldn’t open the pull request"),
    onSettled: () => client.invalidateQueries({ queryKey }),
  });
  const note = changeNote(item);
  return (
    <li className="rounded-lg border border-abyss-3 bg-abyss-2/60 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-lattice/40 px-1.5 py-0.5 font-mono text-[11px] text-lattice">
              {KIND_LABELS[item.kind]}
            </span>
            <span className="break-words font-medium">{item.title}</span>
          </p>
          {item.summary && <p className="mt-1.5 text-sm text-vellum/85">{item.summary}</p>}
          {item.detail && <p className="mt-1.5 text-sm text-mist">{item.detail}</p>}
          {note && <p className="mt-1.5 text-xs text-mist">{note}</p>}
          {(item.kind === "tier2a" || item.kind === "tier2b") && (
            <div className="mt-1.5"><StageNote kind={item.kind} /></div>
          )}
          {item.files.length > 0 && (
            <p className="mt-2 break-all font-mono text-xs text-mist">
              {item.files.slice(0, 6).join(" · ")}
              {item.files.length > 6 ? ` · +${item.files.length - 6} more` : ""}
            </p>
          )}
        </div>
        <div className="flex shrink-0 flex-col items-end gap-2">
          <span className={`rounded-full border px-2.5 py-0.5 text-xs ${tone[item.status]}`}>{STATUS_LABELS[item.status]}</span>
          {item.pr_url && (
            <a href={item.pr_url} target="_blank" rel="noopener noreferrer"
              className="inline-flex items-center gap-1 text-sm text-lattice hover:underline">
              View pull request <ExternalLink size={14} />
            </a>
          )}
          {canOpenTier2(item) && run && (
            <button type="button" disabled={open.isPending} onClick={() => open.mutate()}
              className="inline-flex items-center gap-1.5 rounded-md bg-seaglass px-3 py-1.5 text-sm font-medium text-abyss disabled:opacity-50">
              <GitPullRequest size={15} /> {open.isPending ? "Opening…" : "Open Tier 2 pull request"}
            </button>
          )}
          <Link href={`/scan/${encodeURIComponent(item.scan_id)}`} className="text-xs text-mist hover:text-vellum">
            View scan
          </Link>
        </div>
      </div>
    </li>
  );
}

export function Fixes() {
  const fixes = useQuery({ queryKey, queryFn: ({ signal }) => getFixes(signal), staleTime: 0 });
  return (
    <section className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
      <h1 className="font-display text-2xl font-semibold">Fixes &amp; pull requests</h1>
      <p className="mt-1 text-sm text-mist">
        Every fix from each repository’s latest scan: verified changes waiting for their pull request first, then open
        pull requests, then what wasn’t applied and why.
      </p>
      {fixes.isPending ? <p role="status" className="mt-8 text-sm text-mist">Loading…</p> :
        fixes.isError ? (
          <p role="alert" className="mt-8 text-sm text-breach">
            Couldn’t load fixes. <button className="underline" onClick={() => void fixes.refetch()}>Try again</button>
          </p>
        ) : fixes.data.items.length === 0 ? (
          <p className="mt-8 text-sm text-mist">
            No fixes yet. Run a fix from a scan’s report, or start with <Link href="/app/repos" className="text-lattice hover:underline">Repositories</Link>.
          </p>
        ) : (
          <>
            <ul aria-label="Fix counts" className="mt-6 flex flex-wrap gap-2 text-sm">
              {(Object.keys(STATUS_LABELS) as FixStatus[]).map((s) => (
                <li key={s} className={`rounded-full border px-3 py-1 ${tone[s]}`}>
                  {STATUS_LABELS[s]}: {fixes.data.counts[s] ?? 0}
                </li>
              ))}
            </ul>
            {byRepository(fixes.data.items).map((group) => (
              <div key={group.repo} className="mt-8">
                <h2 className="text-lg font-medium">
                  <a href={group.url} target="_blank" rel="noopener noreferrer" className="hover:underline">{group.repo}</a>
                </h2>
                <ul className="mt-3 space-y-3">
                  {group.items.map((item) => <FixCard key={`${item.scan_id}:${item.kind}:${item.change_id || item.title}`} item={item} />)}
                </ul>
              </div>
            ))}
          </>
        )}
    </section>
  );
}
