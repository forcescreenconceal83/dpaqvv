// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useIsMutating, useMutation, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, GitPullRequest, Loader2 } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { groupChanges, recordPullRequest, savedChangeId, tier2Error, tierLabel } from "@/lib/tier2";
import type { FindingsPage } from "@/lib/findings";
import type { Finding, ScanDetail } from "@/types";
import { StageNote } from "./StageNote";
import { useWorkspaceAccess } from "./useWorkspaceAccess";

function PullRequest({
  scan,
  change,
  url,
  readOnly,
}: {
  scan: string;
  change: string;
  url?: string;
  readOnly: boolean;
}) {
  const qc = useQueryClient();
  const { run } = useWorkspaceAccess();
  const key = ["tier2-pr", scan, change];
  const pending = useIsMutating({ mutationKey: key }) > 0;
  const fixing = useIsMutating({ mutationKey: ["fix", scan] }) > 0;
  const pr = useMutation({
    mutationKey: key,
    mutationFn: async () => {
      const result = await api.openTier2Pr(scan, change);
      if (!result.pr_url)
        throw new Error("The server returned no pull request link. Refresh the scan to check its status.");
      return result;
    },
    onSuccess: async ({ pr_url }) => {
      await Promise.all([
        qc.cancelQueries({ queryKey: ["scan", scan] }),
        qc.cancelQueries({
          queryKey: ["org-findings"],
          predicate: ({ state }) =>
            !!(state.data as FindingsPage | undefined)?.items.some(
              (f) => f.scan_id === scan && f.verification_json.change_id === change,
            ),
        }),
      ]);
      qc.setQueryData<ScanDetail>(
        ["scan", scan],
        (old) => old && { ...old, findings: recordPullRequest(old.findings, scan, change, pr_url) },
      );
      qc.setQueriesData<FindingsPage>(
        { queryKey: ["org-findings"] },
        (old) => old && { ...old, items: recordPullRequest(old.items, scan, change, pr_url) },
      );
    },
  });
  const href = url || pr.data?.pr_url;
  if (href)
    return /^https:\/\//i.test(href) ? (
      <a
        href={href}
        target="_blank"
        rel="noreferrer"
        className="inline-flex items-center gap-2 text-sm text-lattice hover:underline"
      >
        View Tier 2 pull request <ExternalLink size={14} />
      </a>
    ) : (
      <span className="text-sm text-brass">Pull request link unavailable</span>
    );
  if (readOnly || !run) return null;
  return (
    <div>
      <button
        type="button"
        disabled={pending || fixing}
        onClick={() => pr.mutate()}
        className="inline-flex items-center gap-2 rounded-lg bg-seaglass px-3 py-2 text-sm font-medium text-abyss disabled:opacity-50"
      >
        {pending ? <Loader2 size={16} className="animate-spin" /> : <GitPullRequest size={16} />}
        {pending ? "Opening pull request…" : "Open Tier 2 pull request"}
      </button>
      {pr.error && (
        <p role="alert" className="mt-2 break-words text-sm text-brass">
          {pr.error instanceof ApiError ? tier2Error(pr.error.code, pr.error.detail) : pr.error.message}
        </p>
      )}
    </div>
  );
}

export function Tier2Change({
  findings,
  readOnly = false,
  onInspect,
}: {
  findings: Finding[];
  readOnly?: boolean;
  onInspect?: (f: Finding) => void;
}) {
  const f = findings[0];
  const id = savedChangeId(f);
  if (!id) return null;
  const v = f.verification_json;
  const url = findings.find((row) => row.verification_json.pr_url)?.verification_json.pr_url;
  const config = f.tier2_class === "config";
  const sandbox = v.sandbox_status ?? v.sandbox;
  return (
    <article
      aria-label={tierLabel(f)}
      className="space-y-3 rounded-xl border border-seaglass/25 bg-seaglass/[0.04] p-4 text-sm"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="break-all font-medium">{config ? f.file_path : v.protocol || id}</h4>
        <span className="text-xs text-seaglass">{tierLabel(f)} · Verified</span>
      </div>
      <StageNote kind={config ? "tier2a" : "tier2b"} />
      {v.summary && <p className="whitespace-pre-wrap break-words">{v.summary}</p>}
      <p className="leading-relaxed">
        {config ? (
          "Adds X25519MLKEM768 ahead of the existing groups so older clients can still connect."
        ) : (
          <>
            Accepts old and new signatures. New signing stays off until you enable{" "}
            <code className="break-all text-lattice">{v.switch?.name || "the signing switch"}</code>.
          </>
        )}
      </p>
      {!config && v.switch?.how_to_enable && (
        <details>
          <summary className="cursor-pointer text-lattice">How to enable after review</summary>
          <p className="mt-1 break-words">{v.switch.how_to_enable}</p>
        </details>
      )}
      <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-mist">
        {v.attempts != null && (
          <span>
            {v.attempts} {v.attempts === 1 ? "attempt" : "attempts"}
          </span>
        )}
        <span title={v.sandbox_reason}>Sandbox · {sandbox ?? "not run"}</span>
        {onInspect && (
          <span>
            {findings.length} {findings.length === 1 ? "finding" : "findings"}
          </span>
        )}
      </div>
      {!!v.changed_files?.length && (
        <ul className="space-y-1 break-all font-mono text-xs text-mist">
          {v.changed_files.map((file) => (
            <li key={file}>{file}</li>
          ))}
        </ul>
      )}
      <div className="flex flex-wrap items-center gap-4">
        {onInspect && (
          <button className="text-lattice hover:underline" onClick={() => onInspect(f)}>
            Inspect change
          </button>
        )}
        <PullRequest key={f.scan_id + id} scan={f.scan_id} change={id} url={url} readOnly={readOnly} />
      </div>
    </article>
  );
}

export function Tier2Changes({
  findings,
  onInspect,
  fixing,
}: {
  findings: Finding[];
  onInspect: (f: Finding) => void;
  fixing: boolean;
}) {
  const groups = groupChanges(findings);
  if (!groups.size) return null;
  return (
    <section aria-label="Verified Tier 2 changes" className="space-y-3">
      <h3 className="font-semibold">Verified Tier 2 changes</h3>
      <p className="text-sm text-mist">
        Each change is saved separately for review. Opening a pull request leaves the Tier 1 patches untouched.
      </p>
      {Array.from(groups, ([key, rows]) => (
        <Tier2Change key={key} findings={rows} onInspect={onInspect} readOnly={fixing} />
      ))}
    </section>
  );
}
