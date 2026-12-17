// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Dialog } from "radix-ui";
import { ArrowUpRight, Loader2, Lock, Plus, Search, Trash2, X } from "lucide-react";
import { toast } from "sonner";
import { ApiError, api } from "@/lib/api";
import { fmtRelative, repoSlug, scoreColor } from "@/lib/format";
import { toastError } from "@/app/providers";
import type { ComplianceProfile } from "@/types";
import { useRefreshWorkspace } from "./useRefreshWorkspace";
import { useOrgFindings } from "./useOrgFindings";
export function Repositories() {
  const { manage, run } = useWorkspaceAccess();
  const invalidateAll = useRefreshWorkspace();
  const open = useOrgFindings("status=open&limit=1");
  const router = useRouter();
  const [repoModalOpen, setRepoModalOpen] = useState(false);
  // Onboard Repo form
  const [repoUrl, setRepoUrl] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [isPrivate, setIsPrivate] = useState(false);
  const [profile, setProfile] = useState<ComplianceProfile>("NIST_PQC");
  const [shelfLife, setShelfLife] = useState(10);
  const [repoSearch, setRepoSearch] = useState("");
  const portfolioQ = useQuery({
    queryKey: ["portfolio"],
    queryFn: () => api.getPortfolio(),
  });
  const reposQ = useQuery({
    queryKey: ["repos"],
    queryFn: () => api.listRepos(),
  });
  const onboardMut = useMutation({
    mutationFn: () =>
      api.onboardRepo({
        repo_url: repoUrl.trim(),
        default_branch: defaultBranch.trim() || "main",
        is_private: isPrivate,
        compliance_profile: profile,
        data_shelf_life_years: shelfLife,
      }),
    onSuccess: (repo) => {
      toast.success(`Onboarded ${repo.full_name}`);
      setRepoUrl("");
      setIsPrivate(false);
      setRepoModalOpen(false);
      invalidateAll();
    },
    onError: toastError,
  });

  const deleteRepoMut = useMutation({
    mutationFn: (id: string) => api.deleteRepo(id),
    onSuccess: () => {
      toast.success("Repository removed from workspace");
      invalidateAll();
    },
    onError: toastError,
  });

  const scanRepoMut = useMutation({
    mutationFn: (body: {
      repo_url: string;
      compliance_profile: ComplianceProfile;
      data_shelf_life_years: number;
    }) => api.createScan(body),
    onSuccess: (res) => {
      toast.success("Scan queued");
      router.push(`/scan/${encodeURIComponent(res.scan_id)}`);
    },
    onError: toastError,
  });
  const trackQuickRepoMut = useMutation({
    mutationFn: (body: { repo_url: string; compliance_profile: string }) =>
      api.onboardRepo({ repo_url: body.repo_url, compliance_profile: body.compliance_profile }),
    onSuccess: (repo) => {
      toast.success(`Added ${repo.full_name} to portfolio`);
      invalidateAll();
    },
    onError: toastError,
  });

  const p = portfolioQ.data;
  const leaderboardByUrl = new Map((p?.leaderboard ?? []).map((l) => [l.repo_url, l]));
  const byScan = new Map((p?.leaderboard ?? []).map((l) => [l.latest_scan_id, l]));
  const byId = new Map(open.data?.repositories.filter((r) => r.repo_id).map((r) => [r.repo_id, r]));
  const onboardedUrlSet = new Set((reposQ.data ?? []).map((r) => r.repo_url));
  const untrackedLeaderboard = (p?.leaderboard ?? []).filter((l) => !onboardedUrlSet.has(l.repo_url));
  const filteredRepos = (reposQ.data ?? []).filter((r) => {
    const q = repoSearch.trim().toLowerCase();
    if (!q) return true;
    return r.full_name.toLowerCase().includes(q) || r.compliance_profile.toLowerCase().includes(q);
  });
  const onboardQuotaBlocked =
    onboardMut.error instanceof ApiError &&
    (onboardMut.error.code === "QUOTA_EXCEEDED" || onboardMut.error.code === "PRIVATE_REPOS_PLAN_REQUIRED");

  return (
    <>
      <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-3xl font-semibold tracking-tight">Repositories</h1>
          <p className="mt-2 text-sm text-mist">Track repositories and compare their latest completed scans.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {manage && (
            <button
              type="button"
              onClick={() => setRepoModalOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-seaglass/40 bg-seaglass/15 px-3.5 py-2 text-sm font-medium text-seaglass transition-colors hover:bg-seaglass/25"
            >
              <Plus className="size-4" />
              Add repository
            </button>
          )}
          {run && (
            <Link
              href="/#launch"
              className="inline-flex items-center gap-1.5 rounded-md bg-lattice px-3.5 py-2 text-sm font-medium text-abyss transition-opacity hover:opacity-90"
            >
              Quick Scan
              <ArrowUpRight className="size-4" />
            </Link>
          )}
        </div>
      </div>
      {open.isError && <p role="alert">Open finding counts are unavailable.</p>}
      {reposQ.isError || portfolioQ.isError ? (
        <p role="alert">Could not load repository data.</p>
      ) : reposQ.isPending || portfolioQ.isPending ? (
        <p role="status">Loading repositories…</p>
      ) : (
        <section className="space-y-4">
          {(reposQ.data?.length ?? 0) > 0 && (
            <div className="relative max-w-sm">
              <Search className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-mist" />
              <input
                type="text"
                aria-label="Search repositories"
                value={repoSearch}
                onChange={(e) => setRepoSearch(e.target.value)}
                placeholder="Filter repositories or profiles..."
                className="w-full rounded-md border border-abyss-3 bg-abyss-2/70 py-1.5 pl-8 pr-3 text-sm text-vellum outline-none focus:border-lattice"
              />
            </div>
          )}

          <div className="overflow-x-auto rounded-xl border border-abyss-3 bg-abyss-2/40">
            <table className="w-full min-w-[720px] border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-abyss-3 text-xs uppercase tracking-wider text-mist">
                  <th className="px-4 py-3 font-medium">Repository</th>
                  <th className="px-4 py-3 font-medium">Profile</th>
                  <th className="px-4 py-3 font-medium">Readiness</th>
                  <th className="px-4 py-3 font-medium">PR</th>
                  <th className="px-4 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-abyss-3/70">
                {filteredRepos.map((repo) => {
                  const linked = byId.get(repo.id);
                  const lb = (linked && byScan.get(linked.scan_id)) ?? leaderboardByUrl.get(repo.repo_url);
                  const eff = lb?.effective_score;
                  const latest =
                    linked ??
                    open.data?.repositories.find(
                      (r) => r.scan_id === lb?.latest_scan_id || r.repo_url === repo.repo_url,
                    );
                  return (
                    <tr key={repo.id} className="hover:bg-abyss-3/30">
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-medium text-vellum">{repo.full_name}</span>
                          {repo.is_private && (
                            <span className="inline-flex items-center gap-1 rounded border border-brass/40 bg-brass/10 px-1.5 py-0.5 text-[11px] text-brass">
                              <Lock className="size-2.5" /> Private
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-mist">
                          branch {repo.default_branch} · shelf life {repo.data_shelf_life_years}y
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-xs text-vellum/80">{repo.compliance_profile}</td>
                      <td className="px-4 py-3 font-mono tabular-nums">
                        {eff != null ? (
                          <Link
                            href={`/scan/${encodeURIComponent(lb!.latest_scan_id)}`}
                            className={`underline-offset-2 hover:underline ${scoreColor(eff)}`}
                          >
                            {eff.toFixed(1)} / 100
                          </Link>
                        ) : (
                          <span className="text-xs text-mist">Not scanned yet</span>
                        )}
                        {latest && (
                          <Link
                            className="block text-xs text-lattice hover:underline"
                            href={"/app/findings?status=open&repo=" + encodeURIComponent(latest.key)}
                          >
                            {open.data?.facets.repo[latest.key] ?? 0} open · {fmtRelative(latest.scanned_at)}
                          </Link>
                        )}
                      </td>
                      <td className="px-4 py-3 text-xs">
                        {lb?.pr_url ? (
                          <a
                            href={lb.pr_url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-seaglass hover:underline"
                          >
                            Open PR <ArrowUpRight className="size-3" />
                          </a>
                        ) : (
                          <span className="text-mist">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            disabled={!run || scanRepoMut.isPending}
                            onClick={() =>
                              scanRepoMut.mutate({
                                repo_url: repo.repo_url,
                                compliance_profile: repo.compliance_profile,
                                data_shelf_life_years: repo.data_shelf_life_years,
                              })
                            }
                            className="rounded border border-lattice/40 bg-lattice/10 px-2.5 py-1 text-xs text-lattice hover:bg-lattice/20"
                          >
                            Run Scan
                          </button>
                          <button
                            type="button"
                            disabled={!manage || deleteRepoMut.isPending}
                            onClick={() => {
                              if (window.confirm("Remove " + repo.full_name + " from this workspace?"))
                                deleteRepoMut.mutate(repo.id);
                            }}
                            className="rounded border border-abyss-3 p-1.5 text-mist hover:border-breach/50 hover:text-breach"
                            title="Remove repository"
                          >
                            <Trash2 className="size-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {filteredRepos.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-4 py-8 text-center text-sm text-mist">
                      {(reposQ.data?.length ?? 0) === 0 ? (
                        <>
                          No repositories onboarded yet.{" "}
                          {manage
                            ? "Select Add repository to get started."
                            : "Ask an administrator to add a repository."}
                        </>
                      ) : (
                        "No onboarded repositories match your filter."
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {untrackedLeaderboard.length > 0 && (
            <div className="rounded-xl border border-abyss-3 bg-abyss-2/30 p-4">
              <div className="mb-2.5 flex items-center justify-between">
                <h3 className="text-xs font-medium uppercase tracking-wider text-mist">
                  Scanned Repositories Not Yet Tracked ({untrackedLeaderboard.length})
                </h3>
              </div>
              <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
                {untrackedLeaderboard.map((lb) => (
                  <div
                    key={lb.repo_url}
                    className="flex items-center justify-between gap-2 rounded-lg border border-abyss-3 bg-abyss px-3 py-2.5 text-xs"
                  >
                    <div className="min-w-0">
                      <Link
                        href={`/scan/${encodeURIComponent(lb.latest_scan_id)}`}
                        className="block truncate font-mono text-vellum hover:text-lattice"
                      >
                        {repoSlug(lb.repo_url)}
                      </Link>
                      <span className={`font-mono ${scoreColor(lb.effective_score ?? 0)}`}>
                        {(lb.effective_score ?? 0).toFixed(1)}/100
                      </span>
                      <span className="ml-2 text-mist">{lb.compliance_profile}</span>
                    </div>
                    <button
                      type="button"
                      disabled={!manage || trackQuickRepoMut.isPending}
                      onClick={() =>
                        trackQuickRepoMut.mutate({
                          repo_url: lb.repo_url,
                          compliance_profile: lb.compliance_profile,
                        })
                      }
                      className="shrink-0 rounded border border-seaglass/40 bg-seaglass/10 px-2.5 py-1 text-seaglass hover:bg-seaglass/20"
                    >
                      + Track
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}{" "}
      <Dialog.Root open={repoModalOpen} onOpenChange={setRepoModalOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px]" />
          <Dialog.Content
            className="fixed left-1/2 top-1/2 z-50 max-h-[90dvh] overflow-y-auto w-[94vw] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border border-abyss-3 bg-abyss p-6 shadow-2xl outline-none"
            aria-describedby={undefined}
          >
            <div className="flex items-center justify-between border-b border-abyss-3 pb-3">
              <Dialog.Title className="font-display text-lg font-semibold text-vellum">
                Add GitHub repository
              </Dialog.Title>
              <Dialog.Close
                aria-label="Close"
                className="rounded p-1 text-mist hover:bg-abyss-3 hover:text-vellum"
              >
                <X className="size-4" />
              </Dialog.Close>
            </div>
            <form
              className="mt-4 space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                onboardMut.mutate();
              }}
            >
              <div>
                <label className="mb-1 block text-xs text-mist" htmlFor="repo-url">
                  GitHub Repository URL
                </label>
                <input
                  type="url"
                  required
                  id="repo-url"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder="https://github.com/OWASP/PyGoat"
                  className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label className="mb-1 block text-xs text-mist" htmlFor="repo-branch">
                    Default Branch
                  </label>
                  <input
                    type="text"
                    id="repo-branch"
                    value={defaultBranch}
                    onChange={(e) => setDefaultBranch(e.target.value)}
                    className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 font-mono text-sm text-vellum outline-none focus:border-lattice"
                  />
                </div>
                <div>
                  <label className="mb-1 block text-xs text-mist" htmlFor="repo-profile">
                    Compliance Profile
                  </label>
                  <select
                    id="repo-profile"
                    value={profile}
                    onChange={(e) => setProfile(e.target.value as ComplianceProfile)}
                    className="w-full rounded-md border border-abyss-3 bg-abyss-2 px-3 py-2 text-sm text-vellum outline-none focus:border-lattice"
                  >
                    <option value="NIST_PQC">NIST PQC (2035)</option>
                    <option value="CNSA_2_0">NSA CNSA 2.0 (2030)</option>
                    <option value="EU_PQC">EU PQC Roadmap (2032)</option>
                  </select>
                </div>
              </div>
              <div className="flex items-center justify-between gap-4">
                <label className="flex items-center gap-2 text-sm text-vellum/90">
                  <input
                    type="checkbox"
                    checked={isPrivate}
                    onChange={(e) => setIsPrivate(e.target.checked)}
                    className="accent-lattice"
                  />
                  Private repository (Pro+ plans)
                </label>
                <div className="flex items-center gap-2 text-xs text-mist">
                  <span>Shelf life:</span>
                  <input
                    type="number"
                    min={1}
                    max={50}
                    aria-label="Data shelf life in years"
                    value={shelfLife}
                    onChange={(e) => setShelfLife(Number(e.target.value) || 10)}
                    className="w-16 rounded border border-abyss-3 bg-abyss-2 px-2 py-1 font-mono text-vellum"
                  />
                  <span>yrs</span>
                </div>
              </div>
              {onboardQuotaBlocked && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-brass/40 bg-brass/10 px-3 py-2 text-xs text-brass">
                  <span>
                    {onboardMut.error instanceof ApiError ? onboardMut.error.detail : "Plan quota reached"}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      onboardMut.reset();
                      setRepoModalOpen(false);
                      router.push("/app");
                    }}
                    className="rounded border border-brass/50 px-2.5 py-1 font-medium hover:bg-brass/20"
                  >
                    View workspace plan →
                  </button>
                </div>
              )}
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setRepoModalOpen(false)}
                  className="rounded-md border border-abyss-3 px-3.5 py-2 text-sm text-mist hover:text-vellum"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={onboardMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-md bg-seaglass px-4 py-2 text-sm font-medium text-abyss disabled:opacity-50"
                >
                  {onboardMut.isPending && <Loader2 className="size-4 animate-spin" />}
                  Add repository
                </button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}
