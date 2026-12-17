// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useState, useContext } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMutation } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { PRESET_REPOS } from "@/lib/mockData";
import { normalizeRepoUrl } from "@/components/landing/Launcher";
import { CurrentSession } from "@/components/auth/SessionGate";
import { toastError } from "@/app/providers";
import { ArrowRight, FolderGit2 } from "lucide-react";

export function FirstScan() {
  const [url, setUrl] = useState("");
  const [review, setReview] = useState(false);
  const repo = normalizeRepoUrl(url);
  const router = useRouter();
  const role = useContext(CurrentSession)?.active_org?.role;
  const scan = useMutation({
    mutationFn: (repo_url: string) => api.createScan({ repo_url }),
    onSuccess: (res) => router.push("/scan/" + encodeURIComponent(res.scan_id)),
    onError: toastError,
  });
  if (role === "viewer")
    return (
      <p>
        Ask a developer to run your first scan or{" "}
        <Link href="/demo" className="text-lattice">
          explore the demo
        </Link>
        .
      </p>
    );
  return (
    <section className="rounded-xl border border-lattice/25 bg-gradient-to-br from-lattice/10 to-abyss p-6">
      <div className="mb-4 flex items-center gap-2 font-mono text-xs uppercase tracking-wider text-lattice">
        <FolderGit2 size={16} /> First scan · {review ? 2 : 1} / 2
      </div>
      <h2 className="text-xl font-semibold">
        {review ? "Review and start your scan" : "Choose a GitHub repository"}
      </h2>
      {review && repo ? (
        <div className="mt-3 space-y-4">
          <p className="break-all font-mono text-sm">{repo}</p>
          <p className="text-sm text-mist">
            You can watch the scan live, then open a finding to review the evidence and suggested fixes. Scanning
            works without an AI key.
          </p>
          {(role === "owner" || role === "admin") && (
            <Link className="block text-sm text-lattice" href="/settings/ai-providers">
              Optional · Configure AI providers
            </Link>
          )}
          <button className="mr-4 text-sm text-mist" disabled={scan.isPending} onClick={() => setReview(false)}>
            Back
          </button>
          <button
            className="rounded-lg bg-seaglass px-4 py-2 font-medium text-abyss disabled:opacity-50"
            disabled={scan.isPending}
            onClick={() => scan.mutate(repo)}
          >
            {scan.isPending ? "Starting…" : "Start scan"}
          </button>
        </div>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (repo) setReview(true);
          }}
        >
          <div className="my-4 flex max-w-2xl flex-wrap gap-2">
            <input
              aria-label="GitHub repository"
              placeholder="https://github.com/owner/repo"
              className="min-w-0 grow rounded-lg border border-abyss-3 bg-abyss px-3 py-2 text-sm"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <button
              disabled={!repo}
              className="flex items-center gap-2 rounded-lg bg-lattice px-4 py-2 text-sm font-medium text-abyss disabled:opacity-50"
            >
              Continue <ArrowRight size={15} />
            </button>
          </div>
          {url && !repo && (
            <p className="mb-2 text-sm text-brass">Enter a GitHub URL with an owner and repository name.</p>
          )}
          <div className="flex flex-wrap gap-3 text-sm text-mist">
            Try a sample
            {PRESET_REPOS.map((r) => (
              <button
                key={r.url}
                type="button"
                className="text-lattice hover:underline"
                onClick={() => setUrl(r.url)}
              >
                {r.label}
              </button>
            ))}
            <Link className="underline" href="/demo">
              View demo without scanning
            </Link>
          </div>
        </form>
      )}
    </section>
  );
}
