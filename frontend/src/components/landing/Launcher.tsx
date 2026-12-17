// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";

import { useId, useLayoutEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { LoaderCircle } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import { PRESET_REPOS } from "@/lib/mockData";
import { toastError } from "@/app/providers";

const GITHUB_REPO = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/;

/** Returns a canonical https://github.com/owner/repo URL, or null if it isn't one. */
export function normalizeRepoUrl(input: string): string | null {
  const m = input.trim().match(GITHUB_REPO);
  return m ? `https://github.com/${m[1]}/${m[2]}` : null;
}

type Props = {
  /** DOM id for the URL input (the hero one is focused from /#launch). */
  inputId: string;
  submitLabel?: string;
  compact?: boolean;
};

export function Launcher({ inputId, submitLabel = "Scan repo", compact = false }: Props) {
  const router = useRouter();
  const errorId = useId();
  const [url, setUrl] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState<string | null>(null);

  // Next keeps this page alive in <Activity> after router.push. Reset the
  // spinner when it is hidden so "Back" shows a usable launcher.
  useLayoutEffect(() => () => setPending(null), []);

  async function launch(repoUrl: string, key: string) {
    setPending(key);
    try {
      const { scan_id } = await api.createScan({ repo_url: repoUrl });
      router.push(`/scan/${scan_id}`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) router.push("/login?next=/app");
      else toastError(err);
      setPending(null);
    }
  }

  function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (pending) return;
    const normalized = normalizeRepoUrl(url);
    if (!normalized) {
      setError(
        url.trim()
          ? "That doesn't look like a GitHub repo. Use github.com/owner/repo."
          : "Paste a GitHub repository URL to scan.",
      );
      return;
    }
    setError(null);
    void launch(normalized, "custom");
  }

  const busy = pending !== null;

  return (
    <div className={compact ? "lp-launcher lp-launcher--compact" : "lp-launcher"}>
      <form onSubmit={onSubmit} noValidate aria-busy={busy}>
        <label htmlFor={inputId} className="lp-launcher__label">
          GitHub repository
        </label>
        <div className="lp-launcher__row" data-invalid={error ? "" : undefined}>
          <input
            id={inputId}
            name="repo_url"
            type="url"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="github.com/owner/repo"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (error) setError(null);
            }}
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? errorId : undefined}
            disabled={busy}
            className="lp-launcher__input"
          />
          <button type="submit" className="lp-btn lp-btn--primary" disabled={busy}>
            {pending === "custom" ? (
              <>
                <LoaderCircle className="lp-spin" size={16} aria-hidden />
                Starting scan
              </>
            ) : (
              submitLabel
            )}
          </button>
        </div>
        <p id={errorId} role="alert" className="lp-launcher__error">
          {error}
        </p>
      </form>
      <div className="lp-launcher__presets" role="group" aria-label="Try a sample repository">
        <span className="lp-launcher__or">Or try a sample repository</span>
        <div className="lp-launcher__preset-row">
          {PRESET_REPOS.map((p) => (
            <button
              key={p.url}
              type="button"
              className="lp-btn lp-btn--ghost"
              disabled={busy}
              onClick={() => void launch(p.url, p.url)}
            >
              {pending === p.url ? <LoaderCircle className="lp-spin" size={14} aria-hidden /> : null}
              <span>{p.label}</span>
              <span className="lp-btn__meta">{p.language}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  );
}
