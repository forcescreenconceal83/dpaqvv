// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { startGitHub, type GitHubIntent } from "@/lib/auth";
import { safeNext } from "@/lib/auth-routing";
import { ApiError } from "@/lib/http";

type Props = GitHubIntent | { intent: "login"; next: string };

export function GitHubButton(props: Props) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  const style = "mt-5 flex min-h-12 w-full items-center justify-center rounded-md border border-mist/60 bg-abyss-2 font-medium hover:border-lattice disabled:opacity-60";
  if (props.intent === "login") {
    const next = encodeURIComponent(safeNext(props.next));
    return <a className={style} href={`/api/auth/github/start?next=${next}`}>Continue with GitHub</a>;
  }

  async function start(intent: GitHubIntent) {
    setPending(true);
    setError("");
    try {
      window.location.assign(await startGitHub(intent));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Couldn’t reach GitHub. Try again.");
      setPending(false);
    }
  }

  return (
    <>
      <button type="button" className={style} disabled={pending} onClick={() => start(props)}>
        {pending ? "Opening GitHub…" : props.intent === "link" ? "Connect GitHub" : "Join with GitHub"}
      </button>
      {error && <p role="alert" className="mt-3 text-sm text-breach">{error}</p>}
    </>
  );
}
