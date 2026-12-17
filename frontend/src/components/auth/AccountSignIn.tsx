// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useMutation } from "@tanstack/react-query";
import { toast } from "sonner";
import { notifySessionChange } from "@/lib/session-events";
import { useSetupStatus } from "@/hooks/use-session";
import { disconnectGitHub } from "@/lib/auth";
import { githubError } from "@/lib/auth-routing";
import { ConfirmAction } from "@/components/settings/ConfirmAction";
import { link } from "./AuthFields";
import { GitHubButton } from "./GitHubButton";
import { CurrentSession, SessionControls } from "./SessionGate";

export function AccountSignIn() {
  const user = useContext(CurrentSession)?.user;
  const controls = useContext(SessionControls);
  const error = githubError(useSearchParams().get("error"));
  const status = useSetupStatus(Boolean(user));
  const disconnect = useMutation({
    mutationFn: disconnectGitHub,
    onSuccess: async () => {
      notifySessionChange();
      await controls?.refresh();
      toast.success("GitHub disconnected");
    },
  });
  if (!user) return null;

  return (
    <>
      <h2 className="text-xl font-semibold">Account</h2>
      <dl className="mt-5 space-y-4">
        <div>
          <dt className="text-sm text-mist">Name</dt>
          <dd className="break-words">{user.name || "Not set"}</dd>
        </div>
        <div>
          <dt className="text-sm text-mist">Email address</dt>
          <dd className="flex flex-wrap items-center gap-x-3">
            <span className="min-w-0 break-words">{user.email}</span>
            {user.email_verified ? <span className="text-sm text-seaglass">Verified</span> :
              status.data?.email_enabled ? (
                <Link className={link + " text-sm"} href="/verify-email">Verify email</Link>
              ) : <span className="text-sm text-mist">Unverified</span>}
          </dd>
        </div>
      </dl>
      <section className="mt-7 border-t border-abyss-3 pt-6">
        <h3 className="text-lg font-medium">GitHub sign-in</h3>
        {error && <p role="alert" className="mt-4 text-breach">{error}</p>}
        {user.github_login ? (
          <div className="mt-3 space-y-4">
            <p role="status" className="break-words text-seaglass">Connected as @{user.github_login}</p>
            {user.has_password ? (
              <ConfirmAction label="Disconnect GitHub" title="Disconnect GitHub?"
                description="You’ll need your email and password to sign in next time."
                pending={disconnect.isPending} onConfirm={() => disconnect.mutate()} />
            ) : (
              <p className="text-sm text-mist">
                GitHub is your only sign-in method. <Link className={link} href="/settings/security">Set a password</Link> before disconnecting it.
              </p>
            )}
          </div>
        ) : status.isError ? (
          <button className={link} onClick={() => void status.refetch()}>Retry loading sign-in options</button>
        ) : status.isPending ? (
          <p role="status">Checking sign-in options…</p>
        ) : status.data.providers.github ? (
          <div className="max-w-md">
            <p className="mt-2 text-sm text-mist">Connect your GitHub profile and email addresses for sign-in. This does not grant repository access.</p>
            <GitHubButton intent="link" />
          </div>
        ) : <p className="mt-2 text-mist">GitHub sign-in is disabled on this server.</p>}
      </section>
    </>
  );
}
