// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useState } from "react";
import { useLogout, useSession, useSetupStatus } from "@/hooks/use-session";
import { acceptInvite, authenticate, previewInvite, type InvitePreview } from "@/lib/auth";
import { useEmailToken } from "@/hooks/use-email-token";
import { notifySessionChange } from "@/lib/session-events";
import { ApiError } from "@/lib/http";
import { AuthScreen, PasswordField, field, link } from "./AuthFields";
import { GitHubButton } from "./GitHubButton";
import { RecoveryForm, RecoveryLink } from "./RecoveryForm";

export function Invitation() {
  const [token, setToken] = useState<string | null>();
  const [preview, setPreview] = useState<InvitePreview>();
  const [failed, setFailed] = useState(false);
  const [retry, setRetry] = useState(0);
  const [accepted, setAccepted] = useState(false);
  const session = useSession();
  const setup = useSetupStatus();
  const logout = useLogout();

  useEmailToken((value) => {
    setPreview(undefined);
    setFailed(false);
    setAccepted(false);
    setToken(value);
  });

  useEffect(() => {
    if (!token) return;
    const controller = new AbortController();
    // Keep the bearer token out of query keys and persistent storage.
    previewInvite(token, controller.signal).then(
      (invite) => { if (!controller.signal.aborted) setPreview(invite); },
      (err) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.code === "INVITE_INVALID") setToken(null);
        else setFailed(true);
      },
    );
    return () => controller.abort();
  }, [token, retry]);

  if (accepted) {
    return (
      <AuthScreen heading="Invitation accepted" description="Sign in again to open your new organization.">
        <RecoveryLink href="/login">Sign in</RecoveryLink>
      </AuthScreen>
    );
  }
  if (token === null) {
    return (
      <AuthScreen heading="Invitation unavailable"
        description="This link is missing, expired, revoked or already used. Reopen the invitation email or ask an administrator for a new link.">
        <RecoveryLink href="/app">Go to QuantumPatch</RecoveryLink>
      </AuthScreen>
    );
  }
  if (failed || session.isError || setup.isError) {
    return (
      <AuthScreen heading="Couldn’t load your invitation" description="Check your connection and try again.">
        <button className={link + " mt-6 self-start"} onClick={() => {
          if (failed) { setFailed(false); setRetry(retry + 1); }
          if (session.isError) void session.refetch();
          if (setup.isError) void setup.refetch();
        }}>Try again</button>
      </AuthScreen>
    );
  }
  if (!preview || !token || session.isPending || setup.isPending) {
    return <p className="m-auto" role="status">Checking invitation…</p>;
  }

  const user = session.data?.user;
  const mismatch = user && user.email !== preview.email;
  const existing = preview.account_exists;
  const action = user ? "Accept invitation" : existing ? "Sign in and join" : "Create account and join";

  async function join(form: FormData) {
    if (!token || !preview || mismatch) return;
    try {
      if (!user && existing) {
        form.set("email", preview.email);
        await authenticate("/login", form);
        await session.refetch();
      }
      const account = !user && !existing
        ? { name: String(form.get("name")).trim(), password: String(form.get("password")) }
        : undefined;
      if (await acceptInvite(token, account)) {
        notifySessionChange();
        window.location.replace("/app");
      } else {
        setAccepted(true);
        setToken(null);
      }
    } catch (err) {
      if (!(err instanceof ApiError)) throw err;
      if (err.code === "INVITE_INVALID") setToken(null);
      else if (err.code === "SESSION_EXPIRED" && !user) {
        // The backend still sees a stale HttpOnly cookie. Clear it before retrying.
        await logout.mutateAsync();
        throw new ApiError("Your previous session expired. Please try again.", err.code, 401);
      } else if (err.code === "SIGN_IN_TO_ACCEPT") setPreview({ ...preview, account_exists: true });
      else throw err;
    }
  }

  return (
    <AuthScreen heading={`Join ${preview.org_name}`} description={`You’ve been invited as a ${preview.role}.`}>
      <p className="mt-5 break-words font-medium">{preview.email}</p>
      <p className="mt-1 text-sm text-mist">Expires {new Date(preview.expires_at).toLocaleString()}</p>
      {mismatch ? (
        <>
          <p role="alert" className="mt-6 break-words text-brass">You’re signed in as {user.email}. Sign out to use the invited address.</p>
          <button className={link + " mt-4 self-start"} disabled={logout.isPending} onClick={() => logout.mutate()}>
            Sign out and continue
          </button>
        </>
      ) : (
        <>
          <RecoveryForm action={action} submit={join}>
            {!user && (
              <>
                <input type="hidden" name="email" autoComplete="username" value={preview.email} />
                {!existing && (
                  <label className="block">
                    Name <span className="font-normal text-mist">(optional)</span>
                    <input className={field} name="name" autoComplete="name" maxLength={200} />
                  </label>
                )}
                <PasswordField creating={!existing} helpLink={existing &&
                  <a className={link} href="/forgot-password" target="_blank" rel="noreferrer">Forgot password?</a>} />
              </>
            )}
          </RecoveryForm>
          {!user && setup.data.providers.github && <GitHubButton intent="invite" invite_token={token} />}
        </>
      )}
      <RecoveryLink href="/">Back to QuantumPatch</RecoveryLink>
    </AuthScreen>
  );
}
