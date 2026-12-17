// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useSession } from "@/hooks/use-session";
import { resendVerification, resetPassword, verifyEmail } from "@/lib/auth";
import { useEmailToken } from "@/hooks/use-email-token";
import { notifySessionChange } from "@/lib/session-events";
import { ApiError } from "@/lib/http";
import { AuthScreen, PasswordField, link } from "./AuthFields";
import { RecoveryForm, RecoveryLink } from "./RecoveryForm";

export function EmailLink({ purpose }: { purpose: "reset" | "verify" }) {
  const client = useQueryClient();
  const [token, setToken] = useState<string | null>();
  const [done, setDone] = useState(false);
  const [invalid, setInvalid] = useState(false);
  const reset = purpose === "reset";

  useEmailToken((value) => {
    setDone(false);
    setInvalid(false);
    setToken(value);
  });

  if (token === undefined) return <p role="status" className="m-auto">Opening link…</p>;
  if (done) {
    return (
      <AuthScreen
        heading={reset ? "Password updated" : "Email verified"}
        description={reset ? "This account is signed out on all devices. Sign in with your new password." : "Your email address is confirmed."}
      >
        <RecoveryLink href={reset ? "/login" : "/app"}>{reset ? "Sign in" : "Continue to QuantumPatch"}</RecoveryLink>
      </AuthScreen>
    );
  }
  if (!token) {
    if (!reset) return <ResendVerification invalid={invalid} />;
    return (
      <AuthScreen heading="Reset link unavailable"
        description="This link is missing, expired or already used. Open the latest email or request a new link.">
        <RecoveryLink href="/forgot-password">Request a new reset link</RecoveryLink>
      </AuthScreen>
    );
  }

  async function submit(form: FormData) {
    if (!token) return;
    try {
      if (reset) await resetPassword(token, String(form.get("password")));
      else await verifyEmail(token);
    } catch (err) {
      if (!(err instanceof ApiError && err.code === "INVALID_TOKEN")) throw err;
      setInvalid(true);
      setToken(null);
      return;
    }
    setToken(null);
    setDone(true);
    // Reset revokes all sessions for the account. Verification changes /me.
    notifySessionChange();
    void client.resetQueries({ queryKey: ["auth", "session"] });
  }

  return (
    <AuthScreen
      heading={reset ? "Choose a new password" : "Verify your email"}
      description={reset ? "Updating your password will sign you out on all devices." : "Confirm this email address for your QuantumPatch account."}
    >
      <RecoveryForm action={reset ? "Update password" : "Verify email"} submit={submit}>
        {reset && <PasswordField creating label="New password" />}
      </RecoveryForm>
    </AuthScreen>
  );
}

function ResendVerification({ invalid }: { invalid: boolean }) {
  const session = useSession();
  const [result, setResult] = useState<"verified" | "sent" | "expired" | null>(null);
  if (session.isPending) return <p role="status" className="m-auto">Checking session…</p>;
  if (session.isError) {
    return (
      <AuthScreen heading="Couldn’t check your session" description="Check your connection and try again.">
        <button className={link + " mt-6 self-start"} onClick={() => void session.refetch()}>Try again</button>
      </AuthScreen>
    );
  }
  if (session.data && session.data.auth_method !== "session") {
    return (
      <AuthScreen heading="A personal account is required"
        description="Resending a verification email requires a signed-in user.">
        <RecoveryLink href="/app">Back to QuantumPatch</RecoveryLink>
      </AuthScreen>
    );
  }
  if (!session.data?.user || result === "expired") {
    return (
      <AuthScreen heading="Verification link unavailable"
        description="Open the latest link in your inbox or sign in to request a new one.">
        <RecoveryLink href="/login?next=/verify-email">Sign in</RecoveryLink>
      </AuthScreen>
    );
  }
  if (session.data.user.email_verified || result === "verified" || result === "sent") {
    const verified = session.data.user.email_verified || result === "verified";
    return (
      <AuthScreen heading={verified ? "Email already verified" : "Check your inbox"}
        description={verified ? "Your current account has a verified email address." : "Use the latest verification link within two days. Older links no longer work."}>
        <RecoveryLink href="/app">Continue to QuantumPatch</RecoveryLink>
      </AuthScreen>
    );
  }
  return (
    <AuthScreen heading={invalid ? "Verification link expired or already used" : "Verify your email"}
      description="Open the latest link in your inbox or send a new one to the email address on your account.">
      <RecoveryForm action="Resend verification email" submit={async () => {
        try {
          const response = await resendVerification();
          setResult(response.already_verified ? "verified" : response.sent ? "sent" : "expired");
        } catch (err) {
          if (!(err instanceof ApiError && err.status === 401)) throw err;
          setResult("expired");
        }
      }} />
      <RecoveryLink href="/app">Back to QuantumPatch</RecoveryLink>
    </AuthScreen>
  );
}
