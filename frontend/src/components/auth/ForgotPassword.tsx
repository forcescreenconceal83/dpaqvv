// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useState } from "react";
import { useSetupStatus } from "@/hooks/use-session";
import { requestPasswordReset } from "@/lib/auth";
import { AuthScreen, EmailField, link } from "./AuthFields";
import { RecoveryForm, RecoveryLink } from "./RecoveryForm";

export function ForgotPassword() {
  const status = useSetupStatus();
  const [result, setResult] = useState<"sent" | "disabled" | null>(null);
  const back = <RecoveryLink href="/login">Back to sign in</RecoveryLink>;

  if (result === "disabled" || status.data?.email_enabled === false) {
    return (
      <AuthScreen heading="Contact an administrator"
        description="Email delivery is disabled on this server. Ask your QuantumPatch administrator to reset your password.">
        {back}
      </AuthScreen>
    );
  }
  if (result === "sent") {
    return (
      <AuthScreen heading="Check your inbox"
        description="If an account uses that address, look for a password reset email. Open the latest link within one hour.">
        <button className={link + " mt-6 self-start"} onClick={() => setResult(null)}>Try another email</button>
        {back}
      </AuthScreen>
    );
  }
  return (
    <AuthScreen heading="Forgot your password?" description="Enter the email address you use to sign in to QuantumPatch.">
      {status.isPending ? <p role="status" className="mt-6">Checking email availability…</p> :
        status.isError ? (
          <p role="alert" className="mt-6">
            Couldn’t check email availability.{" "}
            <button className={link} onClick={() => void status.refetch()}>Try again</button>
          </p>
        ) : (
          <RecoveryForm action="Send reset link" submit={async (form) => {
            const response = await requestPasswordReset(String(form.get("email")));
            setResult(response.email_enabled ? "sent" : "disabled");
          }}>
            <EmailField />
          </RecoveryForm>
        )}
      {back}
    </AuthScreen>
  );
}
