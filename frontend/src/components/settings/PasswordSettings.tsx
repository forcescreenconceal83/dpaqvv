// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { CurrentSession, SessionControls } from "@/components/auth/SessionGate";
import { PasswordField } from "@/components/auth/AuthFields";
import { RecoveryForm } from "@/components/auth/RecoveryForm";
import { notifySessionChange } from "@/lib/session-events";
import { changePassword } from "@/lib/auth";

export function PasswordSettings() {
  const user = useContext(CurrentSession)?.user;
  const controls = useContext(SessionControls);
  const client = useQueryClient();
  const [saved, setSaved] = useState<number | null>(null);
  if (!user) return null;
  const action = user.has_password ? "Change password" : "Set password";

  async function submit(form: FormData) {
    const result = await changePassword(form);
    setSaved(result.other_sessions_revoked);
    notifySessionChange();
    void client.invalidateQueries({ queryKey: ["account", "sessions"] });
    await controls?.refresh();
  }

  return (
    <section className="max-w-md">
      <h2 className="text-xl font-semibold">Security</h2>
      {saved !== null ? (
        <div className="mt-5">
          <p role="status" className="text-seaglass">
            Password updated. {saved > 0 && `${saved} other ${saved === 1 ? "session" : "sessions"} signed out.`}
          </p>
          <button className="mt-4 text-sm text-lattice hover:underline" onClick={() => setSaved(null)}>
            Change password again
          </button>
        </div>
      ) : (
        <>
          <p className="mt-2 text-mist">
            {!user.has_password && "Add a password to sign in with your email. "}
            Saving your password signs out all other sessions.
          </p>
          <RecoveryForm action={action} submit={submit}>
            <input type="hidden" autoComplete="username" name="email" value={user.email} />
            {user.has_password && <PasswordField creating={false} name="current_password" label="Current password" />}
            <PasswordField creating name="new_password" label="New password" />
          </RecoveryForm>
        </>
      )}
    </section>
  );
}
