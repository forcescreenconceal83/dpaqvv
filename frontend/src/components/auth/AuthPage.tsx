import { Suspense } from "react";
import type { AuthEntry } from "@/lib/auth-routing";
import { PasswordForm } from "./PasswordForm";
import { SessionGate, SessionPending } from "./SessionGate";

export function AuthPage({ entry }: { entry: AuthEntry }) {
  return (
    <Suspense fallback={<SessionPending />}>
      <SessionGate entry={entry}>
        <PasswordForm entry={entry} />
      </SessionGate>
    </Suspense>
  );
}
