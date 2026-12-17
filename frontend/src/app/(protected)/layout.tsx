// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
import { WorkspaceNav } from "@/components/app/WorkspaceNav";
import { Suspense, type ReactNode } from "react";
import { SessionGate, SessionPending } from "@/components/auth/SessionGate";

export default function ProtectedLayout({ children }: { children: ReactNode }) {
  return (
    <Suspense fallback={<SessionPending />}>
      <SessionGate>
        <WorkspaceNav>{children}</WorkspaceNav>
      </SessionGate>
    </Suspense>
  );
}
