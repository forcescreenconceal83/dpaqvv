// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { createContext, useContext, useState, type ReactNode } from "react";
import { flushSync } from "react-dom";
import { QueryScope, toastError } from "@/app/providers";
import Link from "next/link";
import { redirect, usePathname, useSearchParams } from "next/navigation";
import { notifySessionChange } from "@/lib/session-events";
import { useLogout, useSession, useSetupStatus } from "@/hooks/use-session";
import { USE_MOCK } from "@/lib/api";
import { switchOrganization, type Session, type SetupStatus } from "@/lib/auth";
import {
  allowedEntry,
  authDestination,
  githubError,
  isPersonalSettings,
  safeNext,
  sessionScope,
  type AuthEntry,
} from "@/lib/auth-routing";

export const SessionControls = createContext<{
  logout: ReturnType<typeof useLogout>;
  refresh: () => Promise<void>;
  switchTo: (id: string) => Promise<void>;
} | null>(null);

export function SignOutButton() {
  const logout = useContext(SessionControls)?.logout;
  if (!logout) return null;
  return (
    <button
      className="text-sm text-mist hover:text-vellum"
      disabled={logout.isPending}
      onClick={() => logout.mutate()}
    >
      {logout.isPending ? "Signing out…" : "Sign out"}
    </button>
  );
}

export function SessionPending() {
  return <main className="grid min-h-dvh place-items-center text-mist" role="status">Checking session…</main>;
}

export const AuthOptions = createContext<SetupStatus | null>(null);
export const CurrentSession = createContext<Session | null>(null);

type GateProps = { children: ReactNode; entry?: AuthEntry };

export function SessionGate(props: GateProps) {
  if (USE_MOCK) {
    if (props.entry) redirect("/app");
    return props.children;
  }
  return <LiveGate {...props} />;
}

function LiveGate({ children, entry }: GateProps) {
  const pathname = usePathname();
  const params = useSearchParams();
  const session = useSession();
  const unverified = session.data?.user?.email_verified === false;
  const setup = useSetupStatus(session.data === null || unverified);
  const logout = useLogout();
  const [switching, setSwitching] = useState(false);

  async function refresh() {
    await session.refetch();
  }

  async function switchTo(id: string) {
    if (switching || id === session.data?.active_org?.id) return;
    // Unmount the old query client and live streams before changing the shared cookie session.
    flushSync(() => setSwitching(true));
    try {
      await switchOrganization(id);
      notifySessionChange();
      window.location.replace("/app");
    } catch (error) {
      // A lost response doesn't tell us whether the server committed the switch.
      await refresh();
      setSwitching(false);
      toastError(error);
    }
  }

  if (switching) return <main role="status" className="m-auto text-mist">Switching organization…</main>;

  if (session.isError || (session.data === null && setup.isError)) {
    const failed = session.isError ? session : setup;
    return (
      <main className="grid min-h-dvh place-content-center gap-4 text-center">
        <p role="alert">Couldn’t check your session. Check your connection and try again.</p>
        <button className="text-lattice" disabled={failed.isFetching} onClick={() => void failed.refetch()}>
          Try again
        </button>
      </main>
    );
  }
  if (session.isPending) return <SessionPending />;
  if (!session.data) {
    if (!setup.data) return <SessionPending />;
    const next = entry ? safeNext(params.get("next")) : pathname + (params.size ? "?" + params : "");
    if (entry !== allowedEntry(entry, setup.data)) {
      const error = params.get("error");
      const suffix = error && githubError(error) ? "&error=" + encodeURIComponent(error) : "";
      redirect(authDestination(setup.data.needs_setup, next) + suffix);
    }
    return <AuthOptions.Provider value={setup.data}>{children}</AuthOptions.Provider>;
  }
  if (entry) {
    const error = params.get("error");
    if (error && githubError(error)) redirect("/settings/account?error=" + encodeURIComponent(error));
    redirect(safeNext(params.get("next")));
  }

  return (
    <SessionControls.Provider value={session.data.auth_method === "session" ? { logout, refresh, switchTo } : null}>
      <QueryScope key={sessionScope(session.data)}>
        {unverified && setup.data?.email_enabled && (
          <p className="bg-abyss-2 px-4 py-2 text-center text-sm">
            Check your inbox to verify your email.{" "}
            <Link href="/verify-email" className="text-lattice hover:underline">Request another link</Link>
          </p>
        )}
        {session.data.active_org || isPersonalSettings(pathname) ? (
          <CurrentSession.Provider value={session.data}>{children}</CurrentSession.Provider>
        ) : (
          <main className="grid min-h-dvh place-content-center gap-4 text-center">
            <p>Ask an organization owner for an invitation to access this workspace.</p>
            <Link className="text-lattice" href="/settings/account">Account settings</Link>
            <SignOutButton />
          </main>
        )}
      </QueryScope>
    </SessionControls.Provider>
  );
}
