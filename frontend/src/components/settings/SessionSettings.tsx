// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { notifySessionChange } from "@/lib/session-events";
import { listSessions, logoutAll, revokeSession } from "@/lib/auth";
import { ConfirmAction } from "./ConfirmAction";

const queryKey = ["account", "sessions"];

function browserName(agent: string | null) {
  if (!agent) return "Unknown browser";
  const browser = /Edg\//.test(agent) ? "Edge" : /Firefox|FxiOS/.test(agent) ? "Firefox"
    : /Chrome|CriOS/.test(agent) ? "Chrome" : /Safari/.test(agent) ? "Safari" : null;
  const system = /Android/.test(agent) ? "Android" : /iPhone|iPad/.test(agent) ? "iOS"
    : /Windows/.test(agent) ? "Windows" : /Macintosh/.test(agent) ? "macOS" : /Linux/.test(agent) ? "Linux" : null;
  return browser && system ? `${browser} on ${system}` : browser || agent;
}

export function SessionSettings() {
  const client = useQueryClient();
  const sessions = useQuery({
    queryKey,
    queryFn: ({ signal }) => listSessions(signal),
    refetchOnWindowFocus: true,
    staleTime: 0,
  });
  const revoke = useMutation({
    mutationFn: async (id: string | null) => {
      if (id === null) {
        await logoutAll();
        return true;
      }
      return (await revokeSession(id)).current;
    },
    onSuccess: async (signedOut) => {
      if (signedOut) {
        notifySessionChange();
        window.location.replace("/login");
        return;
      }
      toast.success("Session signed out");
      await client.invalidateQueries({ queryKey });
    },
  });

  return (
    <section>
      <h2 className="text-xl font-semibold">Sessions</h2>
      <p className="mt-2 text-mist">Sign out any browser you no longer use or recognize.</p>
      {sessions.isPending ? <p role="status" className="mt-6">Loading sessions…</p> :
        sessions.isError ? (
          <p role="alert" className="mt-6">
            Couldn’t load sessions.{" "}
            <button className="text-lattice" onClick={() => void sessions.refetch()}>Try again</button>
          </p>
        ) : (
          <ul className="mt-4 divide-y divide-abyss-3">
            {sessions.data.map((item) => {
              const name = browserName(item.user_agent);
              const lastSeen = new Date(item.last_seen_at).toLocaleString();
              return (
                <li key={item.id} className="flex flex-wrap items-center justify-between gap-4 py-5">
                  <div className="min-w-0 space-y-1 text-sm text-mist">
                    <p className="break-words text-base font-medium text-vellum" title={item.user_agent ?? undefined}>
                      {name}
                      {item.current && <span className="ml-2 text-sm text-seaglass">This browser</span>}
                    </p>
                    {item.ip_address && <p className="break-all font-mono text-xs">{item.ip_address}</p>}
                    <p>Last active <time dateTime={item.last_seen_at}>{lastSeen}</time></p>
                    <p>Signed in <time dateTime={item.created_at}>{new Date(item.created_at).toLocaleString()}</time></p>
                  </div>
                  <ConfirmAction label="Sign out" title={item.current ? "Sign out of this browser?" : "Sign out this session?"}
                    description={`${name} · Last active ${lastSeen}. You’ll need to sign in again on that browser.`}
                    pending={revoke.isPending} onConfirm={() => revoke.mutate(item.id)} />
                </li>
              );
            })}
          </ul>
        )}
      <div className="mt-3 border-t border-abyss-3 pt-6">
        <ConfirmAction label="Sign out everywhere" title="Sign out everywhere?"
          description="All browsers, including this one, will need to sign in again."
          pending={revoke.isPending} onConfirm={() => revoke.mutate(null)} />
      </div>
    </section>
  );
}
