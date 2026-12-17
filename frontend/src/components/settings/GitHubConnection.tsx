// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext, useEffect } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession } from "@/components/auth/SessionGate";
import { disconnectInstallation, getGitHubApp, returnMessage, startConnect } from "@/lib/github-app";
import { ApiError } from "@/lib/http";
import { ConfirmAction } from "./ConfirmAction";
import { LoadError, row, secondary } from "./OrganizationControls";

const queryKey = ["github-app"];

export function GitHubConnection() {
  const role = useContext(CurrentSession)?.active_org?.role;
  const manage = role === "owner" || role === "admin";
  const client = useQueryClient();
  const status = useQuery({ queryKey, queryFn: ({ signal }) => getGitHubApp(signal), staleTime: 0 });

  useEffect(() => {
    // GitHub sends the browser back to this page with ?connected= or ?error=; show it once, then tidy the URL.
    const message = returnMessage(window.location.search);
    if (message) {
      if (message.ok) toast.success(message.text);
      else toast.error(message.text, { duration: 10000 });
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  const connect = useMutation({
    mutationFn: startConnect,
    onSuccess: ({ url }) => { window.location.assign(url); },
    onError: (err) => { toast.error(err instanceof ApiError ? err.detail : "Couldn’t start connecting GitHub"); },
  });
  const disconnect = useMutation({
    mutationFn: (id: string) => disconnectInstallation(id),
    onSuccess: () => { toast.success("Disconnected"); },
    onError: (err) => { toast.error(err instanceof ApiError ? err.detail : "Couldn’t disconnect"); },
    onSettled: () => client.invalidateQueries({ queryKey }),
  });

  if (!role) return null;
  if (status.isPending) return <p role="status" className={secondary}>Loading…</p>;
  if (status.isError) return <LoadError retry={() => void status.refetch()} />;
  const s = status.data;

  return (
    <section>
      <h2 className="text-xl font-semibold">GitHub</h2>
      <p className={secondary}>
        Connect the QuantumPatch GitHub App so fixes can be opened as pull requests on your repositories. Only the
        owner of the GitHub account, or an owner of the GitHub organization, can connect it.
      </p>

      {!s.connect_available ? (
        <p className={`mt-6 ${secondary}`}>
          {s.app_configured
            ? "Connecting from here needs the App’s client ID and secret on the server (GITHUB_APP_CLIENT_ID, GITHUB_APP_CLIENT_SECRET)."
            : "No GitHub App is set up on this server yet. The server administrator adds it in backend/.env."}
        </p>
      ) : manage && (
        <button type="button" onClick={() => connect.mutate()} disabled={connect.isPending}
          className="mt-6 rounded-md bg-seaglass px-4 py-2 text-sm font-medium text-abyss disabled:opacity-50">
          {connect.isPending ? "Opening GitHub…" : "Connect GitHub"}
        </button>
      )}

      <h3 className="mt-9 text-lg font-medium">Connected accounts</h3>
      {s.installations.length === 0 ? <p className={secondary}>None yet.</p> : (
        <ul>
          {s.installations.map((inst) => (
            <li key={inst.id} className={row}>
              <div className="min-w-0">
                <p className="break-words font-medium">{inst.account_login}</p>
                <p className={secondary}>
                  {inst.account_type === "User" ? "Personal account" : "Organization"} · installation {inst.installation_id}
                </p>
              </div>
              {manage && (
                <ConfirmAction label="Disconnect" title="Disconnect this GitHub account?"
                  description={`QuantumPatch will stop opening pull requests on ${inst.account_login}'s repositories. The App stays installed on GitHub; uninstall it there to remove it completely.`}
                  pending={disconnect.isPending} onConfirm={() => disconnect.mutate(inst.id)} />
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
