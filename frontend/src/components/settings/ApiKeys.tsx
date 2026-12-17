// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession } from "@/components/auth/SessionGate";
import { api, USE_MOCK } from "@/lib/api";
import { describeScopes, SCOPE_CHOICES, scopesToSend } from "@/lib/api-key-scopes";
import { ConfirmAction } from "./ConfirmAction";
import { IssueForm, LoadError, row, secondary } from "./OrganizationControls";

const queryKey = ["api-keys"];

export function ApiKeys() {
  const actor = useContext(CurrentSession)?.active_org?.role;
  const client = useQueryClient();
  const [scopes, setScopes] = useState<string[]>(["scan", "fix"]);
  const keys = useQuery({ queryKey, queryFn: () => api.listApiKeys(), staleTime: 0 });
  const org = useQuery({ queryKey: ["current-org"], queryFn: () => api.getCurrentOrg() });
  const refresh = () => client.invalidateQueries({ queryKey });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: () => { toast.success("API key revoked"); },
    onSettled: refresh,
  });
  const active = keys.data?.filter((key) => !key.revoked_at).length;
  const limit = org.data?.limits.api_keys_limit;
  const role = USE_MOCK ? "admin" : actor;
  if (!role) return null;

  return (
    <section>
      <h2 className="text-xl font-semibold">API keys</h2>
      <p className={secondary}>Give each CLI, CI or MCP integration its own key. Choose the lowest role it needs.</p>
      <fieldset className="mt-5">
        <legend className="text-sm font-medium">What the key may do</legend>
        <p className={secondary}>Every key can read scans and findings. Add only what the integration needs.</p>
        <div className="mt-2 flex flex-wrap gap-x-6 gap-y-2">
          {SCOPE_CHOICES.map((choice) => (
            <label key={choice.id} className="flex items-start gap-2 text-sm" title={choice.hint}>
              <input type="checkbox" className="mt-1" checked={scopes.includes(choice.id)}
                onChange={(e) => setScopes((current) => e.target.checked
                  ? [...current, choice.id] : current.filter((s) => s !== choice.id))} />
              <span>{choice.label}<span className="block text-xs text-mist">{choice.hint}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <IssueForm actor={role} kind="API key"
        atLimit={limit != null && active != null && active >= limit}
        issue={async (name, role) => {
          const key = await api.createApiKey({ name, role, scopes: scopesToSend(scopes) });
          void refresh();
          return { value: key.token, message: `Created “${key.name}”` };
        }} />
      <h3 className="mt-9 text-lg font-medium">
        Organization keys
        {active != null && limit != null && <span className="ml-3 text-sm text-mist">{active} of {limit} active</span>}
      </h3>
      {keys.isPending ? <p role="status" className={secondary}>Loading keys…</p> :
        keys.isError ? <LoadError retry={() => void keys.refetch()} /> :
          keys.data.length === 0 ? <p className={secondary}>No API keys yet.</p> : (
            <ul>
              {keys.data.map((key) => (
                <li key={key.id} className={row}>
                  <div className="min-w-0">
                    <p className="break-words font-medium">{key.name}</p>
                    <p className={secondary}><code>{key.key_prefix}…</code> · {key.role} · {describeScopes(key.scopes)}</p>
                    <p className={secondary}>
                      Created {new Date(key.created_at).toLocaleDateString()} ·{" "}
                      {key.last_used_at ? `Last used ${new Date(key.last_used_at).toLocaleDateString()}` : "Never used"}
                    </p>
                  </div>
                  {key.revoked_at ? <span className="text-sm text-mist">Revoked</span> : (
                    <ConfirmAction label="Revoke" title="Revoke API key?"
                      description={`Anything using “${key.name}” (${key.key_prefix}…) will lose access immediately. This cannot be undone.`}
                      pending={revoke.isPending} onConfirm={() => revoke.mutate(key.id)} />
                  )}
                </li>
              ))}
            </ul>
          )}
    </section>
  );
}
