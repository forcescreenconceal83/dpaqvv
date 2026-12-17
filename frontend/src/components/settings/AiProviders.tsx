"use client";

import { useContext, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession } from "@/components/auth/SessionGate";
import { RecoveryForm } from "@/components/auth/RecoveryForm";
import { field } from "@/components/auth/AuthFields";
import { ApiError } from "@/lib/http";
import {
  addProvider, budgetText, getLlmSettings, inUseText, limitsText, listPresets, providerInput, removeProvider, setBudget,
  testProvider, testStatus, updateProvider, usd, type LlmSettings, type Preset, type Provider, type ProviderRole,
} from "@/lib/llm-providers";
import { ConfirmAction } from "./ConfirmAction";
import { LoadError, row, secondary } from "./OrganizationControls";

const queryKey = ["llm-settings"];
const tones = { ok: "text-seaglass", bad: "text-breach", muted: "text-mist" } as const;

export function AiProviders() {
  const role = useContext(CurrentSession)?.active_org?.role;
  const client = useQueryClient();
  const settings = useQuery({ queryKey, queryFn: ({ signal }) => getLlmSettings(signal), staleTime: 0 });
  const presets = useQuery({ queryKey: ["llm-presets"], queryFn: ({ signal }) => listPresets(signal) });
  const [editing, setEditing] = useState<Provider | ProviderRole | null>(null);
  const refresh = () => client.invalidateQueries({ queryKey });
  const remove = useMutation({
    mutationFn: (id: string) => removeProvider(id),
    onSuccess: () => { toast.success("Provider removed"); },
    onError: (err) => { toast.error(err instanceof ApiError ? err.detail : "Couldn’t remove the provider"); },
    onSettled: refresh,
  });
  const test = useMutation({
    mutationFn: (id: string) => testProvider(id),
    onSuccess: (r) => { if (r.ok) toast.success(r.message); else toast.error(r.message); },
    onError: (err) => { toast.error(err instanceof ApiError ? err.detail : "The test couldn’t run"); },
    onSettled: refresh,
  });
  if (!role) return null;
  if (settings.isPending) return <p role="status" className={secondary}>Loading…</p>;
  if (settings.isError) return <LoadError retry={() => void settings.refetch()} />;

  const s = settings.data;
  const primary = s.providers.find((p) => p.role === "primary");
  const fallback = s.providers.find((p) => p.role === "fallback");

  return (
    <section>
      <h2 className="text-xl font-semibold">AI providers</h2>
      <p className={secondary}>
        Use your own key with any OpenAI-compatible provider. Your code goes only to the provider you choose,
        and the key is stored encrypted: after saving, only its last 4 characters are shown.
      </p>

      <div className="mt-6 rounded-lg border border-abyss-3 bg-abyss-2 p-4 text-sm">
        <p className="font-medium" data-testid="ai-in-use">{inUseText(s)}</p>
        <p className={secondary}>{budgetText(s)}</p>
      </div>

      {!s.server.can_store_keys && (
        <p role="alert" className="mt-4 text-sm text-brass">
          This server can’t store AI keys yet: its administrator needs to set QP_MASTER_KEY
          (<code>openssl rand -base64 32</code>).
        </p>
      )}

      <h3 className="mt-9 text-lg font-medium">Providers</h3>
      <ul>
        {[primary, fallback].filter((p): p is Provider => Boolean(p)).map((p) => {
          const status = testStatus(p);
          return (
            <li key={p.id} className={row}>
              <div className="min-w-0">
                <p className="break-words font-medium">
                  {p.label} <span className="ml-2 text-sm font-normal text-mist">{p.role}</span>
                </p>
                <p className={secondary + " break-all"}>{p.base_url}</p>
                <p className={secondary}>
                  Fast: <code>{p.fast_model}</code> · Strong: <code>{p.strong_model}</code> ·{" "}
                  {p.has_key ? <>Key <code>{p.key_last4 ? `••••${p.key_last4}` : "••••"}</code></> : "No key"}
                </p>
                {limitsText(p) && <p className={secondary}>{limitsText(p)}</p>}
                <p className={`mt-1 text-sm ${tones[status.tone]}`} title={p.last_test_message ?? undefined}>
                  {status.text}{p.last_test_ok === false && p.last_test_message ? `: ${p.last_test_message}` : ""}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3 text-sm">
                <button className="text-lattice hover:underline disabled:opacity-50" disabled={test.isPending}
                  onClick={() => test.mutate(p.id)}>
                  {test.isPending && test.variables === p.id ? "Testing…" : "Test connection"}
                </button>
                <button className="text-lattice hover:underline" onClick={() => setEditing(p)}>Edit</button>
                <ConfirmAction label="Remove" title={`Remove ${p.label}?`}
                  description={p.role === "primary"
                    ? "Scans will use this server's AI if it has one, or run without AI."
                    : "Scans will stop falling back to this provider."}
                  pending={remove.isPending} onConfirm={() => remove.mutate(p.id)} />
              </div>
            </li>
          );
        })}
      </ul>
      {s.providers.length === 0 && <p className={secondary}>No provider yet.</p>}

      {editing ? (
        <ProviderForm key={typeof editing === "string" ? editing : editing.id} presets={presets.data ?? []}
          provider={typeof editing === "string" ? null : editing}
          role={typeof editing === "string" ? editing : editing.role}
          privateAllowed={s.server.private_urls_allowed}
          done={() => { setEditing(null); void refresh(); }} />
      ) : (
        <div className="mt-5 flex flex-wrap gap-4 text-sm">
          {!primary && <button className="text-lattice hover:underline" onClick={() => setEditing("primary")}>Add a provider</button>}
          {primary && !fallback && (
            <button className="text-lattice hover:underline" onClick={() => setEditing("fallback")}>
              Add a fallback (used when the first one is down or rate-limited)
            </button>
          )}
        </div>
      )}

      <Budget settings={s} canEdit={role === "owner"} done={() => void refresh()} />
    </section>
  );
}

function ProviderForm({ presets, provider, role, privateAllowed, done }: {
  presets: Preset[];
  provider: Provider | null;
  role: ProviderRole;
  privateAllowed: boolean;
  done: () => void;
}) {
  const [preset, setPreset] = useState(provider?.preset ?? "openai");
  const [baseUrl, setBaseUrl] = useState(provider?.base_url ?? presets.find((p) => p.id === "openai")?.base_url ?? "");
  const [label, setLabel] = useState(provider?.label ?? presets.find((p) => p.id === "openai")?.label ?? "");

  function choose(id: string) {
    setPreset(id);
    const p = presets.find((x) => x.id === id);
    if (p && p.base_url) setBaseUrl(p.base_url);
    if (p) setLabel(p.label);
  }

  async function submit(form: FormData) {
    const input = providerInput(form, provider !== null);
    if (provider) await updateProvider(provider.id, input);
    else await addProvider({ ...input, role });
    toast.success(provider ? "Provider saved" : "Provider added. Test the connection next.");
    done();
  }

  return (
    <div className="mt-7 max-w-lg rounded-lg border border-abyss-3 p-5">
      <h3 className="text-lg font-medium">{provider ? `Edit ${provider.label}` : role === "primary" ? "Add a provider" : "Add a fallback provider"}</h3>
      <RecoveryForm action={provider ? "Save provider" : "Add provider"} submit={submit}>
        <label className="block">
          Provider
          <select className={field} name="preset" value={preset} onChange={(e) => choose(e.target.value)}>
            {presets.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
          </select>
        </label>
        <label className="block">
          Name
          <input className={field} name="label" required maxLength={120} value={label} onChange={(e) => setLabel(e.target.value)} />
        </label>
        <label className="block">
          Base URL
          <input className={field} name="base_url" required type="url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          {preset === "ollama" && !privateAllowed && (
            <span className="mt-1 block text-sm font-normal text-brass">
              A self-hosted server needs the server setting QP_ALLOW_PRIVATE_LLM_URLS=true.
            </span>
          )}
        </label>
        <label className="block">
          API key
          <input className={field + " font-mono"} name="api_key" type="password" autoComplete="off"
            placeholder={provider?.has_key ? `Leave empty to keep ••••${provider.key_last4}` : preset === "ollama" ? "Not needed for Ollama" : ""} />
        </label>
        <label className="block">
          Fast model <span className="font-normal text-mist">(triage, questions)</span>
          <input className={field + " font-mono"} name="fast_model" required defaultValue={provider?.fast_model}
            placeholder="e.g. gpt-4.1-mini" />
        </label>
        <label className="block">
          Strong model <span className="font-normal text-mist">(writing fixes; empty = the fast model)</span>
          <input className={field + " font-mono"} name="strong_model" defaultValue={provider?.strong_model} />
        </label>
        <details className="text-sm font-normal">
          <summary className="cursor-pointer font-medium">Prices (to count spend against the budget)</summary>
          <p className={secondary}>US dollars per million tokens, from your provider’s price list. Left at 0, spend isn’t counted.</p>
          <div className="mt-3 grid grid-cols-2 gap-3">
            {([["fast_input_cost_per_1m", "Fast, input"], ["fast_output_cost_per_1m", "Fast, output"],
              ["strong_input_cost_per_1m", "Strong, input"], ["strong_output_cost_per_1m", "Strong, output"]] as const)
              .map(([name, text]) => (
                <label key={name} className="block font-medium">
                  {text}
                  <input className={field} name={name} type="number" min={0} max={1000} step="0.001"
                    defaultValue={provider ? provider[name] : 0} />
                </label>
              ))}
          </div>
        </details>
        <details className="text-sm font-normal" open={Boolean(provider && limitsText(provider))}>
          <summary className="cursor-pointer font-medium">Rate limits (free tiers)</summary>
          <p className={secondary}>
            Copy them from your provider’s limits page. QuantumPatch then waits for room instead of running into
            “too many requests”: slower, but it keeps working. Leave at 0 for no limit.
          </p>
          <div className="mt-3 grid grid-cols-3 gap-3">
            {([["requests_per_minute", "Requests per minute", 100000], ["tokens_per_minute", "Tokens per minute", 100000000],
              ["max_concurrency", "Calls at once", 64]] as const)
              .map(([name, text, max]) => (
                <label key={name} className="block font-medium">
                  {text}
                  <input className={field} name={name} type="number" min={0} max={max} step="1"
                    defaultValue={provider?.[name] ?? 0} />
                </label>
              ))}
          </div>
        </details>
      </RecoveryForm>
      <button className="mt-3 text-sm text-mist hover:text-vellum" onClick={done}>Cancel</button>
    </div>
  );
}

function Budget({ settings: s, canEdit, done }: { settings: LlmSettings; canEdit: boolean; done: () => void }) {
  async function submit(form: FormData) {
    await setBudget(Number(form.get("monthly_budget_usd") ?? 0));
    toast.success("Budget saved");
    done();
  }
  return (
    <div className="mt-10">
      <h3 className="text-lg font-medium">Monthly AI budget</h3>
      <p className={secondary}>
        When this month’s spend reaches it, scans keep running without AI. 0 means no cap on your own key; this
        server’s AI is always capped at your plan’s {usd(s.budget.plan_budget_usd)}.
      </p>
      {canEdit ? (
        <div className="max-w-xs">
          <RecoveryForm action="Save budget" submit={submit}>
            <label className="block">
              US dollars per month
              <input className={field} name="monthly_budget_usd" type="number" min={0} max={1000000} step="0.01"
                required defaultValue={s.budget.monthly_budget_usd} />
            </label>
          </RecoveryForm>
        </div>
      ) : (
        <p className="mt-3 text-sm">{usd(s.budget.monthly_budget_usd)} per month. Only owners can change it.</p>
      )}
    </div>
  );
}
