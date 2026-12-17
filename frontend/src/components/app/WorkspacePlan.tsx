// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import { useWorkspaceAccess } from "./useWorkspaceAccess";
import { useContext, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Dialog } from "radix-ui";
import { Building2, Check, KeyRound, SlidersHorizontal, X } from "lucide-react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { toastError } from "@/app/providers";
import type { CreateOrgResponse, PlanTier } from "@/types";
import { SessionControls } from "@/components/auth/SessionGate";
import { useRefreshWorkspace } from "./useRefreshWorkspace";
export function WorkspacePlan() {
  const { manage, planAdmin } = useWorkspaceAccess();
  const invalidateAll = useRefreshWorkspace();
  const controls = useContext(SessionControls);

  const [workspaceModalOpen, setWorkspaceModalOpen] = useState(false);
  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgSlug, setNewOrgSlug] = useState("");
  const [newOrgPlan, setNewOrgPlan] = useState<PlanTier>("free");
  const [provisionedOrg, setProvisionedOrg] = useState<CreateOrgResponse | null>(null);
  const orgQ = useQuery({
    queryKey: ["current-org"],
    queryFn: () => api.getCurrentOrg(),
  });
  const plansQ = useQuery({
    queryKey: ["plans"],
    queryFn: () => api.getPlans(),
  });
  const upgradePlanMut = useMutation({
    mutationFn: (plan: PlanTier) => api.updateOrgPlan(plan),
    onSuccess: (res) => {
      toast.success(`Workspace switched to ${res.organization.plan.toUpperCase()} plan`);
      invalidateAll();
    },
    onError: toastError,
  });

  const createOrgMut = useMutation({
    mutationFn: () =>
      api.createOrg({
        name: newOrgName.trim(),
        slug:
          newOrgSlug.trim() ||
          newOrgName
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, "-")
            .replace(/^-|-$/g, ""),
        plan: newOrgPlan,
      }),
    onSuccess: (res) => {
      setProvisionedOrg(res);
      void controls?.refresh();
      setNewOrgName("");
      setNewOrgSlug("");
      toast.success(`Provisioned organization "${res.organization.name}"`);
    },
    onError: toastError,
  });

  const org = orgQ.data?.organization;
  return (
    <>
      {" "}
      <button
        type="button"
        onClick={() => setWorkspaceModalOpen(true)}
        className="inline-flex items-center gap-1.5 rounded-md border border-abyss-3 bg-abyss px-3.5 py-2 text-sm text-vellum/90 transition-colors hover:border-lattice/50"
      >
        <SlidersHorizontal className="size-4 text-lattice" />
        Workspace plan
      </button>
      <Dialog.Root open={workspaceModalOpen} onOpenChange={setWorkspaceModalOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-40 bg-black/65 backdrop-blur-[2px]" />
          <Dialog.Content
            className="qp-scroll fixed left-1/2 top-1/2 z-50 max-h-[88dvh] w-[95vw] max-w-3xl -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-xl border border-abyss-3 bg-abyss p-6 shadow-2xl outline-none"
            aria-describedby={undefined}
          >
            <div className="flex items-center justify-between border-b border-abyss-3 pb-3">
              <Dialog.Title className="font-display text-lg font-semibold text-vellum">
                Workspace plan
              </Dialog.Title>
              <Dialog.Close
                aria-label="Close plan"
                className="rounded p-1 text-mist hover:bg-abyss-3 hover:text-vellum"
              >
                <X className="size-4" />
              </Dialog.Close>
            </div>

            {/* Plan Switcher */}
            <div className="mt-5">
              <h3 className="text-sm font-medium text-vellum">Workspace Plan Quota</h3>
              <p className="mt-0.5 text-xs text-mist">
                {planAdmin
                  ? "Switch plan tier immediately to adjust repository caps, private repository access, and monthly AI triage budget."
                  : "Plans are set by this server's administrator. Ask them to change yours."}
              </p>
              <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                {(plansQ.data ?? []).map((planDef) => {
                  const active = org?.plan === planDef.id;
                  return (
                    <div
                      key={planDef.id}
                      className={`flex flex-col justify-between rounded-lg border p-3.5 ${
                        active ? "border-seaglass bg-seaglass/[0.06]" : "border-abyss-3 bg-abyss-2/60"
                      }`}
                    >
                      <div>
                        <div className="flex items-center justify-between">
                          <span className="font-display font-semibold text-vellum">{planDef.name}</span>
                          {active && <Check className="size-4 text-seaglass" />}
                        </div>
                        <div className="mt-1 font-mono text-xs text-lattice">
                          {planDef.max_repos >= 10000 ? "Unlimited" : planDef.max_repos} repos · $
                          {planDef.monthly_llm_budget_usd}/mo
                        </div>
                        <ul className="mt-2.5 space-y-1 text-[11px] text-mist">
                          {planDef.features.slice(0, 3).map((feat) => (
                            <li key={feat}>• {feat}</li>
                          ))}
                        </ul>
                      </div>
                      <button
                        type="button"
                        disabled={!planAdmin || active || upgradePlanMut.isPending}
                        onClick={() => upgradePlanMut.mutate(planDef.id)}
                        className={`mt-3 w-full rounded py-1.5 text-xs font-medium ${
                          active
                            ? "border border-seaglass/40 text-seaglass"
                            : "border border-abyss-3 bg-abyss text-vellum hover:border-lattice/50"
                        }`}
                      >
                        {active ? "Active Plan" : `Select ${planDef.name}`}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>

            {manage && (
              <Link
                href="/settings/api-keys"
                onClick={() => setWorkspaceModalOpen(false)}
                className="mt-6 inline-flex items-center gap-2 text-sm text-lattice hover:underline"
              >
                <KeyRound size={16} /> Manage API keys
              </Link>
            )}

            {/* Provision New Tenant Workspace */}
            {manage && (
              <div className="mt-7 border-t border-abyss-3 pt-5">
                <h3 className="flex items-center gap-1.5 text-sm font-medium text-vellum">
                  <Building2 className="size-4 text-seaglass" /> Provision New Tenant Workspace
                </h3>
                <p className="mt-0.5 text-xs text-mist">
                  Create an isolated organization tenant with its own repository inventory, scans, and
                  suppressions.
                </p>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (newOrgName.trim()) createOrgMut.mutate();
                  }}
                  className="mt-3 flex flex-wrap items-center gap-2"
                >
                  <input
                    type="text"
                    aria-label="Organization name"
                    value={newOrgName}
                    onChange={(e) => {
                      const val = e.target.value;
                      setNewOrgName(val);
                      setNewOrgSlug(
                        val
                          .toLowerCase()
                          .replace(/[^a-z0-9]+/g, "-")
                          .replace(/^-|-$/g, ""),
                      );
                    }}
                    placeholder="Organization name (e.g. Acme Financial)"
                    className="min-w-[190px] flex-1 rounded-md border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                  />
                  <input
                    type="text"
                    aria-label="Organization slug"
                    value={newOrgSlug}
                    onChange={(e) => setNewOrgSlug(e.target.value)}
                    placeholder="slug"
                    className="w-36 rounded-md border border-abyss-3 bg-abyss-2 px-3 py-1.5 font-mono text-xs text-vellum outline-none focus:border-lattice"
                  />
                  {planAdmin && (
                    <select
                      aria-label="Organization plan"
                      value={newOrgPlan}
                      onChange={(e) => setNewOrgPlan(e.target.value as PlanTier)}
                      className="rounded-md border border-abyss-3 bg-abyss-2 px-2.5 py-1.5 text-sm text-vellum outline-none focus:border-lattice"
                    >
                      <option value="free">Free</option>
                      <option value="pro">Pro</option>
                      <option value="team">Team</option>
                      <option value="enterprise">Enterprise</option>
                    </select>
                  )}
                  <button
                    type="submit"
                    disabled={createOrgMut.isPending || newOrgName.trim().length < 2}
                    className="rounded-md bg-seaglass px-3.5 py-1.5 text-sm font-medium text-abyss disabled:opacity-50"
                  >
                    Create Workspace
                  </button>
                </form>

                {provisionedOrg && (
                  <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-seaglass/40 bg-seaglass/10 px-3 py-2.5 text-xs">
                    <div>
                      <div className="font-medium text-vellum">
                        {provisionedOrg.organization.name} ({provisionedOrg.organization.slug})
                      </div>
                      {provisionedOrg.api_key && (
                        <div className="font-mono text-seaglass">Owner Key: {provisionedOrg.api_key.token}</div>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </>
  );
}
