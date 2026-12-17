// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession } from "@/components/auth/SessionGate";
import { inviteMember, listInvitations, revokeInvitation } from "@/lib/organization";
import { ConfirmAction } from "./ConfirmAction";
import { IssueForm, LoadError, row, secondary } from "./OrganizationControls";

const queryKey = ["invitations"];

export function Invitations() {
  const actor = useContext(CurrentSession)?.active_org?.role;
  const client = useQueryClient();
  const invites = useQuery({ queryKey, queryFn: ({ signal }) => listInvitations(signal), staleTime: 0 });
  const refresh = () => client.invalidateQueries({ queryKey });
  const revoke = useMutation({
    mutationFn: revokeInvitation,
    onSuccess: () => { toast.success("Invitation revoked"); },
    onSettled: refresh,
  });
  if (!actor) return null;

  return (
    <section>
      <h2 className="text-xl font-semibold">Invitations</h2>
      <p className={secondary}>Creating another invitation for the same address replaces its previous link.</p>
      <IssueForm actor={actor} kind="invitation" issue={async (email, role) => {
        const result = await inviteMember(email, role);
        void refresh();
        return {
          value: result.invite_url,
          message: result.email_sent ? `Invitation queued for ${result.email}` : `Share this link privately with ${result.email}`,
        };
      }} />
      <h3 className="mt-9 text-lg font-medium">Pending invitations</h3>
      {invites.isPending ? <p role="status" className={secondary}>Loading invitations…</p> :
        invites.isError ? <LoadError retry={() => void invites.refetch()} /> :
          invites.data.length === 0 ? <p className={secondary}>No pending invitations.</p> : (
            <ul>
              {invites.data.map((invite) => (
                <li key={invite.id} className={row}>
                  <div className="min-w-0">
                    <p className="break-words font-medium">{invite.email}</p>
                    <p className={secondary}>
                      <span className="capitalize">{invite.role}</span> · Expires{" "}
                      <time dateTime={invite.expires_at}>{new Date(invite.expires_at).toLocaleString()}</time>
                    </p>
                  </div>
                  <ConfirmAction label="Revoke" title="Revoke invitation?"
                    description={`The invitation link for ${invite.email} will stop working immediately.`}
                    pending={revoke.isPending} onConfirm={() => revoke.mutate(invite.id)} />
                </li>
              ))}
            </ul>
          )}
    </section>
  );
}
