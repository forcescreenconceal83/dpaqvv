// free signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useContext, useState } from "react";
import Link from "next/link";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CurrentSession, SessionControls } from "@/components/auth/SessionGate";
import { canManageMember, grantableRoles } from "@/lib/auth-routing";
import { changeRole, leaveOrganization, listMembers, removeMember, type Member } from "@/lib/organization";
import { notifySessionChange } from "@/lib/session-events";
import type { WorkspaceRole } from "@/types";
import { ConfirmAction } from "./ConfirmAction";
import { LoadError, RoleSelect, row, secondary } from "./OrganizationControls";

const queryKey = ["members"];

export function Members() {
  const session = useContext(CurrentSession);
  const controls = useContext(SessionControls);
  const actor = session?.active_org?.role;
  const client = useQueryClient();
  const members = useQuery({ queryKey, queryFn: ({ signal }) => listMembers(signal), staleTime: 0 });
  const update = useMutation({
    mutationFn: async ({ member, role }: { member: Member; role?: WorkspaceRole }) => {
      if (role) return changeRole(member.user_id, role);
      return member.user_id === session?.user?.id ? leaveOrganization() : removeMember(member.user_id);
    },
    onSuccess: async (_, { member, role }) => {
      if (member.user_id === session?.user?.id) {
        notifySessionChange();
        if (!role) {
          window.location.replace("/app");
          return;
        }
        await controls?.refresh();
      }
      toast.success(role ? "Role updated" : "Member removed");
    },
    onSettled: () => client.invalidateQueries({ queryKey }),
  });
  if (!actor) return null;
  const owners = members.data?.filter((member) => member.role === "owner").length ?? 0;
  return (
    <section>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-semibold">Members</h2>
        {grantableRoles(actor).length > 0 && (
          <Link href="/settings/invites" className="text-sm font-medium text-lattice hover:underline">Invite someone</Link>
        )}
      </div>
      {members.isPending ? <p role="status" className={secondary}>Loading members…</p> :
        members.isError ? <LoadError retry={() => void members.refetch()} /> : (
          <ul>
            {members.data.map((member) => {
              const self = member.user_id === session?.user?.id;
              const manage = canManageMember(actor, member.role, owners);
              const lastOwner = member.role === "owner" && owners === 1;
              return (
                <li key={member.user_id} className={row}>
                  <div className="min-w-0 flex-1 basis-44 break-words">
                    <p className="font-medium">{member.name || member.email}{self && " (you)"}</p>
                    {member.name && <p className={secondary}>{member.email}</p>}
                    {!member.is_active && <p className="text-sm text-brass">Deactivated</p>}
                    {lastOwner && self && <p className={secondary}>Make another member an owner before leaving or changing your role.</p>}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    {manage ? (
                      <EditRole key={member.role} actor={actor} member={member} pending={update.isPending}
                        save={(role) => update.mutate({ member, role })} />
                    ) : <span className="text-sm capitalize text-mist">{member.role}</span>}
                    {(manage || (self && !lastOwner)) && (
                      <ConfirmAction label={self ? "Leave" : "Remove"} pending={update.isPending}
                        title={self ? "Leave this organization?" : "Remove member?"}
                        description={self ? "You’ll lose access immediately and need a new invitation to return." :
                          `${member.email} will lose access to this organization immediately. Their account will stay active.`}
                        onConfirm={() => update.mutate({ member })} />
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
    </section>
  );
}

function EditRole({ actor, member, pending, save }: {
  actor: WorkspaceRole;
  member: Member;
  pending: boolean;
  save: (role: WorkspaceRole) => void;
}) {
  const [role, setRole] = useState(member.role);
  return (
    <>
      <RoleSelect actor={actor} value={role} onChange={setRole} label={`Role for ${member.email}`} />
      {role !== member.role && (
        <ConfirmAction label="Save role" title="Change member role?" pending={pending}
          description={`Change ${member.email} from ${member.role} to ${role}? Their permissions will change immediately.`}
          onConfirm={() => save(role)} />
      )}
    </>
  );
}
