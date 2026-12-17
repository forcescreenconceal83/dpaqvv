"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { Dialog } from "radix-ui";
import { Copy } from "lucide-react";
import { RecoveryForm } from "@/components/auth/RecoveryForm";
import { field } from "@/components/auth/AuthFields";
import { grantableRoles } from "@/lib/auth-routing";
import type { WorkspaceRole } from "@/types";

export const row = "flex flex-wrap items-center justify-between gap-3 border-b border-abyss-3 py-5";
export const secondary = "mt-1 text-sm text-mist";

export function LoadError({ retry }: { retry: () => void }) {
  return (
    <p role="alert" className="mt-5 text-mist">
      Couldn’t load this list. <button className="text-lattice hover:underline" onClick={retry}>Try again</button>
    </p>
  );
}

export function RoleSelect({ actor, value, onChange, label }: {
  actor: WorkspaceRole;
  value: WorkspaceRole;
  onChange: (role: WorkspaceRole) => void;
  label: string;
}) {
  return (
    <select aria-label={label} value={value} onChange={(e) => onChange(e.target.value as WorkspaceRole)}
      className="h-10 rounded-md border border-mist/60 bg-abyss-2 px-3 text-sm capitalize">
      {grantableRoles(actor).map((role) => <option key={role} value={role}>{role}</option>)}
    </select>
  );
}

const roleHelp: Record<WorkspaceRole, string> = {
  viewer: "Can view scans, findings and reports.",
  developer: "Can run scans, generate fixes and open pull requests.",
  admin: "Can manage repositories, members, invitations and API keys.",
  owner: "Full organization access, including ownership and plan changes.",
};

type Issued = { value: string; message: string };

// The secret stays outside query and mutation caches. Next.js can hide a page
// without discarding its state, so dismiss on hide and ignore late responses.
export function IssueForm({ actor, kind, issue, atLimit }: {
  actor: WorkspaceRole;
  atLimit?: boolean;
  kind: "invitation" | "API key";
  issue: (name: string, role: WorkspaceRole) => Promise<Issued>;
}) {
  const invite = kind === "invitation";
  const [role, setRole] = useState<WorkspaceRole>("developer");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [copy, setCopy] = useState<"ready" | "copied" | "failed">("ready");
  const version = useRef(0);
  const output = useRef<HTMLInputElement>(null);

  useLayoutEffect(() => {
    function clear() {
      version.current++;
      setIssued(null);
    }
    window.addEventListener("pagehide", clear);
    return () => {
      window.removeEventListener("pagehide", clear);
      clear();
    };
  }, []);

  async function submit(data: FormData) {
    const current = version.current;
    const result = await issue(String(data.get("name")).trim(), role);
    if (current !== version.current) return;
    setRole("developer");
    setCopy("ready");
    setIssued(result);
  }

  async function copyValue() {
    if (!issued) return;
    try {
      await navigator.clipboard.writeText(issued.value);
      setCopy("copied");
    } catch {
      output.current?.select();
      setCopy("failed");
    }
  }

  if (issued) {
    const label = invite ? "Invitation link" : "API key";
    return (
      <Dialog.Root open onOpenChange={(open) => { if (!open) setIssued(null); }}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-50 bg-black/70" />
          <Dialog.Content onInteractOutside={(event) => event.preventDefault()}
            className="fixed top-1/2 left-1/2 z-50 w-[min(92vw,30rem)] -translate-1/2 rounded-lg border border-abyss-3 bg-abyss-2 p-6">
            <Dialog.Title className="break-words text-lg font-medium">{issued.message}</Dialog.Title>
            <Dialog.Description className={secondary}>Copy this {invite ? "invitation link" : "API key"} now. You won’t be able to view it again.</Dialog.Description>
            <input ref={output} className={field + " font-mono text-sm"} aria-label={label}
              readOnly autoComplete="off" value={issued.value} onFocus={(e) => e.target.select()} />
            <div className="mt-4 flex items-center justify-between gap-3 text-sm">
              <button className="flex items-center gap-2 text-lattice" onClick={copyValue}>
                <Copy size={15} /> {copy === "copied" ? "Copied" : "Copy " + (invite ? "link" : "key")}
              </button>
              <button className="rounded border border-mist/60 px-3 py-1.5" onClick={() => setIssued(null)}>Done</button>
            </div>
            {copy === "failed" && <p role="alert" className="mt-2 text-sm text-brass">Select the text and copy it manually.</p>}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    );
  }
  if (atLimit) return <p className="mt-5 text-sm text-brass">Your plan’s active key limit is reached. Revoke a key before creating another.</p>;
  return (
    <div className="max-w-lg">
      <RecoveryForm action={invite ? "Create invitation" : "Create API key"} submit={submit}>
        <label className="block">
          {invite ? "Email address" : "Key name"}
          <input className={field} name="name" required type={invite ? "email" : "text"}
            autoComplete="off" minLength={invite ? undefined : 2} maxLength={invite ? 320 : 80}
            pattern={invite ? undefined : ".*\\S.*\\S.*"} />
        </label>
        <div className="flex items-center justify-between gap-3">
          Role
          <RoleSelect actor={actor} value={role} onChange={setRole} label="Role" />
        </div>
        <p className="text-sm font-normal text-mist">{roleHelp[role]}</p>
      </RecoveryForm>
    </div>
  );
}
