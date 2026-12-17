"use client";

import { useContext } from "react";
import Link from "next/link";
import { Building2, Check, ChevronDown, LogOut } from "lucide-react";
import { DropdownMenu as Menu } from "radix-ui";
import { CurrentSession, SessionControls } from "@/components/auth/SessionGate";
import { organizationSettings, personalSettings } from "@/lib/auth-routing";

const panel = "z-50 w-[min(90vw,18rem)] rounded-lg border border-abyss-3 bg-abyss-2 p-1.5 shadow-xl shadow-black/40";
const row = "flex min-h-10 cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-sm outline-none data-[highlighted]:bg-abyss-3 data-[disabled]:opacity-60";

export function UserMenu() {
  const session = useContext(CurrentSession);
  const controls = useContext(SessionControls);
  if (!session?.user || !controls) return null;
  const { user, active_org: org, organizations } = session;
  const name = user.name || user.email;

  return (
    <>
      {org && (
        <Menu.Root>
          <Menu.Trigger
            aria-label={`Switch organization, current organization ${org.name}`}
            className="flex h-9 items-center gap-2 rounded-md border border-abyss-3 px-2.5 text-sm hover:border-lattice"
          >
            <Building2 size={16} className="text-lattice" />
            <span className="hidden max-w-36 truncate lg:block">{org.name}</span>
            <ChevronDown size={14} className="hidden lg:block" />
          </Menu.Trigger>
          <Menu.Portal>
            <Menu.Content align="end" sideOffset={8} className={panel + " max-h-[65dvh] overflow-auto"}>
              <Menu.Label className="px-3 py-2 text-xs text-mist">Organizations</Menu.Label>
              <Menu.RadioGroup value={org.id} onValueChange={(id) => void controls.switchTo(id)}>
                {organizations.map((item) => (
                  <Menu.RadioItem key={item.id} value={item.id} className={row}>
                    <span className="min-w-0 flex-1">
                      <span className="block break-words font-medium">{item.name}</span>
                      <span className="block truncate text-xs text-mist">{item.slug} · {item.role}</span>
                    </span>
                    <Menu.ItemIndicator><Check size={16} className="text-seaglass" /></Menu.ItemIndicator>
                  </Menu.RadioItem>
                ))}
              </Menu.RadioGroup>
            </Menu.Content>
          </Menu.Portal>
        </Menu.Root>
      )}
      <Menu.Root>
        <Menu.Trigger aria-label={`User menu for ${name}`}
          className="grid size-9 shrink-0 place-items-center rounded-full bg-lattice text-sm font-semibold text-abyss hover:brightness-110">
          {Array.from(name.trim())[0]?.toUpperCase()}
        </Menu.Trigger>
        <Menu.Portal>
          <Menu.Content align="end" sideOffset={8} className={panel}>
            <Menu.Label className="break-words px-3 py-2 text-sm font-medium">
              {name}
              {user.name && <span className="block text-xs font-normal text-mist">{user.email}</span>}
              {org && <span className="mt-1 block text-xs text-lattice">{org.name} · {org.role}</span>}
            </Menu.Label>
            <Menu.Separator className="my-1 h-px bg-abyss-3" />
            {[...personalSettings, ...organizationSettings(org?.role)].map(({ href, label }) => (
              <Menu.Item key={href} asChild><Link className={row} href={href}>{label}</Link></Menu.Item>
            ))}
            <Menu.Separator className="my-1 h-px bg-abyss-3" />
            <Menu.Item className={row} disabled={controls.logout.isPending} onSelect={() => controls.logout.mutate()}>
              <LogOut size={15} /> Sign out
            </Menu.Item>
          </Menu.Content>
        </Menu.Portal>
      </Menu.Root>
    </>
  );
}
