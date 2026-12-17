"use client";

import { useContext, type ReactNode } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AppHeader } from "@/components/app/AppHeader";
import { CurrentSession } from "@/components/auth/SessionGate";
import { USE_MOCK } from "@/lib/api";
import { isPersonalSettings, organizationSettings, personalSettings } from "@/lib/auth-routing";

export default function SettingsLayout({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const session = useContext(CurrentSession);
  const org = session?.active_org;
  const organization = organizationSettings(org?.role);
  const allowed = isPersonalSettings(pathname)
    ? Boolean(session?.user)
    : (USE_MOCK && pathname === "/settings/api-keys") || organization.some(({ href }) => href === pathname);

  function item({ href, label }: { href: string; label: string }) {
    return (
      <Link key={href} href={href} aria-current={pathname === href ? "page" : undefined}
        className="rounded-md px-3 py-2 text-sm font-medium text-mist hover:text-vellum aria-[current=page]:bg-abyss-3 aria-[current=page]:text-lattice">
        {label}
      </Link>
    );
  }

  return (
    <>
      <AppHeader />
      <main className="mx-auto w-full max-w-5xl px-5 py-10 sm:px-8 sm:py-14">
        <h1 className="text-3xl font-semibold tracking-tight">Settings</h1>
        <div className="mt-7 grid gap-8 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-12">
          <nav aria-label="Settings" className="flex min-w-0 flex-wrap gap-1 self-start sm:flex-col">
            {session?.user && personalSettings.map(item)}
            {org && (
              <>
                <span className="mt-3 w-full break-words border-t border-abyss-3 px-3 pt-4 pb-1 text-sm font-semibold">
                  {org.name}
                </span>
                {organization.map(item)}
              </>
            )}
          </nav>
          <div className="min-w-0">
            {allowed ? children : (
              <p role="alert" className="text-mist">
                {org && !isPersonalSettings(pathname)
                  ? "Only organization owners and admins can manage invitations, API keys and AI providers."
                  : "Sign in to an account with access to these settings."}
              </p>
            )}
          </div>
        </div>
      </main>
    </>
  );
}
