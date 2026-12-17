// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useContext, type ReactNode } from "react";
import { LayoutGrid, FolderGit2, ScanSearch, GitPullRequest, Radio, Settings2 } from "lucide-react";
import { CurrentSession } from "@/components/auth/SessionGate";
import { USE_MOCK } from "@/lib/api";

export function WorkspaceNav({ children }: { children: ReactNode }) {
  const path = usePathname();
  const session = useContext(CurrentSession);
  const links = [
    ["/app", "Overview", LayoutGrid],
    ["/app/repos", "Repositories", FolderGit2],
    ["/app/findings", "Findings", ScanSearch],
    ["/app/fixes", "Fixes & PRs", GitPullRequest],
    ["/tls", "TLS endpoints", Radio],
    [
      USE_MOCK ? "/settings/api-keys" : session?.user ? "/settings/account" : "/settings/members",
      "Settings",
      Settings2,
    ],
  ] as const;
  return (
    <div className="min-h-dvh w-full bg-abyss text-vellum lg:grid lg:grid-cols-[13rem_minmax(0,1fr)]">
      <nav aria-label="Workspace" className="border-b border-abyss-3 bg-abyss-2/50 lg:border-r lg:border-b-0">
        <div className="flex gap-1 overflow-x-auto p-2 lg:sticky lg:top-0 lg:flex-col lg:px-3 lg:py-5">
          <span className="mb-5 hidden truncate px-3 font-mono text-xs uppercase tracking-widest text-mist lg:block">
            {session?.active_org?.name ?? "Workspace"}
          </span>
          {links.map(([href, title, Icon]) => (
            <Link
              key={href}
              href={href}
              aria-current={
                path === href || (title === "Settings" && path.startsWith("/settings/")) ? "page" : undefined
              }
              className="flex shrink-0 items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium text-mist transition-colors hover:bg-abyss-3 hover:text-vellum aria-[current=page]:bg-lattice/10 aria-[current=page]:text-lattice"
            >
              <Icon className="size-4" />
              {title}
            </Link>
          ))}
        </div>
      </nav>
      <div className="min-w-0">{children}</div>
    </div>
  );
}
