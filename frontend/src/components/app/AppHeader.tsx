"use client";

import { useContext } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useQuery } from "@tanstack/react-query";
import { DropdownMenu } from "radix-ui";
import { ChevronDown, History, Loader2 } from "lucide-react";
import { api, USE_MOCK } from "@/lib/api";
import { UserMenu } from "./UserMenu";
import { CurrentSession } from "@/components/auth/SessionGate";
import { fmtRelative, repoSlug, scoreColor, STATUS_LABEL } from "@/lib/format";
import type { ScanStatus } from "@/types";

export function LogoMark({ size = 22 }: { size?: number }) {
  // A 4×4 lattice of points inside an orbit; one point is patched (seaglass).
  const pts = [4.5, 9.5, 14.5, 19.5];
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="11.2" stroke="var(--color-lattice)" strokeOpacity="0.45" strokeWidth="0.9" />
      {pts.map((x) =>
        pts.map((y) => {
          const d = Math.hypot(x - 12, y - 12);
          if (d > 10) return null;
          const patched = x === 14.5 && y === 9.5;
          return (
            <circle
              key={`${x}-${y}`}
              cx={x}
              cy={y}
              r={patched ? 2.1 : 1.35}
              fill={patched ? "var(--color-seaglass)" : "var(--color-lattice)"}
              fillOpacity={patched ? 1 : 0.85}
            />
          );
        }),
      )}
    </svg>
  );
}

export function StatusDot({ status }: { status: ScanStatus }) {
  const running = !["done", "error"].includes(status);
  const color =
    status === "error" ? "bg-breach" : status === "done" ? "bg-seaglass" : "bg-lattice";
  return (
    <span className="relative inline-flex size-2">
      {running && <span className={`absolute inset-0 animate-ping rounded-full ${color} opacity-60`} />}
      <span className={`relative inline-flex size-2 rounded-full ${color}`} />
    </span>
  );
}

export function AppHeader({
  repoUrl,
  status,
  scanId,
}: {
  repoUrl?: string;
  status?: ScanStatus;
  scanId?: string;
}) {
  const session = useContext(CurrentSession);
  const router = useRouter();

  const showHistory = !session || Boolean(session.active_org);
  const history = useQuery({
    queryKey: ["scans"],
    queryFn: api.listScans,
    refetchInterval: 8000,
    enabled: showHistory,
  });

  return (
    <header className="sticky top-0 z-30 border-b border-abyss-3 bg-abyss/85 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-[1400px] items-center gap-3 px-4 sm:gap-5 sm:px-6">
        <Link href="/" aria-label="QuantumPatch home" className="flex shrink-0 items-center gap-2 font-semibold tracking-tight">
          <LogoMark />
          <span className="hidden md:inline">QuantumPatch</span>
        </Link>

        {repoUrl && (
          <div className="hidden min-w-0 items-center gap-2.5 md:flex border-l border-abyss-3 pl-3 sm:pl-5">
            {status && <StatusDot status={status} />}
            <span className="truncate font-mono text-sm text-vellum/90">{repoSlug(repoUrl)}</span>
            {status && (
              <span className="hidden shrink-0 font-mono text-xs text-mist md:inline">
                {STATUS_LABEL[status]}
              </span>
            )}
          </div>
        )}

        <div className="ml-auto flex items-center gap-2">
          <span
            className={`hidden rounded-full border px-2.5 py-0.5 font-mono text-[11px] xl:inline ${
              USE_MOCK ? "border-brass/40 text-brass" : "border-seaglass/40 text-seaglass"
            }`}
            title={USE_MOCK ? "Running on mock data" : "Connected to live engine"}
          >
            {USE_MOCK ? "mock data" : "live engine"}
          </span>

          {showHistory && <DropdownMenu.Root>
            <DropdownMenu.Trigger aria-label="Scan history" className="flex items-center gap-1.5 rounded-md border border-abyss-3 px-2.5 py-1.5 text-sm text-vellum/90 outline-none hover:border-lattice/50 focus-visible:border-lattice">
              <History className="size-4 text-mist" />
              <span className="hidden sm:inline">History</span>
              <ChevronDown className="size-3.5 text-mist" />
            </DropdownMenu.Trigger>
            <DropdownMenu.Portal>
              <DropdownMenu.Content
                align="end"
                sideOffset={8}
                className="z-50 w-[min(92vw,380px)] rounded-lg border border-abyss-3 bg-abyss-2/95 p-1.5 shadow-2xl shadow-black/50 backdrop-blur-md"
              >
                <DropdownMenu.Label className="px-2.5 py-1.5 font-mono text-[11px] text-mist">
                  Scan history · replays instantly
                </DropdownMenu.Label>
                {history.isPending && (
                  <div className="flex items-center gap-2 px-2.5 py-3 text-sm text-mist">
                    <Loader2 className="size-4 animate-spin" /> Loading…
                  </div>
                )}
                {history.isError && (
                  <div className="px-2.5 py-3 text-sm text-breach">Couldn’t load history.</div>
                )}
                {history.data?.length === 0 && (
                  <div className="px-2.5 py-3 text-sm text-mist">No scans yet.</div>
                )}
                {history.data?.map((s) => (
                  <DropdownMenu.Item
                    key={s.id}
                    onSelect={() => router.push(`/scan/${s.id}`)}
                    className={`flex cursor-pointer items-center gap-3 rounded-md px-2.5 py-2 outline-none data-[highlighted]:bg-abyss-3 ${
                      s.id === scanId ? "bg-abyss-3/60" : ""
                    }`}
                  >
                    <StatusDot status={s.status} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-mono text-[13px]">{repoSlug(s.repo_url)}</div>
                      <div className="text-xs text-mist">
                        {s.status === "error" ? s.error_message : fmtRelative(s.created_at)}
                      </div>
                    </div>
                    {s.before_score != null && (
                      <div className="shrink-0 font-mono text-sm tabular-nums">
                        <span style={{ color: scoreColor(s.before_score) }}>{Math.round(s.before_score)}</span>
                        {s.after_score != null && (
                          <>
                            <span className="text-mist"> → </span>
                            <span style={{ color: scoreColor(s.after_score) }}>{Math.round(s.after_score)}</span>
                          </>
                        )}
                      </div>
                    )}
                  </DropdownMenu.Item>
                ))}
                <DropdownMenu.Separator className="my-1 h-px bg-abyss-3" />
                <DropdownMenu.Item
                  onSelect={() => router.push("/#launch")}
                  className="cursor-pointer rounded-md px-2.5 py-2 text-sm text-signal outline-none data-[highlighted]:bg-abyss-3"
                >
                  New scan
                </DropdownMenu.Item>
              </DropdownMenu.Content>
            </DropdownMenu.Portal>
          </DropdownMenu.Root>}
          <UserMenu />
        </div>
      </div>
    </header>
  );
}
