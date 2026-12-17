// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Popover } from "radix-ui";
import { ChevronDown, Search } from "lucide-react";
import {
  dimensions,
  findingsParams,
  findingsUrl,
  labelFor,
  options,
  sorts,
  type FindingsPage,
} from "@/lib/findings";
import { FindingRows } from "./FindingRows";
import { Suppressions } from "./Suppressions";
import { useOrgFindings } from "./useOrgFindings";

const control =
  "rounded-lg border border-abyss-3 bg-abyss-2 px-3 py-2 text-sm hover:border-lattice/60 disabled:opacity-40";
function Filters({ params, page }: { params: URLSearchParams; page?: FindingsPage }) {
  // Read the newest URL even if two checkboxes change before React finishes rendering.
  const change = (key: Parameters<typeof findingsUrl>[1], value: string) =>
    window.history.pushState(null, "", findingsUrl(findingsParams(window.location.search), key, value));
  const repos = new Map(page?.repositories.map((r) => [r.key, r.name]));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <form
          className="flex min-w-0 grow"
          onSubmit={(e) => {
            e.preventDefault();
            change("q", String(new FormData(e.currentTarget).get("q")).trim());
          }}
        >
          <input
            key={params.get("q")}
            name="q"
            maxLength={200}
            aria-label="Search findings"
            defaultValue={params.get("q") ?? ""}
            placeholder="Search file path or algorithm"
            className={control + " min-w-0 grow rounded-r-none"}
          />
          <button className={control + " rounded-l-none"} aria-label="Search">
            <Search size={16} />
          </button>
        </form>
        <select
          className={control}
          aria-label="Sort findings"
          value={params.get("sort") ?? "risk"}
          onChange={(e) => change("sort", e.target.value)}
        >
          {sorts.map((s) => (
            <option key={s} value={s}>
              Sort by {s}
            </option>
          ))}
        </select>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {dimensions.map((key) => {
          const active = params.getAll(key);
          const counts = page?.facets[key] ?? {};
          const values = new Set([
            ...(key === "repo" ? repos.keys() : key === "algorithm" ? Object.keys(counts) : options[key]),
            ...active,
          ]);
          const name = key === "repo" ? "Repository" : key[0].toUpperCase() + key.slice(1);
          return (
            <Popover.Root key={key}>
              <Popover.Trigger
                className={control + " flex items-center gap-2 " + (active.length ? "text-lattice" : "text-mist")}
              >
                {name}
                {active.length ? " (" + active.length + ")" : ""}
                <ChevronDown size={14} />
              </Popover.Trigger>
              <Popover.Portal>
                <Popover.Content
                  align="start"
                  sideOffset={5}
                  collisionPadding={8}
                  aria-label={name}
                  className="z-40 max-h-72 max-w-[90vw] min-w-48 overflow-auto rounded-xl border border-abyss-3 bg-abyss-2 p-2 text-sm text-vellum shadow-xl"
                >
                  {Array.from(values, (v) => (
                    <label
                      key={v}
                      className="flex cursor-pointer items-center gap-3 rounded-md p-2 hover:bg-abyss-3"
                    >
                      <input
                        type="checkbox"
                        checked={active.includes(v)}
                        onChange={() => change(key, v)}
                        className="accent-lattice"
                      />
                      <span className="break-all">{key === "repo" ? (repos.get(v) ?? v) : labelFor(key, v)}</span>
                      <span className="ml-auto font-mono text-mist">{counts[v] ?? 0}</span>
                    </label>
                  ))}
                  {!values.size && <p className="p-2 text-mist">No options</p>}
                </Popover.Content>
              </Popover.Portal>
            </Popover.Root>
          );
        })}
        <Link className="px-2 text-sm text-lattice hover:underline" href="/app/findings?status=all">
          Clear filters
        </Link>
      </div>
      <div className="flex flex-wrap gap-2">
        {dimensions.flatMap((k) =>
          params.getAll(k).map((v) => (
            <button
              key={k + v}
              onClick={() => change(k, v)}
              className="max-w-full truncate rounded-full bg-lattice/10 px-3 py-1 text-xs text-lattice"
            >
              {k === "repo" ? (repos.get(v) ?? v) : labelFor(k, v)} · {page?.facets[k][v] ?? "…"} ×
            </button>
          )),
        )}
        {params.has("q") && (
          <button className="text-sm text-lattice" onClick={() => change("q", "")}>
            Clear search ×
          </button>
        )}
      </div>
    </div>
  );
}

export function Findings() {
  const params = findingsParams(useSearchParams().toString());
  const result = useOrgFindings(params.toString());
  const page = result.data;
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-3xl font-semibold tracking-tight">Findings</h1>
        <p className="mt-2 text-sm text-mist">
          Latest completed scan from each repository. Select an algorithm to inspect the evidence or a repository
          to open its scan.
        </p>
      </div>
      <Filters params={params} page={page} />
      {result.isError ? (
        <p role="alert">
          Could not load findings.{" "}
          <button className="text-lattice" onClick={() => result.refetch()}>
            Retry
          </button>
        </p>
      ) : !page ? (
        <p role="status">Loading findings…</p>
      ) : !page.repositories.length ? (
        <p>
          No completed scans yet.{" "}
          <Link href="/app/repos" className="text-lattice">
            Go to Repositories
          </Link>
        </p>
      ) : (
        <>
          {page.items.length ? (
            <FindingRows items={page.items} />
          ) : (
            <p>
              No matching findings.{" "}
              <Link className="text-lattice" href="/app/findings?status=all">
                Show all findings
              </Link>
            </p>
          )}
          <div className="flex flex-wrap items-center gap-4 text-sm text-mist">
            <span aria-live="polite">
              {page.items.length ? page.offset + 1 + "–" + (page.offset + page.items.length) + " of " : ""}
              {page.total} findings
            </span>
            {page.offset > 0 && (
              <Link
                className={control}
                href={findingsUrl(params, "offset", String(Math.max(0, page.offset - page.limit)))}
              >
                Previous
              </Link>
            )}
            {page.total > page.offset + page.limit && (
              <Link className={control} href={findingsUrl(params, "offset", String(page.offset + page.limit))}>
                Next
              </Link>
            )}
          </div>
        </>
      )}
      <details className="border-t border-abyss-3 pt-4">
        <summary className="mb-3 cursor-pointer text-sm text-lattice">
          Manage suppressions and accepted risks
        </summary>
        <Suppressions />
      </details>
    </div>
  );
}
