import { Check, HelpCircle, X } from "lucide-react";
import type { Finding } from "@/types";
import { checklist, savedChangeId, supportsTier2Change } from "@/lib/tier2";

const states = {
  met: [Check, "Met", "text-seaglass"],
  unmet: [X, "Unmet", "text-breach"],
  unknown: [HelpCircle, "Unknown", "text-brass"],
} as const;

export function Tier2Checklist({ finding: f }: { finding: Finding }) {
  if (!supportsTier2Change(f)) return null;
  const { checks, blockers, ready, policy, openssl } = checklist(f);
  const v = f.verification_json;
  const saved = savedChangeId(f);
  return (
    <section
      aria-labelledby="preconditions-title"
      className="rounded-xl border border-abyss-3 bg-abyss-2/60 p-4 sm:p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="preconditions-title" className="font-medium">
          {saved ? "Migration checks" : "Before this can be applied automatically"}
        </h3>
        {checks.length > 0 && (
          <span className={"font-mono text-xs " + (ready ? "text-seaglass" : "text-brass")}>
            {checks.length - blockers.length} of {checks.length} met
          </span>
        )}
      </div>
      {f.tier2_reason && <p className="mt-2 text-sm leading-relaxed text-mist">{f.tier2_reason}</p>}
      <ul className="mt-3 divide-y divide-abyss-3">
        {checks.map((c, i) => {
          const [Icon, label, tone] = states[c.status];
          return (
            <li key={c.id + i} className="flex items-start gap-3 py-3 text-sm">
              <Icon aria-hidden className={"mt-0.5 size-4 shrink-0 " + tone} />
              <div className="min-w-0 grow break-words">
                <div className="flex flex-wrap justify-between gap-1">
                  <span className="font-medium">{c.label}</span>
                  <span className={"text-xs " + tone}>{label}</span>
                </div>
                {c.detail && <p className="mt-1 text-mist">{c.detail}</p>}
                {c.status !== "met" && c.unlock && <p className="mt-1 text-lattice">{c.unlock}</p>}
              </div>
            </li>
          );
        })}
      </ul>
      {!checks.length && !saved && (
        <p className="text-sm text-mist">No checks recorded. Rescan to check eligibility.</p>
      )}
      {ready && !saved && !v.skipped && !v.reverted && !v.tier2_auto && !v.tier2_agent && (
        <p className="mt-2 text-sm text-seaglass">Ready for verification on the next fix run.</p>
      )}
      {(policy || openssl) && (
        <div className="mt-2 rounded-lg border border-abyss-3 bg-abyss p-3 text-sm">
          <p className="text-mist">
            {openssl
              ? "Only add this setting if openssl version on the server reports 3.5 or newer."
              : "To opt in to Tier 2 pull requests, update your repository policy."}
          </p>
          <p className="mt-3 font-mono text-xs text-mist">quantumpatch.yaml</p>
          <pre className="mt-1 overflow-auto text-lattice">
            {openssl ? 'tier2:\n  runtime:\n    openssl: "3.5"' : "tier2:\n  auto_pr: true"}
          </pre>
        </div>
      )}
    </section>
  );
}
