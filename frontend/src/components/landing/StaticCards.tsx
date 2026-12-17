// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
import { CARDS } from "./cards";

/**
 * Reduced-motion / no-WebGL stand-in for the 3D ring: a still fan of the
 * same glass cards. `fixed` shows them after the fix (front → result).
 */
export function StaticCards({ fixed = false, className = "" }: { fixed?: boolean; className?: string }) {
  const picks = [0, 1, 3, 4, 6];
  return (
    <div className={`lp-fan ${className}`} aria-hidden>
      {picks.map((idx, i) => {
        const c = CARDS[idx];
        const tone = fixed ? (c.kind === "tier1" ? "seaglass" : "lattice") : "brass";
        return (
          <div key={idx} className="lp-fan__card" data-tone={tone} style={{ "--i": i - 2 } as React.CSSProperties}>
            <span className="lp-fan__file">
              {fixed ? `${c.algo} →` : `${c.file}:${c.line}`}
            </span>
            <span className="lp-fan__algo">{fixed ? c.target : c.algo}</span>
            <span className="lp-fan__note">{fixed ? c.result : c.note}</span>
          </div>
        );
      })}
    </div>
  );
}
