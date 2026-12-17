// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useState } from "react";
import { CARDS } from "./cards";

const SWAPS = CARDS.filter((c) => c.kind !== "fp");

/**
 * A slim glass strip cycling through real migrations (legacy → post-quantum),
 * echoing the card flips in the 3D ring. Static under reduced motion.
 */
export function HeroSwap() {
  const [i, setI] = useState(0);

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const id = window.setInterval(() => setI((n) => (n + 1) % SWAPS.length), 2800);
    return () => window.clearInterval(id);
  }, []);

  const s = SWAPS[i];
  const verified = s.kind === "tier1";

  return (
    <div className="lp-swap" aria-label="Example migrations QuantumPatch makes">
      <span className="lp-swap__live" aria-hidden />
      <div key={i} className="lp-swap__row">
        <span className="lp-swap__file">
          {s.file}:{s.line}
        </span>
        <span className="lp-swap__from">{s.algo}</span>
        <svg className="lp-swap__arrow" viewBox="0 0 24 10" aria-hidden>
          <path d="M0 5h21M17 1l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.4" />
        </svg>
        <span className={verified ? "lp-swap__to lp-swap__to--ok" : "lp-swap__to lp-swap__to--review"}>
          {s.target}
        </span>
        <span className={verified ? "lp-swap__status lp-swap__status--ok" : "lp-swap__status"}>
          {verified ? "✓ verified" : "needs review"}
        </span>
      </div>
    </div>
  );
}
