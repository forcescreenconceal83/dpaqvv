"use client";

import { useEffect, useRef, useState } from "react";

type Props = {
  /** True once the scene has rendered its first frame (or we're in static mode). */
  ready: boolean;
  /** Fires as the loader starts to leave, so the ring can fly in behind it. */
  onDone: () => void;
};

/**
 * Circular hatch dial counting 0 to 100 while WebGL spins up.
 * Rendered on the server so it covers the first paint; hidden by CSS for
 * reduced motion, and a CSS failsafe removes it if JS never runs.
 */
export function Loader({ ready, onDone }: Props) {
  const numRef = useRef<HTMLSpanElement>(null);
  const dialRef = useRef<HTMLDivElement>(null);
  const readyRef = useRef(ready);
  const doneRef = useRef(onDone);
  const [phase, setPhase] = useState<"count" | "exit" | "gone">("count");

  useEffect(() => {
    readyRef.current = ready;
    doneRef.current = onDone;
  });

  useEffect(() => {
    if (phase !== "count") return;
    const start = performance.now();
    // Coming back from the app header ("New scan") should not replay the intro.
    const skip = window.location.hash === "#launch";
    let shown = 0;
    let raf = 0;
    let exitTimer = 0;
    const tick = (now: number) => {
      const elapsed = now - start;
      const cap = skip || readyRef.current || elapsed > 2400 ? 100 : 91;
      const target = Math.min(cap, (elapsed / (skip ? 120 : 1100)) * 100);
      shown += (target - shown) * 0.2;
      if (target >= 100 && shown > 99.4) shown = 100;
      const v = Math.round(shown);
      if (numRef.current) numRef.current.textContent = String(v);
      dialRef.current?.style.setProperty("--p", String(shown));
      if (shown >= 100) {
        setPhase("exit");
        doneRef.current();
        exitTimer = window.setTimeout(() => setPhase("gone"), 700);
        return;
      }
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => {
      cancelAnimationFrame(raf);
      window.clearTimeout(exitTimer);
    };
  }, [phase]);

  if (phase === "gone") return null;

  return (
    <div className="lp-loader" data-phase={phase} aria-hidden>
      <div className="lp-loader__dial" ref={dialRef}>
        <div className="lp-loader__ring lp-loader__ring--track" />
        <div className="lp-loader__ring lp-loader__ring--fill" />
        <span className="lp-loader__num" ref={numRef}>
          0
        </span>
      </div>
      <p className="lp-loader__caption">Mapping the lattice</p>
    </div>
  );
}
