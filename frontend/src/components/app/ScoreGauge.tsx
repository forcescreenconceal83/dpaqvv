// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"use client";

import { useEffect, useState } from "react";
import NumberFlow from "@number-flow/react";
import { useReducedMotion } from "motion/react";
import { scoreColor } from "@/lib/format";

const R = 92;
const SWEEP = 270; // degrees of arc
const CIRC = 2 * Math.PI * R;
const ARC = (CIRC * SWEEP) / 360;

/** Point on the gauge arc for a 0–100 value (arc starts bottom-left, 135°). */
function arcPoint(v: number) {
  const a = ((135 + (SWEEP * v) / 100) * Math.PI) / 180;
  return { x: 110 + R * Math.cos(a), y: 110 + R * Math.sin(a) };
}

export function ScoreGauge({
  before,
  after,
}: {
  before: number | null;
  after: number | null;
}) {
  const reduce = useReducedMotion();
  const target = after ?? before ?? 0;
  // Start at 0 so the first render rolls up; jump again when `after` lands.
  const [shown, setShown] = useState(reduce ? target : 0);
  useEffect(() => {
    const t = setTimeout(() => setShown(target), reduce ? 0 : 150);
    return () => clearTimeout(t);
  }, [target, reduce]);

  const color = scoreColor(before == null ? null : shown);
  const ghost = after != null && before != null ? arcPoint(before) : null;

  return (
    <div className="relative mx-auto aspect-square w-full max-w-[260px]">
      <svg viewBox="0 0 220 220" className="size-full -rotate-0 overflow-visible" aria-hidden>
        <defs>
          <filter id="qp-glow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="5" result="b" />
            <feMerge>
              <feMergeNode in="b" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>
        {/* ticks */}
        {Array.from({ length: 28 }, (_, i) => {
          const v = (i / 27) * 100;
          const a = ((135 + (SWEEP * v) / 100) * Math.PI) / 180;
          const r1 = R + 10;
          const r2 = R + (i % 9 === 0 ? 17 : 14);
          return (
            <line
              key={i}
              x1={110 + r1 * Math.cos(a)}
              y1={110 + r1 * Math.sin(a)}
              x2={110 + r2 * Math.cos(a)}
              y2={110 + r2 * Math.sin(a)}
              stroke="var(--color-abyss-3)"
              strokeWidth={i % 9 === 0 ? 1.5 : 1}
            />
          );
        })}
        {/* track */}
        <circle
          cx="110"
          cy="110"
          r={R}
          fill="none"
          stroke="var(--color-abyss-3)"
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={`${ARC} ${CIRC}`}
          transform="rotate(135 110 110)"
        />
        {/* value */}
        <circle
          cx="110"
          cy="110"
          r={R}
          fill="none"
          strokeWidth="10"
          strokeLinecap="round"
          transform="rotate(135 110 110)"
          filter="url(#qp-glow)"
          style={{
            strokeDasharray: `${Math.max(0.01, (ARC * shown) / 100)} ${CIRC}`,
            stroke: color,
            transition: reduce
              ? "none"
              : "stroke-dasharray 1.6s cubic-bezier(.16,1,.3,1), stroke 1.2s ease",
          }}
        />
        {/* ghost marker at the before-score once fixed */}
        {ghost && (
          <circle cx={ghost.x} cy={ghost.y} r="4" fill="var(--color-abyss)" stroke="var(--color-mist)" strokeWidth="1.5" />
        )}
      </svg>

      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div
          className="font-display text-[88px] font-extrabold leading-none tabular-nums"
          style={{ color, transition: "color 1.2s ease" }}
        >
          {before == null ? "—" : <NumberFlow value={Math.round(shown)} />}
        </div>
        <div className="mt-2 text-sm text-mist">
          {after != null && before != null ? (
            <>
              was <span className="font-mono text-vellum/80">{Math.round(before)}</span> · readiness
            </>
          ) : (
            "out of 100"
          )}
        </div>
      </div>
    </div>
  );
}
