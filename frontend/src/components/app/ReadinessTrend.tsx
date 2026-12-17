// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"use client";
import { useState } from "react";
import { fmtRelative, repoSlug } from "@/lib/format";
import type { PortfolioTrendPoint } from "@/types";
export function ReadinessTrend({
  points,
  onSelect,
}: {
  points: PortfolioTrendPoint[];
  onSelect: (scanId: string) => void;
}) {
  const valid = points.filter((p) => p.score != null);
  const [hovered, setHovered] = useState<PortfolioTrendPoint | null>(null);

  if (valid.length === 0) {
    return (
      <div className="flex h-40 items-center justify-center rounded-md border border-dashed border-abyss-3 text-sm text-mist">
        Run a scan on an onboarded repository to populate the org readiness trendline.
      </div>
    );
  }

  const w = 720;
  const h = 150;
  const padX = 28;
  const padY = 20;
  const innerW = w - padX * 2;
  const innerH = h - padY * 2;

  const coords = valid.map((p, idx) => {
    const x = valid.length === 1 ? w / 2 : padX + (idx / (valid.length - 1)) * innerW;
    const score = Math.max(0, Math.min(100, Number(p.score ?? 0)));
    const y = padY + innerH - (score / 100) * innerH;
    return { ...p, x, y, score };
  });

  const poly = coords.map((c) => `${c.x},${c.y}`).join(" ");
  const area = `${coords[0].x},${padY + innerH} ${poly} ${coords[coords.length - 1].x},${padY + innerH}`;

  return (
    <div className="relative">
      <svg
        viewBox={`0 0 ${w} ${h}`}
        className="h-40 w-full overflow-visible"
        role="group"
        aria-label="Readiness score trendline"
      >
        <defs>
          <linearGradient id="qpTrendFill" x1="0" x2="0" y1="0" y2="1">
            <stop offset="0%" stopColor="var(--color-seaglass)" stopOpacity="0.28" />
            <stop offset="100%" stopColor="var(--color-seaglass)" stopOpacity="0.0" />
          </linearGradient>
        </defs>
        {[0, 50, 100].map((tick) => {
          const y = padY + innerH - (tick / 100) * innerH;
          return (
            <g key={tick}>
              <line x1={padX} x2={w - padX} y1={y} y2={y} stroke="var(--color-abyss-3)" strokeDasharray="3 4" />
              <text x={4} y={y + 4} fill="var(--color-mist)" fontSize="10" fontFamily="monospace">
                {tick}
              </text>
            </g>
          );
        })}
        {coords.length > 1 && <polygon points={area} fill="url(#qpTrendFill)" />}
        {coords.length > 1 && (
          <polyline
            fill="none"
            stroke="var(--color-seaglass)"
            strokeWidth="2.2"
            strokeLinejoin="round"
            strokeLinecap="round"
            points={poly}
          />
        )}
        {coords.map((c) => (
          <circle
            key={c.scan_id}
            tabIndex={0}
            role="link"
            aria-label={repoSlug(c.repo_url) + " readiness " + c.score}
            onFocus={() => setHovered(c)}
            onBlur={() => setHovered(null)}
            onKeyDown={(e) => {
              if (e.key === "Enter") onSelect(c.scan_id);
            }}
            cx={c.x}
            cy={c.y}
            r={hovered?.scan_id === c.scan_id ? 6 : 4.2}
            fill="var(--color-abyss)"
            stroke={
              c.score >= 75
                ? "var(--color-seaglass)"
                : c.score >= 50
                  ? "var(--color-brass)"
                  : "var(--color-breach)"
            }
            strokeWidth="2.2"
            className="cursor-pointer transition-all"
            onClick={() => onSelect(c.scan_id)}
            onMouseEnter={() => setHovered(c)}
            onMouseLeave={() => setHovered(null)}
          />
        ))}
      </svg>
      {hovered && (
        <div className="mt-2 flex flex-wrap items-center justify-between gap-2 rounded border border-abyss-3 bg-abyss-2 px-3 py-1.5 text-xs">
          <span className="font-mono text-vellum">{repoSlug(hovered.repo_url)}</span>
          <span className="font-mono text-seaglass">Readiness {Number(hovered.score ?? 0).toFixed(1)}/100</span>
          <span className="text-mist">{fmtRelative(hovered.created_at)} · click point to inspect</span>
        </div>
      )}
    </div>
  );
}
