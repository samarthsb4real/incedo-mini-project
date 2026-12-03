"use client";

import React from "react";

interface SeriesPoint {
  label: string;
  value: number;
}

export function SparkBarChart({
  title,
  subtitle,
  points,
  unit = "",
  color = "#0284c7",
  threshold,
}: {
  title: string;
  subtitle?: string;
  points: SeriesPoint[];
  unit?: string;
  color?: string;
  threshold?: number;
}) {
  if (!points.length) {
    return (
      <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
        <h3 className="text-sm font-semibold">{title}</h3>
        <p className="mt-4 text-xs text-[var(--ink-muted)]">No telemetry intervals available.</p>
      </div>
    );
  }

  const maxVal = Math.max(...points.map((p) => p.value), threshold ?? 0, 1);
  const w = 640;
  const h = 170;
  const padX = 28;
  const padY = 18;
  const plotW = w - padX * 2;
  const plotH = h - padY * 2;
  const barW = Math.max(4, plotW / points.length - 3);

  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
      <div className="mb-2 flex items-baseline justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-[var(--ink-primary)]">{title}</h3>
          {subtitle && <p className="text-xs text-[var(--ink-muted)]">{subtitle}</p>}
        </div>
        <span className="font-mono text-xs text-[var(--ink-muted)] tabular-nums">
          peak {maxVal.toFixed(1)}
          {unit}
        </span>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full overflow-visible">
        {[0, 0.5, 1].map((frac) => {
          const y = padY + plotH * (1 - frac);
          return (
            <g key={frac}>
              <line x1={padX} y1={y} x2={w - padX} y2={y} stroke="#e2e8f0" strokeDasharray="3 3" />
              <text x={2} y={y + 3} fontSize="9" fill="#64748b" className="font-mono">
                {(maxVal * frac).toFixed(0)}
              </text>
            </g>
          );
        })}
        {threshold !== undefined && (
          <line
            x1={padX}
            y1={padY + plotH * (1 - threshold / maxVal)}
            x2={w - padX}
            y2={padY + plotH * (1 - threshold / maxVal)}
            stroke="#dc2626"
            strokeWidth="1.2"
            strokeDasharray="4 3"
          />
        )}
        {points.map((p, idx) => {
          const bh = Math.max(2, (p.value / maxVal) * plotH);
          const x = padX + idx * (plotW / points.length);
          const y = padY + plotH - bh;
          const barColor = threshold !== undefined && p.value > threshold ? "#dc2626" : color;
          return (
            <g key={p.label + idx}>
              <rect x={x} y={y} width={barW} height={bh} rx={2} fill={barColor} opacity={0.88}>
                <title>
                  {p.label}: {p.value.toFixed(2)}
                  {unit}
                </title>
              </rect>
            </g>
          );
        })}
        <text x={padX} y={h - 2} fontSize="9" fill="#64748b" className="font-mono">
          {points[0]?.label.slice(11, 16) || points[0]?.label}
        </text>
        <text x={w - padX - 30} y={h - 2} fontSize="9" fill="#64748b" className="font-mono">
          {points[points.length - 1]?.label.slice(11, 16) || points[points.length - 1]?.label}
        </text>
      </svg>
    </div>
  );
}

export function DualLineChart({
  title,
  subtitle,
  points,
  primaryLabel,
  secondaryLabel,
}: {
  title: string;
  subtitle?: string;
  points: Array<{ label: string; primary: number; secondary: number }>;
  primaryLabel: string;
  secondaryLabel: string;
}) {
  if (!points.length) return null;
  const w = 640;
  const h = 175;
  const padX = 32;
  const padY = 18;
  const plotW = w - padX * 2;
  const plotH = h - padY * 2;

  const maxP = Math.max(...points.map((p) => p.primary), 1);
  const maxS = Math.max(...points.map((p) => p.secondary), 1);

  const toPath = (vals: number[], maxV: number) =>
    vals
      .map((v, i) => {
        const x = padX + (i / Math.max(vals.length - 1, 1)) * plotW;
        const y = padY + plotH - (v / maxV) * plotH;
        return `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(" ");

  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold">{title}</h3>
          {subtitle && <p className="text-xs text-[var(--ink-muted)]">{subtitle}</p>}
        </div>
        <div className="flex items-center gap-4 text-xs">
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2 w-3 rounded-sm bg-[#0284c7]" />
            {primaryLabel}
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2 w-3 rounded-sm bg-[#d97706]" />
            {secondaryLabel}
          </span>
        </div>
      </div>
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full overflow-visible">
        {[0, 0.5, 1].map((f) => {
          const y = padY + plotH * (1 - f);
          return <line key={f} x1={padX} y1={y} x2={w - padX} y2={y} stroke="#e2e8f0" strokeDasharray="3 3" />;
        })}
        <path
          d={toPath(points.map((p) => p.primary), maxP)}
          fill="none"
          stroke="#0284c7"
          strokeWidth="2.2"
        />
        <path
          d={toPath(points.map((p) => p.secondary), maxS)}
          fill="none"
          stroke="#d97706"
          strokeWidth="2.0"
          strokeDasharray="5 3"
        />
        <text x={padX} y={h - 2} fontSize="9" fill="#64748b" className="font-mono">
          {points[0]?.label.slice(11, 16)}
        </text>
        <text x={w - padX - 30} y={h - 2} fontSize="9" fill="#64748b" className="font-mono">
          {points[points.length - 1]?.label.slice(11, 16)}
        </text>
      </svg>
    </div>
  );
}
