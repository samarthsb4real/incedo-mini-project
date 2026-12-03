"use client";

import React from "react";
import type { OverviewResponse } from "@/lib/api";

export function OverviewTab({
  data,
  onNavigate,
  onLoadSamples,
  loadingSamples,
}: {
  data: OverviewResponse | null;
  onNavigate: (tab: "overview" | "calls" | "network" | "reports") => void;
  onLoadSamples: () => void;
  loadingSamples: boolean;
}) {
  if (!data) {
    return <p className="text-sm text-[var(--ink-muted)]">Loading fleet telemetry…</p>;
  }

  const empty = data.counts.cdr_records === 0 && data.counts.network_records === 0;
  if (empty) {
    return (
      <div className="rounded-lg border border-dashed border-slate-300 bg-white p-8">
        <h2 className="text-lg font-semibold">No telemetry datasets ingested yet</h2>
        <p className="mt-2 max-w-2xl text-sm text-[var(--ink-muted)]">
          Load the built-in 24-hour telecom sample datasets (3,600 CDR records and 3,456 cell tower counter
          intervals across 12 towers with 3 injected correlated outages) or upload your own CSV/JSON files from the
          toolbar above.
        </p>
        <button
          onClick={onLoadSamples}
          disabled={loadingSamples}
          className="mt-4 rounded-md bg-[var(--accent-signal)] px-4 py-2 text-sm font-medium text-white hover:bg-sky-700 disabled:opacity-50"
        >
          {loadingSamples ? "Ingesting sample datasets…" : "Load Sample Datasets"}
        </button>
      </div>
    );
  }

  const callKpis = data.call_kpis || {};
  const netKpis = data.network_kpis || {};

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatTile label="Ingested CDRs" value={String(data.counts.cdr_records)} sub={`ASR ${callKpis.success_rate ?? 0}%`} />
        <StatTile label="Call Drop Rate" value={`${callKpis.drop_rate ?? 0}%`} sub={`${callKpis.dropped_calls ?? 0} dropped calls`} warn={(callKpis.drop_rate ?? 0) > 3} />
        <StatTile label="Network Counter Rows" value={String(data.counts.network_records)} sub={`Availability ${netKpis.avg_availability ?? 0}%`} />
        <StatTile label="Fleet Latency (P95)" value={`${netKpis.p95_latency ?? 0} ms`} sub={`Mean ${netKpis.avg_latency ?? 0} ms`} warn={(netKpis.p95_latency ?? 0) > 45} />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-5">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold">Active Call Failure Bursts (Module A)</h3>
            <button onClick={() => onNavigate("calls")} className="text-xs font-medium text-[var(--accent-signal)] hover:underline">
              Open Call Analysis
            </button>
          </div>
          {data.top_call_anomalies.length === 0 ? (
            <p className="text-xs text-[var(--ink-muted)]">No call failure bursts detected.</p>
          ) : (
            <div className="space-y-2">
              {data.top_call_anomalies.map((b, i) => (
                <div key={b.cell_tower_id + b.hour + i} className="flex items-center justify-between rounded border border-slate-200 px-3 py-2 text-xs">
                  <div>
                    <span className="font-mono font-semibold">{b.cell_tower_id}</span>
                    <span className="ml-2 text-[var(--ink-muted)]">{b.hour}</span>
                  </div>
                  <div className="flex items-center gap-3 font-mono tabular-nums">
                    <span>{b.top_failure_code}</span>
                    <span className="rounded bg-red-50 px-2 py-0.5 font-semibold text-red-700">
                      {b.problem_rate}% fail
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-5">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold">ML Network Anomalies & Congestion (Module B)</h3>
            <button onClick={() => onNavigate("network")} className="text-xs font-medium text-[var(--accent-signal)] hover:underline">
              Open Network Analytics
            </button>
          </div>
          {data.top_network_anomalies.length === 0 ? (
            <p className="text-xs text-[var(--ink-muted)]">No IsolationForest anomalies detected.</p>
          ) : (
            <div className="space-y-2">
              {data.top_network_anomalies.map((m) => (
                <div key={m.cell_tower_id} className="flex items-center justify-between rounded border border-slate-200 px-3 py-2 text-xs">
                  <div>
                    <span className="font-mono font-semibold">{m.cell_tower_id}</span>
                    <span className="ml-2 text-[var(--ink-muted)]">{m.anomaly_points} intervals</span>
                  </div>
                  <div className="flex items-center gap-3 font-mono tabular-nums">
                    <span>CPU {m.avg_cpu}%</span>
                    <span>Loss {m.avg_packet_loss}%</span>
                    <span>Lat {m.avg_latency}ms</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-5">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold">Recent AI Investigations & Reports</h3>
          <button onClick={() => onNavigate("reports")} className="text-xs font-medium text-[var(--accent-signal)] hover:underline">
            View All Reports
          </button>
        </div>
        {data.recent_reports.length === 0 ? (
          <p className="text-xs text-[var(--ink-muted)]">
            No AI reports generated yet. Run an RCA investigation in Call Log Analysis or generate a Network Report.
          </p>
        ) : (
          <div className="divide-y divide-slate-100">
            {data.recent_reports.map((r) => (
              <div key={r.id} className="flex items-center justify-between py-2.5 text-xs">
                <div>
                  <span className="font-medium text-[var(--ink-primary)]">{r.title}</span>
                  <span className="ml-2 font-mono text-[var(--ink-muted)]">
                    [{r.ai_provider} / {r.ai_model}]
                  </span>
                </div>
                <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px]">{r.severity}</span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

function StatTile({ label, value, sub, warn = false }: { label: string; value: string; sub: string; warn?: boolean }) {
  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
      <div className="text-xs text-[var(--ink-muted)]">{label}</div>
      <div className={`mt-1 font-mono text-2xl font-semibold tabular-nums ${warn ? "text-[var(--status-critical)]" : "text-[var(--ink-primary)]"}`}>
        {value}
      </div>
      <div className="mt-1 text-xs text-[var(--ink-muted)]">{sub}</div>
    </div>
  );
}
