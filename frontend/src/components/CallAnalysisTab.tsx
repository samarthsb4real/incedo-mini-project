"use client";

import React, { useState } from "react";
import { api, type CallAnalyticsResponse } from "@/lib/api";
import { SparkBarChart } from "./Charts";

export function CallAnalysisTab({
  data,
  selectedTower,
  onSelectTower,
  onReportGenerated,
}: {
  data: CallAnalyticsResponse | null;
  selectedTower: string;
  onSelectTower: (tower: string) => void;
  onReportGenerated: () => void;
}) {
  const [runningRca, setRunningRca] = useState(false);
  const [rcaResult, setRcaResult] = useState<{
    report_id: number;
    ai_provider: string;
    ai_model: string;
    severity: string;
    rca: Record<string, unknown>;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const triggerRca = async (towerOverride?: string) => {
    setRunningRca(true);
    setError(null);
    try {
      const target = towerOverride !== undefined ? towerOverride : selectedTower || undefined;
      const res = await api.runCallInvestigation(target);
      setRcaResult(res);
      onReportGenerated();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to run RCA");
    } finally {
      setRunningRca(false);
    }
  };

  if (!data || data.empty) {
    return (
      <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-6 text-sm text-[var(--ink-muted)]">
        No Call Detail Records ingested yet. Use Load Sample Datasets or upload a CDR CSV/JSON file.
      </div>
    );
  }

  const k = data.kpis;
  const rcaObj = rcaResult?.rca as
    | {
        executive_summary?: string;
        probable_root_causes?: string[];
        supporting_evidence?: string[];
        affected_components?: string[];
        recommended_actions?: string[];
      }
    | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border-subtle)] bg-white px-4 py-3">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <span className="font-mono font-semibold text-emerald-700">
            C99 Engine (`libcalllog.so`): {data.c_engine.available ? `active (${data.c_engine.elapsed_ms ?? 0} ms)` : "unavailable"}
          </span>
          {selectedTower && (
            <button
              onClick={() => onSelectTower("")}
              className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-50"
            >
              Clear filter: {selectedTower}
            </button>
          )}
        </div>
        <button
          onClick={() => triggerRca()}
          disabled={runningRca}
          className="rounded-md bg-[var(--accent-signal)] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
        >
          {runningRca ? "Running LangGraph AI RCA…" : `Run AI Root Cause Analysis${selectedTower ? ` (${selectedTower})` : ""}`}
        </button>
      </div>

      {error && <div className="rounded border border-red-300 bg-red-50 p-3 text-xs text-red-700">{error}</div>}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <MiniKpi label="Total Calls" value={String(k.total_calls ?? 0)} />
        <MiniKpi label="Success Rate (ASR)" value={`${k.success_rate ?? 0}%`} />
        <MiniKpi label="Drop Rate" value={`${k.drop_rate ?? 0}%`} alert={(k.drop_rate ?? 0) > 3} />
        <MiniKpi label="Setup Failure Rate" value={`${k.failure_rate ?? 0}%`} alert={(k.failure_rate ?? 0) > 3} />
        <MiniKpi label="Avg Call Duration" value={`${k.avg_duration ?? 0}s`} />
      </div>

      {rcaObj && rcaResult && (
        <div className="rounded-lg border-2 border-sky-200 bg-white p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">
              AI Root Cause Investigation #{rcaResult.report_id}
            </h3>
            <span className="font-mono text-xs text-[var(--ink-muted)]">
              {rcaResult.ai_provider} / {rcaResult.ai_model} · Severity {rcaResult.severity}
            </span>
          </div>
          <p className="text-sm text-[var(--ink-primary)]">{rcaObj.executive_summary}</p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <h4 className="text-xs font-semibold text-[var(--ink-muted)]">Probable Root Causes</h4>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                {(rcaObj.probable_root_causes || []).map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
            <div>
              <h4 className="text-xs font-semibold text-[var(--ink-muted)]">Recommended Corrective Actions</h4>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                {(rcaObj.recommended_actions || []).map((a, idx) => (
                  <li key={idx}>{a}</li>
                ))}
              </ul>
            </div>
          </div>
          {(rcaObj.supporting_evidence?.length || 0) > 0 && (
            <div className="mt-4">
              <h4 className="text-xs font-semibold text-[var(--ink-muted)]">Supporting Evidence</h4>
              <ul className="mt-1 space-y-1 font-mono text-[11px] text-slate-700">
                {rcaObj.supporting_evidence!.map((ev, idx) => (
                  <li key={idx}>• {ev}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <SparkBarChart
          title="Hourly Call Failure & Drop Rate"
          subtitle="Percentage of dropped + failed calls per UTC hour"
          points={data.hourly_trends.map((h) => ({ label: h.hour, value: h.problem_rate }))}
          unit="%"
          threshold={10}
        />

        <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <h3 className="text-sm font-semibold">Failure Code Distribution</h3>
          <p className="mb-3 text-xs text-[var(--ink-muted)]">Normalized SIP/RAN failure codes across problem calls</p>
          <div className="space-y-2.5">
            {data.failure_distribution.map((f) => (
              <div key={f.failure_code} className="text-xs">
                <div className="mb-1 flex justify-between font-mono tabular-nums">
                  <span>{f.failure_code}</span>
                  <span>
                    {f.count} ({f.pct_of_failures}%)
                  </span>
                </div>
                <div className="h-2 w-full rounded bg-slate-100">
                  <div
                    className="h-2 rounded bg-[var(--accent-signal)]"
                    style={{ width: `${Math.min(100, f.pct_of_failures)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold">Detected Time-Window Burst Anomalies</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                  <th className="py-2">Tower</th>
                  <th className="py-2">Hour (UTC)</th>
                  <th className="py-2">Fail %</th>
                  <th className="py-2">Top Code</th>
                  <th className="py-2">Z-Score</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {data.burst_anomalies.map((b, i) => (
                  <tr key={b.cell_tower_id + b.hour + i}>
                    <td className="py-2 font-semibold">{b.cell_tower_id}</td>
                    <td className="py-2">{b.hour.slice(11, 16)}</td>
                    <td className="py-2 text-red-700">{b.problem_rate}%</td>
                    <td className="py-2">{b.top_failure_code}</td>
                    <td className="py-2">{b.z_score}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold">Cross-Correlation with Network Counters</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                  <th className="py-2">Tower</th>
                  <th className="py-2">CDR Fail</th>
                  <th className="py-2">CPU</th>
                  <th className="py-2">Mem</th>
                  <th className="py-2">Latency</th>
                  <th className="py-2">Loss</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {data.error_correlations.slice(0, 10).map((c, i) => (
                  <tr key={c.cell_tower_id + c.hour + i}>
                    <td className="py-2 font-semibold">{c.cell_tower_id}</td>
                    <td className="py-2 text-red-700">{c.cdr_problem_rate}%</td>
                    <td className="py-2">{c.avg_cpu}%</td>
                    <td className="py-2">{c.avg_memory}%</td>
                    <td className="py-2">{c.avg_latency}ms</td>
                    <td className="py-2">{c.avg_packet_loss}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
        <h3 className="mb-3 text-sm font-semibold">Cell Tower Call Breakdown</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                <th className="py-2">Tower</th>
                <th className="py-2">Calls</th>
                <th className="py-2">Success %</th>
                <th className="py-2">Drop %</th>
                <th className="py-2">Fail %</th>
                <th className="py-2">Avg Duration</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
              {data.tower_breakdown.map((t) => (
                <tr key={t.cell_tower_id}>
                  <td className="py-2 font-semibold">{t.cell_tower_id}</td>
                  <td className="py-2">{t.total_calls}</td>
                  <td className="py-2">{t.success_rate}%</td>
                  <td className="py-2">{t.drop_rate}%</td>
                  <td className="py-2">{t.failure_rate}%</td>
                  <td className="py-2">{t.avg_duration}s</td>
                  <td className="py-2 font-sans">
                    <button
                      onClick={() => {
                        onSelectTower(t.cell_tower_id);
                        triggerRca(t.cell_tower_id);
                      }}
                      className="rounded border border-slate-300 px-2 py-0.5 text-[11px] hover:bg-slate-50"
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function MiniKpi({ label, value, alert = false }: { label: string; value: string; alert?: boolean }) {
  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-3.5">
      <div className="text-[11px] text-[var(--ink-muted)]">{label}</div>
      <div className={`mt-1 font-mono text-xl font-semibold tabular-nums ${alert ? "text-red-700" : ""}`}>{value}</div>
    </div>
  );
}
