"use client";

import React, { useState } from "react";
import { api, type NetworkAnalyticsResponse } from "@/lib/api";
import { DualLineChart, SparkBarChart } from "./Charts";

export function NetworkAnalyticsTab({
  data,
  selectedTower,
  onSelectTower,
  onReportGenerated,
}: {
  data: NetworkAnalyticsResponse | null;
  selectedTower: string;
  onSelectTower: (tower: string) => void;
  onReportGenerated: () => void;
}) {
  const [generating, setGenerating] = useState(false);
  const [reportOut, setReportOut] = useState<{
    report_id: number;
    ai_provider: string;
    ai_model: string;
    severity: string;
    report: Record<string, unknown>;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleGenerate = async () => {
    setGenerating(true);
    setError(null);
    try {
      const res = await api.runNetworkReport(selectedTower || undefined);
      setReportOut(res);
      onReportGenerated();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to generate report");
    } finally {
      setGenerating(false);
    }
  };

  if (!data || data.empty) {
    return (
      <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-6 text-sm text-[var(--ink-muted)]">
        No network counter data ingested yet. Use Load Sample Datasets or upload a network counter CSV/JSON file.
      </div>
    );
  }

  const k = data.kpis;
  const repObj = reportOut?.report as
    | {
        performance_summary?: string;
        anomaly_explanations?: string[];
        potential_causes?: string[];
        recommendations?: string[];
        health_assessment?: { score?: number; grade?: string; status?: string };
      }
    | undefined;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[var(--border-subtle)] bg-white px-4 py-3">
        <div className="flex items-center gap-3 text-xs text-[var(--ink-muted)]">
          <span>
            Samples: <strong className="font-mono text-[var(--ink-primary)]">{k.total_samples}</strong> across{" "}
            <strong className="font-mono text-[var(--ink-primary)]">{k.tower_count}</strong> towers
          </span>
          {selectedTower && (
            <button
              onClick={() => onSelectTower("")}
              className="rounded border border-slate-300 px-2 py-0.5 text-xs text-[var(--ink-primary)] hover:bg-slate-50"
            >
              Clear filter: {selectedTower}
            </button>
          )}
        </div>
        <button
          onClick={handleGenerate}
          disabled={generating}
          className="rounded-md bg-[var(--accent-signal)] px-4 py-2 text-xs font-semibold text-white hover:bg-sky-700 disabled:opacity-50"
        >
          {generating ? "Generating AI Network Report…" : `Generate AI Network Report${selectedTower ? ` (${selectedTower})` : ""}`}
        </button>
      </div>

      {error && <div className="rounded border border-red-300 bg-red-50 p-3 text-xs text-red-700">{error}</div>}

      <div className="grid grid-cols-2 gap-4 md:grid-cols-6">
        <NetTile label="Avg CPU" value={`${k.avg_cpu ?? 0}%`} />
        <NetTile label="Avg Memory" value={`${k.avg_memory ?? 0}%`} />
        <NetTile label="Throughput" value={`${k.avg_throughput ?? 0} Mbps`} />
        <NetTile label="P95 Latency" value={`${k.p95_latency ?? 0} ms`} alert={(k.p95_latency ?? 0) > 45} />
        <NetTile label="Packet Loss" value={`${k.avg_packet_loss ?? 0}%`} />
        <NetTile label="Availability" value={`${k.avg_availability ?? 0}%`} />
      </div>

      {repObj && reportOut && (
        <div className="rounded-lg border-2 border-sky-200 bg-white p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold">
              AI Network Analytics Report #{reportOut.report_id} · Health{" "}
              {repObj.health_assessment?.score ?? "-"}/100 ({repObj.health_assessment?.status ?? "-"})
            </h3>
            <span className="font-mono text-xs text-[var(--ink-muted)]">
              {reportOut.ai_provider} / {reportOut.ai_model}
            </span>
          </div>
          <p className="text-sm">{repObj.performance_summary}</p>
          <div className="mt-4 grid gap-4 md:grid-cols-2">
            <div>
              <h4 className="text-xs font-semibold text-[var(--ink-muted)]">Anomaly Explanations</h4>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                {(repObj.anomaly_explanations || []).map((a, i) => (
                  <li key={i}>{a}</li>
                ))}
              </ul>
            </div>
            <div>
              <h4 className="text-xs font-semibold text-[var(--ink-muted)]">Recommendations</h4>
              <ul className="mt-1 list-disc space-y-1 pl-4 text-xs">
                {(repObj.recommendations || []).map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <DualLineChart
          title="Fleet Throughput vs. Latency Trend"
          subtitle="Hourly averages across active intervals"
          points={data.hourly_trends.map((h) => ({
            label: h.hour,
            primary: h.network_throughput,
            secondary: h.latency,
          }))}
          primaryLabel="Throughput (Mbps)"
          secondaryLabel="Latency (ms)"
        />
        <SparkBarChart
          title="Hourly Call Drop Rate Counter"
          subtitle="Counter-reported radio/bearer drop percentage"
          points={data.hourly_trends.map((h) => ({ label: h.hour, value: h.call_drop_rate }))}
          unit="%"
          threshold={2.5}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold">IsolationForest ML Anomaly Clusters</h3>
          {data.ml_anomalies.length === 0 ? (
            <p className="text-xs text-[var(--ink-muted)]">No multivariate anomalies detected.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                    <th className="py-2">Tower</th>
                    <th className="py-2">Points</th>
                    <th className="py-2">CPU</th>
                    <th className="py-2">Mem</th>
                    <th className="py-2">Lat</th>
                    <th className="py-2">Loss</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                  {data.ml_anomalies.map((m) => (
                    <tr key={m.cell_tower_id}>
                      <td className="py-2 font-semibold">{m.cell_tower_id}</td>
                      <td className="py-2">{m.anomaly_points}</td>
                      <td className="py-2">{m.avg_cpu}%</td>
                      <td className="py-2">{m.avg_memory}%</td>
                      <td className="py-2">{m.avg_latency}ms</td>
                      <td className="py-2 text-red-700">{m.avg_packet_loss}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <h3 className="mb-3 text-sm font-semibold">KPI Threshold Violations</h3>
          <div className="max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                  <th className="py-2">Tower</th>
                  <th className="py-2">Metric</th>
                  <th className="py-2">Count</th>
                  <th className="py-2">Peak</th>
                  <th className="py-2">Severity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                {data.threshold_violations.map((v, i) => (
                  <tr key={v.cell_tower_id + v.metric + i}>
                    <td className="py-2 font-semibold">{v.cell_tower_id}</td>
                    <td className="py-2">{v.metric}</td>
                    <td className="py-2">{v.violation_count}</td>
                    <td className="py-2">
                      {v.extreme_value}
                      {v.unit}
                    </td>
                    <td className="py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-[10px] ${
                          v.severity === "CRITICAL" ? "bg-red-50 text-red-700" : "bg-amber-50 text-amber-700"
                        }`}
                      >
                        {v.severity}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
        <h3 className="mb-3 text-sm font-semibold">Tower Counter Health Matrix</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[var(--ink-muted)]">
                <th className="py-2">Tower</th>
                <th className="py-2">CPU Avg/Max</th>
                <th className="py-2">Mem Avg/Max</th>
                <th className="py-2">Throughput</th>
                <th className="py-2">Latency Avg/Max</th>
                <th className="py-2">Pkt Loss</th>
                <th className="py-2">Drop Rate</th>
                <th className="py-2">Avail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
              {data.tower_summary.map((t) => (
                <tr
                  key={t.cell_tower_id}
                  onClick={() => onSelectTower(t.cell_tower_id)}
                  className="cursor-pointer hover:bg-slate-50"
                >
                  <td className="py-2 font-semibold">{t.cell_tower_id}</td>
                  <td className="py-2">
                    {t.avg_cpu}% / {t.max_cpu}%
                  </td>
                  <td className="py-2">
                    {t.avg_memory}% / {t.max_memory}%
                  </td>
                  <td className="py-2">{t.avg_throughput} Mbps</td>
                  <td className="py-2">
                    {t.avg_latency} / {t.max_latency} ms
                  </td>
                  <td className="py-2">{t.avg_packet_loss}%</td>
                  <td className="py-2">{t.avg_call_drop_rate}%</td>
                  <td className="py-2">{t.avg_availability}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

function NetTile({ label, value, alert = false }: { label: string; value: string; alert?: boolean }) {
  return (
    <div className="rounded-lg border border-[var(--border-subtle)] bg-white p-3.5">
      <div className="text-[11px] text-[var(--ink-muted)]">{label}</div>
      <div className={`mt-1 font-mono text-lg font-semibold tabular-nums ${alert ? "text-red-700" : ""}`}>{value}</div>
    </div>
  );
}
