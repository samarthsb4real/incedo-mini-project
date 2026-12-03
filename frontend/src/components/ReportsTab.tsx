"use client";

import React, { useEffect, useState } from "react";
import { api, type ReportDetail, type ReportSummary } from "@/lib/api";

export function ReportsTab({
  reports,
  extensions,
  onRefresh,
}: {
  reports: ReportSummary[];
  extensions: Array<Record<string, unknown>>;
  onRefresh: () => void;
}) {
  const [selectedId, setSelectedId] = useState<number | null>(reports[0]?.id ?? null);
  const [detail, setDetail] = useState<ReportDetail | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (reports.length > 0 && (selectedId === null || !reports.some((r) => r.id === selectedId))) {
      setSelectedId(reports[0].id);
    }
  }, [reports, selectedId]);

  useEffect(() => {
    if (selectedId === null) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    setLoading(true);
    api
      .getReport(selectedId)
      .then((d) => {
        if (!cancelled) setDetail(d);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId]);

  return (
    <div className="space-y-6">
      <div className="grid gap-6 lg:grid-cols-3">
        <aside className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
          <div className="mb-3 flex items-center justify-between">
            <h3 className="text-sm font-semibold">Investigation & Report History</h3>
            <button onClick={onRefresh} className="text-xs text-[var(--accent-signal)] hover:underline">
              Refresh
            </button>
          </div>
          {reports.length === 0 ? (
            <p className="text-xs text-[var(--ink-muted)]">
              No reports stored yet. Generate an RCA report in Call Log Analysis or a Network Report in Network
              Analytics.
            </p>
          ) : (
            <div className="space-y-2">
              {reports.map((r) => (
                <button
                  key={r.id}
                  onClick={() => setSelectedId(r.id)}
                  className={`w-full rounded-md border p-3 text-left text-xs transition ${
                    selectedId === r.id
                      ? "border-[var(--accent-signal)] bg-sky-50/50"
                      : "border-slate-200 hover:bg-slate-50"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[var(--ink-primary)]">{r.title}</span>
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px]">{r.severity}</span>
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-[var(--ink-muted)]">
                    #{r.id} · {r.module} · {r.ai_provider} ({r.ai_model})
                  </div>
                </button>
              ))}
            </div>
          )}
        </aside>

        <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-5 lg:col-span-2">
          {loading ? (
            <p className="text-xs text-[var(--ink-muted)]">Loading report…</p>
          ) : !detail ? (
            <p className="text-xs text-[var(--ink-muted)]">Select a report from the history panel to inspect or export.</p>
          ) : (
            <div className="space-y-4">
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-3">
                <div>
                  <h3 className="text-base font-semibold">{detail.title}</h3>
                  <p className="mt-1 font-mono text-xs text-[var(--ink-muted)]">
                    {detail.ai_provider} / {detail.ai_model} · {new Date(detail.created_at).toLocaleString()}
                  </p>
                </div>
                <div className="flex gap-2">
                  {(["md", "html", "json"] as const).map((fmt) => (
                    <a
                      key={fmt}
                      href={api.downloadUrl(detail.id, fmt)}
                      className="rounded border border-slate-300 px-2.5 py-1 font-mono text-xs hover:bg-slate-50"
                    >
                      .{fmt}
                    </a>
                  ))}
                </div>
              </div>
              <pre className="max-h-[540px] overflow-auto whitespace-pre-wrap rounded-md border border-slate-200 bg-slate-50 p-4 font-mono text-xs leading-relaxed">
                {detail.markdown_report}
              </pre>
            </div>
          )}
        </section>
      </div>

      <section className="rounded-lg border border-[var(--border-subtle)] bg-white p-4">
        <h3 className="text-sm font-semibold">Layer 3 Extension Registry (Future Autonomous DevSecOps Agent)</h3>
        <div className="mt-2 grid gap-3 md:grid-cols-2">
          {extensions.map((ext, i) => (
            <div key={i} className="rounded border border-slate-200 p-3 text-xs">
              <div className="flex items-center justify-between font-mono">
                <span className="font-semibold">{String(ext.name)}</span>
                <span className="rounded bg-emerald-50 px-2 py-0.5 text-emerald-700">{String(ext.status)}</span>
              </div>
              <p className="mt-1 text-[var(--ink-muted)]">{String(ext.description)}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
