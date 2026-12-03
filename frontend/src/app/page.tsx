"use client";

import React, { useCallback, useEffect, useState } from "react";
import { CallAnalysisTab } from "@/components/CallAnalysisTab";
import { NetworkAnalyticsTab } from "@/components/NetworkAnalyticsTab";
import { OverviewTab } from "@/components/OverviewTab";
import { ReportsTab } from "@/components/ReportsTab";
import {
  api,
  type CallAnalyticsResponse,
  type NetworkAnalyticsResponse,
  type OverviewResponse,
  type ReportSummary,
} from "@/lib/api";

type TabId = "overview" | "calls" | "network" | "reports";

export default function DashboardPage() {
  const [tab, setTab] = useState<TabId>("overview");
  const [selectedTower, setSelectedTower] = useState("");
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [callData, setCallData] = useState<CallAnalyticsResponse | null>(null);
  const [netData, setNetData] = useState<NetworkAnalyticsResponse | null>(null);
  const [reports, setReports] = useState<ReportSummary[]>([]);
  const [extensions, setExtensions] = useState<Array<Record<string, unknown>>>([]);
  const [loadingSamples, setLoadingSamples] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const refreshAll = useCallback(async (towerFilter = selectedTower) => {
    try {
      const [ov, ca, na, rep, ext] = await Promise.all([
        api.getOverview(),
        api.getCallAnalytics(towerFilter || undefined),
        api.getNetworkAnalytics(towerFilter || undefined),
        api.listReports(),
        api.getExtensions(),
      ]);
      setOverview(ov);
      setCallData(ca);
      setNetData(na);
      setReports(rep);
      setExtensions(ext.extensions || []);
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Backend unreachable at http://127.0.0.1:8000");
    }
  }, [selectedTower]);

  useEffect(() => {
    refreshAll(selectedTower);
  }, [refreshAll, selectedTower]);

  const handleLoadSamples = async () => {
    setLoadingSamples(true);
    setStatusMsg(null);
    try {
      await api.loadSamples();
      await refreshAll(selectedTower);
      setStatusMsg("Sample CDR & network counter datasets loaded.");
    } catch (e) {
      setStatusMsg(e instanceof Error ? e.message : "Failed to load samples");
    } finally {
      setLoadingSamples(false);
    }
  };

  const handleUpload = async (kind: "cdrs" | "network", e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setStatusMsg(`Uploading ${file.name}…`);
    try {
      await api.uploadFile(kind, file);
      await refreshAll(selectedTower);
      setStatusMsg(`Ingested ${file.name}.`);
    } catch (err) {
      setStatusMsg(err instanceof Error ? err.message : "Upload failed");
    } finally {
      e.target.value = "";
    }
  };

  const tabs: Array<{ id: TabId; label: string }> = [
    { id: "overview", label: "Overview" },
    { id: "calls", label: "Call Log Analysis" },
    { id: "network", label: "Network Analytics" },
    { id: "reports", label: `AI Reports (${reports.length})` },
  ];

  return (
    <div className="min-h-screen">
      <header className="border-b border-[var(--border-subtle)] bg-white">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-4">
          <div>
            <h1 className="text-lg font-bold tracking-tight text-[var(--ink-primary)]">TelecomOps AI</h1>
            <p className="text-xs text-[var(--ink-muted)]">
              Call Intelligence & Root Cause Analysis · Network Counter Analytics
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {overview && (
              <>
                <span className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono">
                  C99: {overview.infrastructure.c_library_available ? "ready" : "off"}
                </span>
                <span className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono">
                  Ollama: {overview.infrastructure.ollama_available ? overview.infrastructure.ollama_model : "fallback"}
                </span>
              </>
            )}
            <button
              onClick={handleLoadSamples}
              disabled={loadingSamples}
              className="rounded border border-slate-300 bg-white px-3 py-1.5 font-medium hover:bg-slate-50 disabled:opacity-50"
            >
              {loadingSamples ? "Loading…" : "Load Sample Data"}
            </button>
            <label className="cursor-pointer rounded border border-slate-300 bg-white px-3 py-1.5 font-medium hover:bg-slate-50">
              Upload CDR
              <input type="file" accept=".csv,.json" className="hidden" onChange={(e) => handleUpload("cdrs", e)} />
            </label>
            <label className="cursor-pointer rounded border border-slate-300 bg-white px-3 py-1.5 font-medium hover:bg-slate-50">
              Upload Counters
              <input type="file" accept=".csv,.json" className="hidden" onChange={(e) => handleUpload("network", e)} />
            </label>
          </div>
        </div>

        <nav className="mx-auto flex max-w-7xl gap-1 px-5">
          {tabs.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={`border-b-2 px-4 py-2.5 text-xs font-semibold transition ${
                tab === t.id
                  ? "border-[var(--accent-signal)] text-[var(--accent-signal)]"
                  : "border-transparent text-[var(--ink-muted)] hover:text-[var(--ink-primary)]"
              }`}
            >
              {t.label}
            </button>
          ))}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-5 py-6">
        {statusMsg && (
          <div className="mb-4 rounded border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
            {statusMsg}
          </div>
        )}

        {tab === "overview" && (
          <OverviewTab
            data={overview}
            onNavigate={setTab}
            onLoadSamples={handleLoadSamples}
            loadingSamples={loadingSamples}
          />
        )}
        {tab === "calls" && (
          <CallAnalysisTab
            data={callData}
            selectedTower={selectedTower}
            onSelectTower={setSelectedTower}
            onReportGenerated={() => refreshAll(selectedTower)}
          />
        )}
        {tab === "network" && (
          <NetworkAnalyticsTab
            data={netData}
            selectedTower={selectedTower}
            onSelectTower={setSelectedTower}
            onReportGenerated={() => refreshAll(selectedTower)}
          />
        )}
        {tab === "reports" && (
          <ReportsTab reports={reports} extensions={extensions} onRefresh={() => refreshAll(selectedTower)} />
        )}
      </main>
    </div>
  );
}
