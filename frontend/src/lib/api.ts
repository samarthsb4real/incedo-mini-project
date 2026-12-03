export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8000";

export interface OverviewResponse {
  counts: {
    cdr_records: number;
    network_records: number;
    ingestion_batches: number;
    reports_generated: number;
  };
  infrastructure: {
    c_library_available: boolean;
    c_engine_elapsed_ms: number | null;
    ollama_available: boolean;
    ollama_model: string;
  };
  call_kpis: Record<string, number>;
  network_kpis: Record<string, number>;
  top_call_anomalies: Array<{
    cell_tower_id: string;
    hour: string;
    calls: number;
    dropped: number;
    failed: number;
    problem_rate: number;
    z_score: number;
    top_failure_code: string;
    severity: string;
  }>;
  top_network_anomalies: Array<{
    cell_tower_id: string;
    anomaly_points: number;
    peak_anomaly_score: number;
    avg_cpu: number;
    avg_memory: number;
    avg_latency: number;
    avg_packet_loss: number;
    avg_throughput: number;
    avg_availability: number;
    window_start: string;
    window_end: string;
  }>;
  congestion_events: Array<{
    cell_tower_id: string;
    intervals: number;
    avg_throughput: number;
    avg_latency: number;
    avg_packet_loss: number;
    avg_call_drop_rate: number;
    start_time: string;
    end_time: string;
  }>;
  recent_reports: Array<{
    id: number;
    module: string;
    title: string;
    severity: string;
    ai_provider: string;
    ai_model: string;
    created_at: string;
  }>;
}

export interface CallAnalyticsResponse {
  empty: boolean;
  kpis: Record<string, number>;
  c_engine: {
    available: boolean;
    elapsed_ms?: number;
    anomalous_towers?: Array<{
      cell_tower_id: string;
      severity: string;
      primary_failure_code: string;
      total_calls: number;
      problem_calls: number;
      failure_rate: number;
      drop_rate: number;
      z_score: number;
      probable_cause: string;
      recommended_action: string;
    }>;
  };
  tower_breakdown: Array<{
    cell_tower_id: string;
    total_calls: number;
    completed_calls: number;
    dropped_calls: number;
    failed_calls: number;
    problem_calls: number;
    success_rate: number;
    problem_rate: number;
    drop_rate: number;
    failure_rate: number;
    avg_duration: number;
  }>;
  failure_distribution: Array<{
    failure_code: string;
    count: number;
    pct_of_failures: number;
  }>;
  hourly_trends: Array<{
    hour: string;
    total_calls: number;
    completed_calls: number;
    dropped_calls: number;
    failed_calls: number;
    problem_calls: number;
    problem_rate: number;
  }>;
  burst_anomalies: OverviewResponse["top_call_anomalies"];
  error_correlations: Array<{
    cell_tower_id: string;
    hour: string;
    cdr_problem_rate: number;
    top_failure_code: string;
    avg_cpu: number;
    avg_memory: number;
    avg_throughput: number;
    avg_latency: number;
    avg_packet_loss: number;
    avg_availability: number;
  }>;
  metric_cdr_correlations: Record<string, number>;
}

export interface NetworkAnalyticsResponse {
  empty: boolean;
  kpis: Record<string, number>;
  hourly_trends: Array<{
    hour: string;
    cpu_utilization: number;
    memory_utilization: number;
    network_throughput: number;
    latency: number;
    packet_loss: number;
    call_drop_rate: number;
    network_availability: number;
  }>;
  tower_summary: Array<{
    cell_tower_id: string;
    samples: number;
    avg_cpu: number;
    max_cpu: number;
    avg_memory: number;
    max_memory: number;
    avg_throughput: number;
    avg_latency: number;
    max_latency: number;
    avg_packet_loss: number;
    avg_call_drop_rate: number;
    avg_availability: number;
  }>;
  threshold_violations: Array<{
    cell_tower_id: string;
    metric: string;
    unit: string;
    threshold_warn: number;
    threshold_crit: number;
    violation_count: number;
    critical_count: number;
    extreme_value: number;
    severity: string;
    first_seen: string;
    last_seen: string;
  }>;
  fluctuations: Array<{
    cell_tower_id: string;
    timestamp: string;
    metric: string;
    value: number;
    jump_magnitude: number;
    z_score: number;
  }>;
  congestion_events: OverviewResponse["congestion_events"];
  ml_anomalies: OverviewResponse["top_network_anomalies"];
  correlation_matrix: Record<string, Record<string, number>>;
}

export interface ReportSummary {
  id: number;
  module: string;
  title: string;
  severity: string;
  ai_provider: string;
  ai_model: string;
  summary: string;
  created_at: string;
}

export interface ReportDetail extends ReportSummary {
  payload: Record<string, unknown>;
  markdown_report: string;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, init);
  if (!res.ok) {
    const msg = await res.text();
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

export const api = {
  getOverview: () => request<OverviewResponse>("/api/v1/overview"),
  getCallAnalytics: (tower?: string) =>
    request<CallAnalyticsResponse>(
      `/api/v1/calls/analytics${tower ? `?cell_tower_id=${encodeURIComponent(tower)}` : ""}`
    ),
  getNetworkAnalytics: (tower?: string) =>
    request<NetworkAnalyticsResponse>(
      `/api/v1/network/analytics${tower ? `?cell_tower_id=${encodeURIComponent(tower)}` : ""}`
    ),
  loadSamples: () => request("/api/v1/ingest/load-samples", { method: "POST" }),
  uploadFile: async (kind: "cdrs" | "network", file: File) => {
    const form = new FormData();
    form.append("file", file);
    return request(`/api/v1/ingest/${kind}`, { method: "POST", body: form });
  },
  runCallInvestigation: (cellTowerId?: string) =>
    request<{
      report_id: number;
      title: string;
      severity: string;
      ai_provider: string;
      ai_model: string;
      rca: Record<string, unknown>;
      markdown_report: string;
    }>("/api/v1/calls/investigate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cell_tower_id: cellTowerId || null, use_ollama: true }),
    }),
  runNetworkReport: (cellTowerId?: string) =>
    request<{
      report_id: number;
      title: string;
      severity: string;
      ai_provider: string;
      ai_model: string;
      report: Record<string, unknown>;
      markdown_report: string;
    }>("/api/v1/network/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cell_tower_id: cellTowerId || null, use_ollama: true }),
    }),
  listReports: () => request<ReportSummary[]>("/api/v1/reports"),
  getReport: (id: number) => request<ReportDetail>(`/api/v1/reports/${id}`),
  getExtensions: () =>
    request<{ extensions: Array<Record<string, unknown>> }>("/api/v1/extensions"),
  downloadUrl: (id: number, format: "md" | "html" | "json") =>
    `${API_BASE}/api/v1/reports/${id}/download?format=${format}`,
};
