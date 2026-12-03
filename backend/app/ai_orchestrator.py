from __future__ import annotations

import json
import re
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session

from .analytics_calls import compute_call_analytics
from .analytics_network import compute_network_analytics
from .config import settings


def _resolve_ollama_model() -> tuple[bool, str]:
    """Check if local Ollama is reachable and select Qwen (preferred) or an installed model."""
    try:
        resp = httpx.get(f"{settings.ollama_url}/api/tags", timeout=1.5)
        if resp.status_code != 200:
            return False, settings.ollama_model
        models = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
        if not models:
            return False, settings.ollama_model
        # Prefer configured model if present, then any qwen model, then first available local model
        if settings.ollama_model in models:
            return True, settings.ollama_model
        for m in models:
            if "qwen" in m.lower():
                return True, m
        for m in models:
            if "llama" in m.lower():
                return True, m
        return True, models[0]
    except Exception:
        return False, settings.ollama_model


def _call_ollama_json(prompt: str, use_ollama: bool = True) -> tuple[dict[str, Any] | None, str, str]:
    if not use_ollama:
        return None, "deterministic-fallback", "rule-statistical-v1"
    available, model = _resolve_ollama_model()
    if not available:
        return None, "deterministic-fallback", "rule-statistical-v1"
    try:
        resp = httpx.post(
            f"{settings.ollama_url}/api/generate",
            json={
                "model": model,
                "prompt": prompt,
                "stream": False,
                "format": "json",
                "options": {"temperature": 0.2},
            },
            timeout=settings.ollama_timeout_sec,
        )
        if resp.status_code != 200:
            return None, "deterministic-fallback", "rule-statistical-v1"
        raw = resp.json().get("response", "").strip()
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if not match:
            return None, "deterministic-fallback", "rule-statistical-v1"
        parsed = json.loads(match.group(0))
        if isinstance(parsed, dict):
            return parsed, "ollama", model
    except Exception:
        pass
    return None, "deterministic-fallback", "rule-statistical-v1"


# ---------------------------------------------------------------------------
# Module A: LangGraph Call Failure Root Cause Analysis Workflow
# ---------------------------------------------------------------------------

class CallRcaState(TypedDict, total=False):
    cell_tower_id: str | None
    use_ollama: bool
    call_analytics: dict[str, Any]
    correlated_incidents: list[dict[str, Any]]
    ai_provider: str
    ai_model: str
    rca_output: dict[str, Any]
    markdown_report: str


def _classify_cause_from_evidence(top_code: str, corr: dict[str, Any] | None) -> tuple[str, str, list[str]]:
    code = (top_code or "").upper()
    components = ["RAN Cell Tower"]
    if corr:
        pkt = corr.get("avg_packet_loss", 0.0)
        lat = corr.get("avg_latency", 0.0)
        cpu = corr.get("avg_cpu", 0.0)
        mem = corr.get("avg_memory", 0.0)
        thr = corr.get("avg_throughput", 999.0)

        if pkt >= 3.0 and thr <= 95.0 and lat >= 60.0:
            components.extend(["S1-U Backhaul Link", "Transport Router"])
            return (
                "Backhaul link congestion and severe packet loss causing RTP media timeouts and SIP 503 admission failures.",
                "Inspect backhaul interface utilization/errors, verify QoS DSCP prioritization for voice bearers, and shift traffic to redundant transport path.",
                components,
            )
        if mem >= 82.0 or cpu >= 85.0:
            components.extend(["Baseband Unit (BBU/DU)", "Call Processing Daemon"])
            return (
                "Baseband CPU/memory saturation causing call processing overload, handover failures, and availability degradation.",
                "Profile DU worker memory consumption, drain and restart degraded baseband processes, and redistribute adjacent cell load.",
                components,
            )
        if lat >= 50.0 or "408" in code or "SIGNALING" in code:
            components.extend(["SIP/IMS Core Gateway", "SCTP Signaling Plane"])
            return (
                "Control-plane signaling latency spike causing SIP 408 setup timeouts and mobility handover failures.",
                "Audit SBC/MME signaling path RTT, inspect SCTP association retransmissions, and verify core DNS/ENUM resolution.",
                components,
            )

    if "RTP" in code or "CONGESTION" in code:
        components.append("S1-U Backhaul Link")
        return (
            "Media-plane transport congestion or packet drops causing active call RTP timeouts.",
            "Check transport QoS queues, backhaul interface drops, and packet loss counters.",
            components,
        )
    if "408" in code or "SIGNALING" in code or "HANDOVER" in code:
        components.append("SIP/Control Plane")
        return (
            "Signaling timeout or inter-cell handover failure during session setup/mobility.",
            "Verify neighbor cell X2/Xn links and core SBC signaling latency.",
            components,
        )
    return (
        "Localized call termination spike exceeding historical tower baseline.",
        "Correlate tower hardware alarms with transport and radio interference counters.",
        components,
    )


def run_call_rca_workflow(
    db: Session,
    cell_tower_id: str | None = None,
    use_ollama: bool = True,
) -> dict[str, Any]:
    def gather_call_evidence(state: CallRcaState) -> CallRcaState:
        analytics = compute_call_analytics(db, state.get("cell_tower_id"))
        return {"call_analytics": analytics}

    def correlate_network_state(state: CallRcaState) -> CallRcaState:
        analytics = state["call_analytics"]
        bursts = analytics.get("burst_anomalies", [])
        corr_list = analytics.get("error_correlations", [])
        corr_map = {(c["cell_tower_id"], c["hour"]): c for c in corr_list}

        incidents_by_tower: dict[str, dict[str, Any]] = {}
        for b in bursts:
            tw = b["cell_tower_id"]
            c_match = corr_map.get((tw, b["hour"]))
            entry = incidents_by_tower.setdefault(
                tw,
                {
                    "cell_tower_id": tw,
                    "windows": [],
                    "peak_problem_rate": 0.0,
                    "total_problem_calls": 0,
                    "top_failure_codes": set(),
                    "network_snapshots": [],
                },
            )
            entry["windows"].append(b["hour"])
            entry["peak_problem_rate"] = max(entry["peak_problem_rate"], b["problem_rate"])
            entry["total_problem_calls"] += b["dropped"] + b["failed"]
            entry["top_failure_codes"].add(b["top_failure_code"])
            if c_match:
                entry["network_snapshots"].append(c_match)

        correlated: list[dict[str, Any]] = []
        for tw, item in incidents_by_tower.items():
            snaps = item["network_snapshots"]
            avg_snap = None
            if snaps:
                avg_snap = {
                    "avg_cpu": round(sum(s["avg_cpu"] for s in snaps) / len(snaps), 2),
                    "avg_memory": round(sum(s["avg_memory"] for s in snaps) / len(snaps), 2),
                    "avg_throughput": round(sum(s["avg_throughput"] for s in snaps) / len(snaps), 2),
                    "avg_latency": round(sum(s["avg_latency"] for s in snaps) / len(snaps), 2),
                    "avg_packet_loss": round(sum(s["avg_packet_loss"] for s in snaps) / len(snaps), 3),
                    "avg_availability": round(sum(s["avg_availability"] for s in snaps) / len(snaps), 2),
                }
            top_code = sorted(item["top_failure_codes"])[0]
            cause, action, comps = _classify_cause_from_evidence(top_code, avg_snap)
            correlated.append(
                {
                    "cell_tower_id": tw,
                    "severity": "CRITICAL" if item["peak_problem_rate"] >= 40.0 else "HIGH",
                    "incident_windows": sorted(item["windows"]),
                    "peak_problem_rate": round(item["peak_problem_rate"], 2),
                    "total_problem_calls": item["total_problem_calls"],
                    "failure_codes": sorted(item["top_failure_codes"]),
                    "network_evidence": avg_snap,
                    "probable_root_cause": cause,
                    "affected_components": comps,
                    "recommended_action": action,
                }
            )
        correlated.sort(key=lambda x: x["peak_problem_rate"], reverse=True)
        return {"correlated_incidents": correlated}

    def ai_rca_reasoning(state: CallRcaState) -> CallRcaState:
        analytics = state["call_analytics"]
        incidents = state["correlated_incidents"]
        if analytics.get("empty"):
            return {
                "ai_provider": "deterministic-fallback",
                "ai_model": "rule-statistical-v1",
                "rca_output": {
                    "severity": "INFO",
                    "executive_summary": "No CDR records available to investigate.",
                    "probable_root_causes": [],
                    "supporting_evidence": [],
                    "affected_components": [],
                    "recommended_actions": ["Ingest CDR logs first via /api/v1/ingest/cdrs."],
                    "incidents": [],
                },
            }

        evidence_compact = {
            "kpis": analytics["kpis"],
            "c_engine_findings": analytics.get("c_engine", {}).get("anomalous_towers", []),
            "metric_cdr_correlations": analytics.get("metric_cdr_correlations", {}),
            "correlated_tower_incidents": incidents[:8],
            "top_failure_codes": analytics.get("failure_distribution", [])[:6],
        }

        prompt = (
            "You are a Principal Telecom Network Reliability & Root Cause Analysis AI.\n"
            "Analyze the C-engine CDR metrics and co-temporal network counter evidence below.\n"
            "Return ONLY valid JSON with keys:\n"
            '  "executive_summary": string,\n'
            '  "probable_root_causes": list of concise strings,\n'
            '  "supporting_evidence": list of concrete metric/CDR citations,\n'
            '  "affected_components": list of affected towers/subsystems,\n'
            '  "recommended_actions": list of prioritized remediation steps.\n\n'
            f"Evidence:\n{json.dumps(evidence_compact)}"
        )

        ai_json, provider, model = _call_ollama_json(prompt, use_ollama=state.get("use_ollama", True))
        if ai_json and all(
            k in ai_json
            for k in ("executive_summary", "probable_root_causes", "affected_components", "recommended_actions")
        ):
            max_sev = "CRITICAL" if any(i["severity"] == "CRITICAL" for i in incidents) else ("HIGH" if incidents else "LOW")
            return {
                "ai_provider": provider,
                "ai_model": model,
                "rca_output": {
                    "severity": max_sev,
                    "executive_summary": str(ai_json["executive_summary"]),
                    "probable_root_causes": [str(x) for x in ai_json.get("probable_root_causes", [])],
                    "supporting_evidence": [str(x) for x in ai_json.get("supporting_evidence", [])],
                    "affected_components": [str(x) for x in ai_json.get("affected_components", [])],
                    "recommended_actions": [str(x) for x in ai_json.get("recommended_actions", [])],
                    "incidents": incidents,
                    "kpis": analytics["kpis"],
                    "metric_cdr_correlations": analytics.get("metric_cdr_correlations", {}),
                },
            }

        # Deterministic analytical fallback grounded in exact C-engine + Polars evidence
        max_sev = "CRITICAL" if any(i["severity"] == "CRITICAL" for i in incidents) else ("HIGH" if incidents else "LOW")
        if incidents:
            exec_sum = (
                f"Investigated {analytics['kpis']['total_calls']} CDRs (ASR {analytics['kpis']['success_rate']}%, "
                f"drop rate {analytics['kpis']['drop_rate']}%). Isolated {len(incidents)} anomalous cell tower "
                f"incident(s): {', '.join(i['cell_tower_id'] for i in incidents[:5])}."
            )
        else:
            exec_sum = (
                f"Investigated {analytics['kpis']['total_calls']} CDRs (ASR {analytics['kpis']['success_rate']}%). "
                "No abnormal failure bursts detected."
            )

        causes = [f"{i['cell_tower_id']}: {i['probable_root_cause']}" for i in incidents]
        evidence_lines = []
        for i in incidents:
            ne = i.get("network_evidence")
            net_txt = (
                f" | counters: cpu={ne['avg_cpu']}%, mem={ne['avg_memory']}%, latency={ne['avg_latency']}ms, "
                f"loss={ne['avg_packet_loss']}%, thr={ne['avg_throughput']}Mbps"
                if ne
                else ""
            )
            evidence_lines.append(
                f"{i['cell_tower_id']} during {', '.join(i['incident_windows'])}: peak problem rate "
                f"{i['peak_problem_rate']}% ({i['total_problem_calls']} problem calls, codes={', '.join(i['failure_codes'])}){net_txt}"
            )
        comps = sorted({c for i in incidents for c in i["affected_components"]} | {i["cell_tower_id"] for i in incidents})
        actions = [f"{i['cell_tower_id']}: {i['recommended_action']}" for i in incidents] or [
            "Continue routine monitoring; no urgent remediation required."
        ]

        return {
            "ai_provider": "deterministic-fallback",
            "ai_model": "rule-statistical-v1",
            "rca_output": {
                "severity": max_sev,
                "executive_summary": exec_sum,
                "probable_root_causes": causes,
                "supporting_evidence": evidence_lines,
                "affected_components": comps,
                "recommended_actions": actions,
                "incidents": incidents,
                "kpis": analytics["kpis"],
                "metric_cdr_correlations": analytics.get("metric_cdr_correlations", {}),
            },
        }

    def finalize_rca(state: CallRcaState) -> CallRcaState:
        out = state["rca_output"]
        lines = [
            "# TelecomOps AI — Call Log Root Cause Analysis Report",
            f"- **Severity:** {out['severity']}",
            f"- **AI Engine:** {state['ai_provider']} (`{state['ai_model']}`)",
            "",
            "## Executive Summary",
            out["executive_summary"],
            "",
            "## Probable Root Causes",
            *[f"- {c}" for c in out.get("probable_root_causes", [])],
            "",
            "## Supporting Evidence",
            *[f"- {e}" for e in out.get("supporting_evidence", [])],
            "",
            "## Affected Network Components",
            *[f"- {comp}" for comp in out.get("affected_components", [])],
            "",
            "## Recommended Corrective Actions",
            *[f"1. {a}" for a in out.get("recommended_actions", [])],
        ]
        return {"markdown_report": "\n".join(lines)}

    graph = StateGraph(CallRcaState)
    graph.add_node("gather_call_evidence", gather_call_evidence)
    graph.add_node("correlate_network_state", correlate_network_state)
    graph.add_node("ai_rca_reasoning", ai_rca_reasoning)
    graph.add_node("finalize_rca", finalize_rca)

    graph.set_entry_point("gather_call_evidence")
    graph.add_edge("gather_call_evidence", "correlate_network_state")
    graph.add_edge("correlate_network_state", "ai_rca_reasoning")
    graph.add_edge("ai_rca_reasoning", "finalize_rca")
    graph.add_edge("finalize_rca", END)

    compiled = graph.compile()
    final_state = compiled.invoke({"cell_tower_id": cell_tower_id, "use_ollama": use_ollama})
    return {
        "ai_provider": final_state["ai_provider"],
        "ai_model": final_state["ai_model"],
        "rca_output": final_state["rca_output"],
        "markdown_report": final_state["markdown_report"],
    }


# ---------------------------------------------------------------------------
# Module B: LangGraph Network Analytics & Anomaly Reporting Workflow
# ---------------------------------------------------------------------------

class NetworkReportState(TypedDict, total=False):
    cell_tower_id: str | None
    use_ollama: bool
    network_analytics: dict[str, Any]
    health_assessment: dict[str, Any]
    ai_provider: str
    ai_model: str
    report_payload: dict[str, Any]
    markdown_report: str


def run_network_report_workflow(
    db: Session,
    cell_tower_id: str | None = None,
    use_ollama: bool = True,
) -> dict[str, Any]:
    def collect_network_metrics(state: NetworkReportState) -> NetworkReportState:
        return {"network_analytics": compute_network_analytics(db, state.get("cell_tower_id"))}

    def assess_network_health(state: NetworkReportState) -> NetworkReportState:
        net = state["network_analytics"]
        if net.get("empty"):
            return {"health_assessment": {"score": 100, "grade": "N/A", "status": "NO_DATA"}}

        kpis = net["kpis"]
        crit_violations = sum(1 for v in net["threshold_violations"] if v["severity"] == "CRITICAL")
        warn_violations = sum(1 for v in net["threshold_violations"] if v["severity"] == "WARNING")
        cong_count = len(net["congestion_events"])
        ml_count = len(net["ml_anomalies"])

        penalty = min(65, crit_violations * 5 + warn_violations * 2 + cong_count * 8 + ml_count * 6)
        score = max(10, round(100 - penalty, 1))
        if score >= 88:
            grade, status = "A", "HEALTHY"
        elif score >= 72:
            grade, status = "B", "DEGRADED"
        elif score >= 50:
            grade, status = "C", "AT_RISK"
        else:
            grade, status = "D", "CRITICAL"

        return {
            "health_assessment": {
                "score": score,
                "grade": grade,
                "status": status,
                "critical_violations": crit_violations,
                "warning_violations": warn_violations,
                "congestion_towers": cong_count,
                "ml_anomalous_towers": ml_count,
                "avg_availability": kpis.get("avg_availability"),
            }
        }

    def ai_synthesize_report(state: NetworkReportState) -> NetworkReportState:
        net = state["network_analytics"]
        health = state["health_assessment"]
        if net.get("empty"):
            return {
                "ai_provider": "deterministic-fallback",
                "ai_model": "rule-statistical-v1",
                "report_payload": {
                    "severity": "INFO",
                    "performance_summary": "No network counter records have been ingested yet.",
                    "anomaly_explanations": [],
                    "potential_causes": [],
                    "health_assessment": health,
                    "recommendations": ["Ingest network counters via /api/v1/ingest/network."],
                    "kpis": {},
                },
                "markdown_report": "# TelecomOps AI — Network Analytics Report\n\nNo network counter data available.",
            }

        compact = {
            "kpis": net["kpis"],
            "health_assessment": health,
            "top_violations": net["threshold_violations"][:10],
            "congestion_events": net["congestion_events"],
            "ml_anomalies": net["ml_anomalies"],
            "top_fluctuations": net["fluctuations"][:6],
            "correlations": net["correlation_matrix"],
        }

        prompt = (
            "You are a Telecom Network Performance Architect AI.\n"
            "Analyze these network counters, KPI threshold violations, congestion events, and ML IsolationForest anomalies.\n"
            "Return ONLY valid JSON with keys:\n"
            '  "performance_summary": string,\n'
            '  "anomaly_explanations": list of strings explaining each detected anomaly with tower IDs & values,\n'
            '  "potential_causes": list of root causes,\n'
            '  "recommendations": list of actionable engineering recommendations.\n\n'
            f"Telemetry:\n{json.dumps(compact)}"
        )

        ai_json, provider, model = _call_ollama_json(prompt, use_ollama=state.get("use_ollama", True))
        sev = "CRITICAL" if health["status"] in {"CRITICAL", "AT_RISK"} else ("WARNING" if health["status"] == "DEGRADED" else "LOW")

        if ai_json and all(
            k in ai_json for k in ("performance_summary", "anomaly_explanations", "potential_causes", "recommendations")
        ):
            payload = {
                "severity": sev,
                "performance_summary": str(ai_json["performance_summary"]),
                "anomaly_explanations": [str(x) for x in ai_json.get("anomaly_explanations", [])],
                "potential_causes": [str(x) for x in ai_json.get("potential_causes", [])],
                "health_assessment": health,
                "recommendations": [str(x) for x in ai_json.get("recommendations", [])],
                "kpis": net["kpis"],
                "congestion_events": net["congestion_events"],
                "ml_anomalies": net["ml_anomalies"],
                "threshold_violations": net["threshold_violations"][:15],
            }
        else:
            provider, model = "deterministic-fallback", "rule-statistical-v1"
            kpis = net["kpis"]
            perf_sum = (
                f"Analyzed {kpis['total_samples']} network counter intervals across {kpis['tower_count']} towers. "
                f"Fleet averages: CPU {kpis['avg_cpu']}%, Memory {kpis['avg_memory']}%, Throughput {kpis['avg_throughput']} Mbps, "
                f"Latency {kpis['avg_latency']} ms (P95 {kpis['p95_latency']} ms), Packet Loss {kpis['avg_packet_loss']}%, "
                f"Availability {kpis['avg_availability']}%. Overall Health Score: {health['score']}/100 ({health['status']})."
            )
            explanations = []
            for m in net["ml_anomalies"]:
                explanations.append(
                    f"{m['cell_tower_id']} ({m['window_start']} to {m['window_end']}): {m['anomaly_points']} IsolationForest "
                    f"anomalous intervals (CPU={m['avg_cpu']}%, Mem={m['avg_memory']}%, Latency={m['avg_latency']}ms, "
                    f"Loss={m['avg_packet_loss']}%, Throughput={m['avg_throughput']}Mbps, Avail={m['avg_availability']}%)."
                )
            for c in net["congestion_events"]:
                explanations.append(
                    f"Congestion on {c['cell_tower_id']} ({c['intervals']} intervals): throughput dropped to "
                    f"{c['avg_throughput']} Mbps with latency {c['avg_latency']} ms and packet loss {c['avg_packet_loss']}%."
                )
            causes = []
            for m in net["ml_anomalies"]:
                if m["avg_memory"] >= 80.0:
                    causes.append(f"{m['cell_tower_id']}: Progressive memory exhaustion and DU CPU saturation.")
                elif m["avg_packet_loss"] >= 3.0 and m["avg_throughput"] < 100.0:
                    causes.append(f"{m['cell_tower_id']}: Backhaul link congestion causing severe packet loss and latency spikes.")
                elif m["avg_latency"] >= 50.0:
                    causes.append(f"{m['cell_tower_id']}: Transport/signaling path latency degradation.")
            if not causes:
                causes = ["No critical systemic root causes identified; localized transient fluctuations only."]

            recs = [
                "Prioritize transport QoS & capacity relief on congested towers with throughput < 90 Mbps and packet loss > 2%.",
                "Audit baseband memory/CPU growth on nodes exceeding 85% utilization and schedule controlled worker restarts.",
                "Tighten automated alerting on P95 latency (> 45 ms) and availability drops (< 99.0%) correlated with CDR failures.",
            ]
            payload = {
                "severity": sev,
                "performance_summary": perf_sum,
                "anomaly_explanations": explanations,
                "potential_causes": causes,
                "health_assessment": health,
                "recommendations": recs,
                "kpis": kpis,
                "congestion_events": net["congestion_events"],
                "ml_anomalies": net["ml_anomalies"],
                "threshold_violations": net["threshold_violations"][:15],
            }

        md_lines = [
            "# TelecomOps AI — Network Performance & Anomaly Report",
            f"- **Health Score:** {health['score']}/100 ({health['status']}, Grade {health['grade']})",
            f"- **AI Engine:** {provider} (`{model}`)",
            "",
            "## Performance Summary",
            payload["performance_summary"],
            "",
            "## Anomaly Explanations",
            *[f"- {e}" for e in payload["anomaly_explanations"]],
            "",
            "## Potential Causes",
            *[f"- {c}" for c in payload["potential_causes"]],
            "",
            "## Recommendations",
            *[f"1. {r}" for r in payload["recommendations"]],
        ]

        return {
            "ai_provider": provider,
            "ai_model": model,
            "report_payload": payload,
            "markdown_report": "\n".join(md_lines),
        }

    graph = StateGraph(NetworkReportState)
    graph.add_node("collect_network_metrics", collect_network_metrics)
    graph.add_node("assess_network_health", assess_network_health)
    graph.add_node("ai_synthesize_report", ai_synthesize_report)

    graph.set_entry_point("collect_network_metrics")
    graph.add_edge("collect_network_metrics", "assess_network_health")
    graph.add_edge("assess_network_health", "ai_synthesize_report")
    graph.add_edge("ai_synthesize_report", END)

    compiled = graph.compile()
    final_state = compiled.invoke({"cell_tower_id": cell_tower_id, "use_ollama": use_ollama})
    return {
        "ai_provider": final_state["ai_provider"],
        "ai_model": final_state["ai_model"],
        "report_payload": final_state["report_payload"],
        "markdown_report": final_state["markdown_report"],
    }
