from __future__ import annotations

import json
import os
import re
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session

from .db import Report
from .engine import get_call_analytics, get_network_analytics

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")


def ollama_status() -> tuple[bool, str]:
    try:
        r = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=1.2)
        if r.status_code != 200:
            return False, OLLAMA_MODEL
        models = [m["name"] for m in r.json().get("models", []) if "name" in m]
        if not models:
            return False, OLLAMA_MODEL
        if OLLAMA_MODEL in models:
            return True, OLLAMA_MODEL
        for m in models:
            if "qwen" in m.lower() or "llama" in m.lower():
                return True, m
        return True, models[0]
    except Exception:
        return False, OLLAMA_MODEL


def _ask_ollama(prompt: str, use_ollama: bool) -> tuple[dict[str, Any] | None, str]:
    if not use_ollama:
        return None, "deterministic-fallback"
    ok, model = ollama_status()
    if not ok:
        return None, "deterministic-fallback"
    try:
        r = httpx.post(
            f"{OLLAMA_URL}/api/generate",
            json={"model": model, "prompt": prompt, "stream": False, "format": "json"},
            timeout=20.0,
        )
        m = re.search(r"\{.*\}", r.json().get("response", ""), re.DOTALL)
        if r.status_code == 200 and m:
            return json.loads(m.group(0)), f"ollama/{model}"
    except Exception:
        pass
    return None, "deterministic-fallback"


class WorkflowState(TypedDict, total=False):
    node_filter: str | None
    use_ollama: bool
    evidence: dict[str, Any]
    ai_provider: str
    payload: dict[str, Any]
    markdown: str


def run_call_rca(db: Session, node_filter: str | None = None, use_ollama: bool = True) -> Report:
    def collect(s: WorkflowState) -> WorkflowState:
        return {"evidence": get_call_analytics(db, s.get("node_filter"))}

    def reason(s: WorkflowState) -> WorkflowState:
        ev = s["evidence"]
        if ev.get("empty"):
            return {
                "ai_provider": "deterministic-fallback",
                "payload": {"severity": "INFO", "summary": "No CDR data loaded.", "causes": [], "actions": []},
                "markdown": "# Call Log RCA\n\nNo CDR data loaded.",
            }
        prompt = (
            "You are a VoIP Telecom Root Cause Analyst. Analyze this C99 CDR analysis JSON and return JSON with keys "
            '"summary", "causes" (list), "actions" (list):\n'
            + json.dumps({"kpis": ev["kpis"], "nodes": ev["nodes"], "findings": ev["findings"], "failure_codes": ev["failure_codes"][:8]})
        )
        ai_json, provider = _ask_ollama(prompt, s.get("use_ollama", True))
        findings = ev.get("findings", [])
        sev = "CRITICAL" if any(f["severity"] == "CRITICAL" for f in findings) else ("HIGH" if findings else "LOW")

        if ai_json and "summary" in ai_json:
            summary = str(ai_json["summary"])
            causes = [str(x) for x in ai_json.get("causes", [])]
            actions = [str(x) for x in ai_json.get("actions", [])]
        else:
            k = ev["kpis"]
            summary = (
                f"Analyzed {k['total_calls']} VoIP CDRs via C99 engine ({ev.get('c_elapsed_ms', 0)} ms): "
                f"Answered {k['success_rate']}%, Failed {k['failure_rate']}%, Dropped {k['drop_rate']}%, "
                f"Avg PDD {k['avg_pdd_ms']} ms, Avg MOS {k['avg_mos']}."
            )
            causes = [f"{f['node_id']} ({f['top_code']}): {f['probable_cause']}" for f in findings]
            actions = [f"{f['node_id']}: {f['recommended_action']}" for f in findings]

        md = "\n".join([
            "# Call Log Root Cause Analysis",
            f"- **Severity:** {sev} | **AI Engine:** `{provider}`",
            "",
            "## Summary",
            summary,
            "",
            "## Root Causes",
            *[f"- {c}" for c in causes],
            "",
            "## Recommended Actions",
            *[f"1. {a}" for a in actions],
        ])
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "causes": causes, "actions": actions, "findings": findings}, "markdown": md}

    g = StateGraph(WorkflowState)
    g.add_node("collect", collect)
    g.add_node("reason", reason)
    g.set_entry_point("collect")
    g.add_edge("collect", "reason")
    g.add_edge("reason", END)
    out = g.compile().invoke({"node_filter": node_filter, "use_ollama": use_ollama})

    rep = Report(
        module="call_rca",
        title=f"VoIP Call RCA — {node_filter or 'All SBCs'}",
        severity=out["payload"]["severity"],
        ai_provider=out["ai_provider"],
        summary=out["payload"]["summary"],
        markdown=out["markdown"],
        payload_json=json.dumps(out["payload"]),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep


def run_network_report(db: Session, node_filter: str | None = None, use_ollama: bool = True) -> Report:
    def collect(s: WorkflowState) -> WorkflowState:
        return {"evidence": get_network_analytics(db, s.get("node_filter"))}

    def reason(s: WorkflowState) -> WorkflowState:
        ev = s["evidence"]
        if ev.get("empty"):
            return {
                "ai_provider": "deterministic-fallback",
                "payload": {"severity": "INFO", "summary": "No network KPI data loaded.", "anomalies": [], "recommendations": []},
                "markdown": "# Network KPI Report\n\nNo network KPI data loaded.",
            }
        anoms = ev.get("anomalies", [])
        prompt = (
            "You are a Telecom Network Performance Analyst. Summarize these KPIs and anomalies and return JSON with keys "
            '"summary", "anomalies" (list), "recommendations" (list):\n'
            + json.dumps({"kpis": ev["kpis"], "top_anomalies": anoms[:12]})
        )
        ai_json, provider = _ask_ollama(prompt, s.get("use_ollama", True))
        sev = "CRITICAL" if sum(1 for a in anoms if a["severity"] == "CRITICAL") >= 3 else ("HIGH" if anoms else "LOW")

        if ai_json and "summary" in ai_json:
            summary = str(ai_json["summary"])
            anom_lines = [str(x) for x in ai_json.get("anomalies", [])]
            recs = [str(x) for x in ai_json.get("recommendations", [])]
        else:
            k = ev["kpis"]
            summary = (
                f"Analyzed {k['total_samples']} KPI intervals across {k['node_count']} operator nodes "
                f"({', '.join(k['kpi_types'])}). Mean={k['mean_value']}, P95={k['p95_value']}. "
                f"Detected {len(anoms)} anomalous window(s)."
            )
            anom_lines = [
                f"{a['node_id']} ({a['kpi_name']}) steps {a['start_step']}..{a['end_step']}: "
                f"{a['points']} pts, peak |z|={a['peak_z']}, range {a['min_val']}..{a['max_val']}"
                for a in anoms[:10]
            ]
            recs = [
                "Investigate nodes with recurring zero-dropouts and high |z| spikes for collector or link disruptions.",
                "Review multi-day baseline shifts against BGP/VPN routing changes.",
            ]

        md = "\n".join([
            "# Network Operator KPI & Anomaly Report",
            f"- **Severity:** {sev} | **AI Engine:** `{provider}`",
            "",
            "## Summary",
            summary,
            "",
            "## Top Anomalies",
            *[f"- {a}" for a in anom_lines],
            "",
            "## Recommendations",
            *[f"1. {r}" for r in recs],
        ])
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "anomalies": anom_lines, "recommendations": recs}, "markdown": md}

    g = StateGraph(WorkflowState)
    g.add_node("collect", collect)
    g.add_node("reason", reason)
    g.set_entry_point("collect")
    g.add_edge("collect", "reason")
    g.add_edge("reason", END)
    out = g.compile().invoke({"node_filter": node_filter, "use_ollama": use_ollama})

    rep = Report(
        module="network_report",
        title=f"Network KPI Report — {node_filter or 'All Nodes'}",
        severity=out["payload"]["severity"],
        ai_provider=out["ai_provider"],
        summary=out["payload"]["summary"],
        markdown=out["markdown"],
        payload_json=json.dumps(out["payload"]),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep
