from __future__ import annotations

import json
import os
import re
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, StateGraph
from sqlalchemy.orm import Session

from .db import ROOT_DIR, Report
from .engine import get_call_analytics, get_network_analytics


def _load_dotenv_if_present() -> None:
    env_path = ROOT_DIR / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            os.environ.setdefault(k, v)


_load_dotenv_if_present()

GEMINI_DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"

# Runtime-only in-memory overrides so operators can test/clear keys in the UI session without modifying .env.
_RUNTIME_API_KEY: str | None = None
_RUNTIME_MODEL: str | None = None


def _resolve_gemini_config() -> tuple[str, str]:
    if _RUNTIME_API_KEY is not None:
        key = _RUNTIME_API_KEY
    else:
        key = os.getenv("GEMINI_API_KEY", "") or os.getenv("GOOGLE_API_KEY", "")
    model = (_RUNTIME_MODEL or os.getenv("GEMINI_MODEL", "") or GEMINI_DEFAULT_MODEL).strip() or GEMINI_DEFAULT_MODEL
    return key.strip(), model


def set_gemini_config(api_key: str | None = None, model: str | None = None, clear_key: bool = False) -> dict[str, Any]:
    global _RUNTIME_API_KEY, _RUNTIME_MODEL
    if clear_key:
        _RUNTIME_API_KEY = ""
    elif api_key is not None and api_key.strip():
        _RUNTIME_API_KEY = api_key.strip()
    if model is not None and model.strip():
        _RUNTIME_MODEL = model.strip()
    return gemini_status()


def gemini_status() -> dict[str, Any]:
    key, model = _resolve_gemini_config()
    configured = bool(key)
    masked = f"{key[:4]}...{key[-4:]}" if len(key) >= 10 else ("configured" if configured else "")
    return {
        "configured": configured,
        "model": model,
        "masked_key": masked,
        "provider": f"gemini/{model}" if configured else "deterministic-fallback",
    }


def _extract_json(text: str) -> dict[str, Any] | None:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", cleaned, flags=re.DOTALL).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass
    m = re.search(r"\{.*\}", cleaned, re.DOTALL)
    if m:
        try:
            parsed = json.loads(m.group(0))
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return None
    return None


def ask_gemini_json(prompt: str, use_ai: bool = True) -> tuple[dict[str, Any] | None, str]:
    if not use_ai:
        return None, "deterministic-fallback"
    key, model = _resolve_gemini_config()
    if not key:
        return None, "deterministic-fallback"
    try:
        r = httpx.post(
            f"{GEMINI_API_BASE}/{model}:generateContent",
            headers={"x-goog-api-key": key, "Content-Type": "application/json"},
            json={
                "contents": [{"parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
            },
            timeout=25.0,
        )
        if r.status_code != 200:
            return None, "deterministic-fallback"
        data = r.json()
        parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
        raw_text = "".join(str(p.get("text", "")) for p in parts)
        parsed = _extract_json(raw_text)
        if parsed is not None:
            return parsed, f"gemini/{model}"
    except Exception:
        pass
    return None, "deterministic-fallback"


class WorkflowState(TypedDict, total=False):
    node_filter: str | None
    use_ai: bool
    evidence: dict[str, Any]
    ai_provider: str
    payload: dict[str, Any]
    markdown: str


def run_call_rca(db: Session, node_filter: str | None = None, use_ai: bool = True) -> Report:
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
            '"summary" (string), "causes" (list of strings), "actions" (list of strings):\n'
            + json.dumps({
                "kpis": ev["kpis"],
                "triage": ev.get("triage", {}),
                "nodes": ev["nodes"][:8],
                "routes": ev.get("routes", [])[:6],
                "findings": ev["findings"],
                "failure_codes": ev["failure_codes"][:8],
            })
        )
        ai_json, provider = ask_gemini_json(prompt, s.get("use_ai", True))
        findings = ev.get("findings", [])
        sev = "CRITICAL" if any(f["severity"] == "CRITICAL" for f in findings) else ("HIGH" if findings else "LOW")

        if ai_json and "summary" in ai_json:
            summary = str(ai_json["summary"])
            causes = [str(x) for x in ai_json.get("causes", [])]
            actions = [str(x) for x in ai_json.get("actions", [])]
        else:
            k = ev["kpis"]
            tr = ev.get("triage", {})
            summary = (
                f"Reviewed {k['total_calls']:,} call logs: {k['success_rate']}% connected cleanly, "
                f"{tr.get('routing_signaling_errors', 0):,} failed to connect or dropped early, and "
                f"{tr.get('media_degraded_answered', 0):,} experienced choppy audio or lag "
                f"(average setup time {round(k['avg_pdd_ms'])} ms, voice clarity {k['avg_mos']}/4.4)."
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
            *[f"{i}. {a}" for i, a in enumerate(actions, 1)],
        ])
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "causes": causes, "actions": actions, "findings": findings}, "markdown": md}

    g = StateGraph(WorkflowState)
    g.add_node("collect", collect)
    g.add_node("reason", reason)
    g.set_entry_point("collect")
    g.add_edge("collect", "reason")
    g.add_edge("reason", END)
    out = g.compile().invoke({"node_filter": node_filter, "use_ai": use_ai})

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


def run_network_report(db: Session, node_filter: str | None = None, use_ai: bool = True) -> Report:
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
        co = ev.get("co_incidents", [])
        prompt = (
            "You are a Telecom Network Performance Analyst. Using this telemetry summary (KPI families, co-incident "
            "multi-node outages, correlated node pairs, and top anomalies), return JSON with keys "
            '"summary" (plain executive overview), "anomalies" (list of key outage/shift highlights), and '
            '"recommendations" (list of concrete operator actions):\n'
            + json.dumps({
                "kpis": ev["kpis"],
                "kpi_families": ev.get("kpi_families", []),
                "co_incidents": co[:8],
                "correlated_pairs": ev.get("correlated_pairs", [])[:6],
                "top_anomalies": anoms[:12],
            })
        )
        ai_json, provider = ask_gemini_json(prompt, s.get("use_ai", True))
        sev = "CRITICAL" if sum(1 for a in anoms if a["severity"] == "CRITICAL") >= 3 or any(c.get("has_blackout") for c in co) else ("HIGH" if anoms else "LOW")

        if ai_json and "summary" in ai_json:
            summary = str(ai_json["summary"])
            anom_lines = [str(x) for x in ai_json.get("anomalies", [])]
            recs = [str(x) for x in ai_json.get("recommendations", [])]
        else:
            k = ev["kpis"]
            fam_notes = [f"{f['kpi_name']}: {f['nodes']} nodes, mean {f['mean']} (median {f['median']}, max {f['max']})" for f in ev.get("kpi_families", [])]
            corr = ev.get("correlated_pairs", [])
            summary = (
                f"Analyzed {k['total_samples']:,} network measurements across {k['node_count']} locations "
                f"({', '.join(k['kpi_types'])}). Detected {len(anoms)} unusual service windows and "
                f"{len(co)} simultaneous multi-location outages."
            )
            anom_lines = [
                f"Shared {c['kpi_name']} outage ({c.get('start_time', '')}, {c.get('duration_mins', 5)} mins) across {', '.join(c['nodes'])}"
                for c in co[:4]
            ] + [
                f"{a['node_id']} ({a['kpi_name']}) during {a.get('start_time', '')}–{a.get('end_time', '')} "
                f"({a.get('duration_mins', 5)} mins): dropped {a.get('drop_pct', 0)}% below normal "
                f"(range {a['min_val']}–{a['max_val']} vs baseline {a.get('baseline_val', '-')})"
                for a in anoms[:8]
            ]
            recs = [
                "Inspect shared upstream collectors or switches where multiple session nodes dropped to zero simultaneously.",
                "Review multi-day VPN and downstream traffic shifts against recent routing or tunnel changes.",
            ]
            if corr:
                recs.append(f"Correlated pair check: {corr[0]['node_a']} and {corr[0]['node_b']} move together (r={corr[0]['correlation']}); audit shared transit paths.")
            if fam_notes:
                recs.append("KPI baselines — " + "; ".join(fam_notes) + ".")

        md = "\n".join([
            "# Network Health & Anomaly Report",
            f"- **Severity:** {sev} | **Generated by:** `{provider}`",
            "",
            "## Summary",
            summary,
            "",
            "## Key Anomalies",
            *[f"- {a}" for a in anom_lines],
            "",
            "## Recommended Next Steps",
            *[f"{i}. {r}" for i, r in enumerate(recs, 1)],
        ])
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "anomalies": anom_lines, "recommendations": recs}, "markdown": md}

    g = StateGraph(WorkflowState)
    g.add_node("collect", collect)
    g.add_node("reason", reason)
    g.set_entry_point("collect")
    g.add_edge("collect", "reason")
    g.add_edge("reason", END)
    out = g.compile().invoke({"node_filter": node_filter, "use_ai": use_ai})

    rep = Report(
        module="network_report",
        title=f"Network Health Briefing — {node_filter or 'All Locations'}",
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


def run_combined_digest(db: Session, use_ai: bool = True) -> Report:
    calls = get_call_analytics(db)
    net = get_network_analytics(db)
    ck = calls.get("kpis", {})
    tr = calls.get("triage", {})
    co = net.get("co_incidents", [])
    findings = calls.get("findings", [])

    prompt = (
        "You are a Principal Telecom SRE. Correlate VoIP SBC call logs with network telemetry and return JSON "
        'with keys "summary" (executive briefing), "causes" (list of strings), "actions" (list of prioritized fixes):\n'
        + json.dumps({
            "call_kpis": ck,
            "call_triage": tr,
            "call_findings": findings[:5],
            "network_kpis": net.get("kpis", {}),
            "co_incidents": co[:5],
        })
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)

    if ai_json and "summary" in ai_json:
        summary = str(ai_json["summary"])
        causes = [str(x) for x in ai_json.get("causes", [])]
        actions = [str(x) for x in ai_json.get("actions", [])]
    else:
        summary = (
            f"Combined Operations Digest: {ck.get('total_calls', 0):,} call records "
            f"({ck.get('success_rate', 0)}% connected cleanly, {tr.get('media_degraded_answered', 0):,} with poor audio) "
            f"and {net.get('kpis', {}).get('total_samples', 0):,} network measurements across "
            f"{net.get('kpis', {}).get('node_count', 0)} locations ({len(co)} multi-location outages detected)."
        )
        causes = [f"Call Site {f['node_id']}: {f['probable_cause']}" for f in findings] + [
            f"Shared {c['kpi_name']} outage ({c.get('start_time', '')}, {c.get('duration_mins', 5)} mins) across {', '.join(c['nodes'])}"
            for c in co[:4]
        ]
        actions = [f"{f['node_id']}: {f['recommended_action']}" for f in findings] + [
            "Verify shared upstream collector/router health during multi-node session drops."
        ]

    sev = "CRITICAL" if (findings or any(c.get("has_blackout") for c in co)) else "HIGH"
    md = "\n".join([
        "# Combined Operations Executive Digest",
        f"- **Severity:** {sev} | **AI Engine:** `{provider}`",
        "",
        "## Executive Summary",
        summary,
        "",
        "## Key Findings & Root Causes",
        *[f"- {c}" for c in causes],
        "",
        "## Action Plan",
        *[f"{i}. {a}" for i, a in enumerate(actions, 1)],
    ])
    rep = Report(
        module="combined_digest",
        title="Combined Call & Network Executive Digest",
        severity=sev,
        ai_provider=provider,
        summary=summary,
        markdown=md,
        payload_json=json.dumps({"severity": sev, "summary": summary, "causes": causes, "actions": actions}),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    return rep


def answer_operator_question(db: Session, question: str, use_ai: bool = True) -> dict[str, Any]:
    q = question.strip()
    calls = get_call_analytics(db)
    net = get_network_analytics(db)

    context = {
        "call_summary": calls.get("kpis", {}),
        "call_triage": calls.get("triage", {}),
        "call_sites": calls.get("nodes", [])[:6],
        "top_routes": calls.get("routes", [])[:5],
        "network_families": net.get("kpi_families", []),
        "multi_node_outages": net.get("co_incidents", [])[:5],
        "sessions_health": net.get("sessions_health", []),
    }
    prompt = (
        "You are a helpful Telecom Operations Assistant. Answer the user's question in plain, non-jargon English "
        "using ONLY the metrics in this JSON. Return JSON with keys \"answer\" (2-4 clear sentences), "
        "\"highlights\" (list of 2-3 short bullet facts), and \"suggested_tab\" (one of overview, calls, network, reports, devsecops).\n"
        f"Question: {q}\nData: {json.dumps(context)}"
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)
    if ai_json and "answer" in ai_json:
        return {
            "answer": str(ai_json["answer"]),
            "highlights": [str(x) for x in ai_json.get("highlights", [])],
            "suggested_tab": str(ai_json.get("suggested_tab", "overview")),
            "provider": provider,
        }

    ql = q.lower()
    ck = calls.get("kpis", {})
    tr = calls.get("triage", {})
    co = net.get("co_incidents", [])
    nodes = calls.get("nodes", [])

    matched_site = next((n for n in nodes if n["node_id"].lower() in ql), None)
    if matched_site:
        ans = (
            f"At {matched_site['node_id']}, {matched_site['problem_rate']}% of {matched_site['total_calls']:,} calls "
            f"failed or dropped early (mostly {matched_site['top_code']}). Connected calls had an average audio clarity "
            f"of {matched_site['avg_mos']}/4.4 and took {round(matched_site['avg_pdd_ms'])} ms to set up."
        )
        return {
            "answer": ans,
            "highlights": [
                f"Total calls: {matched_site['total_calls']:,}",
                f"Media quality issues: {matched_site['media_degraded_calls']:,} calls ({matched_site['media_degraded_rate']}%)",
                f"Dropped audio packets: {int(matched_site['total_rtp_lost']):,}",
            ],
            "suggested_tab": "calls",
            "provider": "deterministic-fallback",
        }

    if any(w in ql for w in ("network", "session", "outage", "blackout", "node", "r2", "r8", "r9", "vpn", "traffic")):
        top_co = co[0] if co else None
        ans = (
            f"Across {net.get('kpis', {}).get('node_count', 0)} monitored network nodes, {len(co)} simultaneous "
            "multi-node disruptions occurred."
            + (
                f" The largest happened on {top_co['start_time']} ({top_co['duration_mins']} mins), affecting "
                f"{len(top_co['nodes'])} {top_co['kpi_name']} nodes together."
                if top_co
                else ""
            )
        )
        return {
            "answer": ans,
            "highlights": [
                f"KPI families tracked: {', '.join(f['kpi_name'] for f in net.get('kpi_families', []))}",
                f"Total unusual windows: {len(net.get('anomalies', []))}",
            ],
            "suggested_tab": "network",
            "provider": "deterministic-fallback",
        }

    ans = (
        f"Out of {ck.get('total_calls', 0):,} call logs, {ck.get('success_rate', 0)}% connected cleanly, "
        f"{tr.get('routing_signaling_errors', 0):,} failed to connect (mostly unreachable routes or early hang-ups), "
        f"and {tr.get('media_degraded_answered', 0):,} connected calls suffered poor audio clarity or packet loss."
    )
    return {
        "answer": ans,
        "highlights": [
            f"Average call setup time: {round(ck.get('avg_pdd_ms', 0))} ms",
            f"Voice clarity score: {ck.get('avg_mos', 0)} / 4.4",
            f"Simultaneous network outages: {len(co)}",
        ],
        "suggested_tab": "calls",
        "provider": "deterministic-fallback",
    }
