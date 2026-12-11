from __future__ import annotations

import json
import os
import re
from typing import Any, TypedDict

import httpx
from langgraph.graph import END, StateGraph
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .db import ROOT_DIR, CallSourceFile, NetworkKpi, Report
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

GEMINI_DEFAULT_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.1-flash-lite")
GEMINI_FAILOVER_CHAIN = (
    "gemini-3.1-flash-lite",
    "gemini-flash-lite-latest",
    "gemini-2.5-flash",
    "gemini-3-flash-preview",
)
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,80}$")

# Runtime-only in-memory overrides so operators can test/clear keys in the UI session without modifying .env.
_RUNTIME_API_KEY: str | None = None
_RUNTIME_MODEL: str | None = None
_QA_CACHE: dict[tuple[str, str, str, str], dict[str, Any]] = {}


def _validate_model_name(model: str) -> str:
    cleaned = model.strip()
    if not _MODEL_NAME_RE.fullmatch(cleaned) or ".." in cleaned:
        raise ValueError("Invalid Gemini model name format.")
    return cleaned


def _resolve_gemini_config() -> tuple[str, str]:
    if _RUNTIME_API_KEY is not None:
        key = _RUNTIME_API_KEY
    else:
        key = os.getenv("GEMINI_API_KEY", "") or os.getenv("GOOGLE_API_KEY", "")
    model = (_RUNTIME_MODEL or os.getenv("GEMINI_MODEL", "") or GEMINI_DEFAULT_MODEL).strip() or GEMINI_DEFAULT_MODEL
    model = _validate_model_name(model)
    return key.strip(), model


def set_gemini_config(api_key: str | None = None, model: str | None = None, clear_key: bool = False) -> dict[str, Any]:
    global _RUNTIME_API_KEY, _RUNTIME_MODEL
    if clear_key:
        _RUNTIME_API_KEY = ""
    elif api_key is not None and api_key.strip():
        clean_key = api_key.strip()
        if any(ch in clean_key for ch in ("\r", "\n", "\x00")):
            raise ValueError("Invalid characters in API key.")
        _RUNTIME_API_KEY = clean_key
    if model is not None and model.strip():
        _RUNTIME_MODEL = _validate_model_name(model)
    return gemini_status()


def gemini_status() -> dict[str, Any]:
    key, model = _resolve_gemini_config()
    configured = bool(key)
    masked = f"{key[:4]}...{key[-4:]}" if len(key) >= 10 else ("configured" if configured else "")
    return {
        "configured": configured,
        "model": model,
        "masked_key": masked,
        "provider": f"gemini/{model}" if configured else "unconfigured",
    }


class GeminiError(RuntimeError):
    """Raised when Gemini is unconfigured, unreachable, or returns an invalid response."""


def _post_gemini(body: dict[str, Any], timeout: float = 25.0) -> tuple[dict[str, Any], str]:
    import time

    key, model = _resolve_gemini_config()
    if not key:
        raise GeminiError("GEMINI_API_KEY is not configured. Add it in .env or Data Sources.")
    candidates = list(dict.fromkeys([model, *GEMINI_FAILOVER_CHAIN]))
    headers = {"x-goog-api-key": key, "Content-Type": "application/json"}
    last_err: str | None = None
    for idx, cand in enumerate(candidates):
        url = f"{GEMINI_API_BASE}/{cand}:generateContent"
        try:
            r = httpx.post(url, headers=headers, json=body, timeout=timeout)
        except Exception as e:
            last_err = f"Gemini request failed ({cand}): {e}"
            continue
        if r.status_code == 200:
            return r.json(), cand
        last_err = f"Gemini HTTP {r.status_code} ({cand}): {getattr(r, 'text', '')[:200]}"
        if r.status_code in (404, 429, 503) and idx < len(candidates) - 1:
            time.sleep(0.25)
            continue
        break
    raise GeminiError(last_err or "Gemini request failed.")


def test_gemini_connection() -> dict[str, Any]:
    import time

    t0 = time.perf_counter()
    data, model = _post_gemini(
        {
            "contents": [{"parts": [{"text": 'Reply with JSON: {"ok": true, "status": "connected"}'}]}],
            "generationConfig": {"temperature": 0.0, "responseMimeType": "application/json"},
        },
        timeout=15.0,
    )
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
    raw_text = "".join(str(p.get("text", "")) for p in parts if not p.get("thought"))
    parsed = _extract_json(raw_text)
    if not parsed:
        raise GeminiError("Gemini returned non-JSON response on health check.")
    return {"ok": True, "model": model, "provider": f"gemini/{model}", "latency_ms": latency_ms, "reply": parsed}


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


def ask_gemini_json(prompt: str, use_ai: bool = True) -> tuple[dict[str, Any], str]:
    if not use_ai:
        raise GeminiError("Fallback disabled: Gemini AI execution is required.")
    data, model = _post_gemini(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        },
        timeout=25.0,
    )
    parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
    raw_text = "".join(str(p.get("text", "")) for p in parts if not p.get("thought"))
    parsed = _extract_json(raw_text)
    if parsed is None:
        raise GeminiError("Gemini returned an unparseable JSON payload.")
    return parsed, f"gemini/{model}"


def call_gemini_tools(
    contents: list[dict[str, Any]],
    tools: list[dict[str, Any]],
    system_instruction: str,
    use_ai: bool = True,
) -> tuple[dict[str, Any], str]:
    if not use_ai:
        raise GeminiError("Fallback disabled: Gemini AI execution is required.")
    data, model = _post_gemini(
        {
            "systemInstruction": {"parts": [{"text": system_instruction}]},
            "contents": contents,
            "tools": tools,
            "generationConfig": {"temperature": 0.15},
        },
        timeout=45.0,
    )
    content = data.get("candidates", [{}])[0].get("content")
    if isinstance(content, dict) and content.get("parts"):
        return content, f"gemini/{model}"
    raise GeminiError("Gemini returned an empty candidate response.")


def _dataset_fingerprint(db: Session, module: str, node_filter: str | None = None) -> str:
    active_cdr = db.execute(select(CallSourceFile.id, CallSourceFile.row_count).order_by(CallSourceFile.id.desc())).first()
    net_count, net_max_id = db.execute(select(func.count(NetworkKpi.id), func.max(NetworkKpi.id))).one()
    cdr_sig = f"{active_cdr[0]}:{active_cdr[1]}" if active_cdr else "none"
    net_sig = f"{int(net_count or 0)}:{int(net_max_id or 0)}"
    scope = (node_filter or "*").strip() or "*"
    if module == "call_rca":
        return f"call_rca|{scope}|{cdr_sig}"
    if module == "network_report":
        return f"network_report|{scope}|{net_sig}"
    return f"{module}|{scope}|{cdr_sig}|{net_sig}"


def _find_cached_report(db: Session, module: str, fingerprint: str) -> Report | None:
    rows = db.scalars(select(Report).where(Report.module == module).order_by(desc(Report.id)).limit(25)).all()
    for r in rows:
        try:
            payload = json.loads(r.payload_json or "{}")
        except Exception:
            continue
        if payload.get("dataset_fingerprint") == fingerprint:
            setattr(r, "cached", True)
            return r
    return None


def _as_str_list(val: Any) -> list[str]:
    if not val:
        return []
    if isinstance(val, str):
        return [val.strip()] if val.strip() else []
    if not isinstance(val, list):
        return [str(val)]
    out: list[str] = []
    for item in val:
        if isinstance(item, dict):
            parts = [f"{k}: {v}" for k, v in item.items() if v not in (None, "", [])]
            if parts:
                out.append(" | ".join(parts))
        elif item is not None:
            s = str(item).strip()
            if s:
                out.append(s)
    return out


class WorkflowState(TypedDict, total=False):
    node_filter: str | None
    use_ai: bool
    evidence: dict[str, Any]
    ai_provider: str
    payload: dict[str, Any]
    markdown: str


def run_call_rca(db: Session, node_filter: str | None = None, use_ai: bool = True, force_refresh: bool = False) -> Report:
    fp = _dataset_fingerprint(db, "call_rca", node_filter)
    if use_ai and not force_refresh:
        cached = _find_cached_report(db, "call_rca", fp)
        if cached:
            return cached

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
            "You are a VoIP Telecom Root Cause Analyst. Write a crisp report from this pre-computed C99 summary. "
            'Return JSON with string "summary", and lists of plain strings "causes" and "actions":\n'
            + json.dumps({
                "kpis": ev["kpis"],
                "triage": ev.get("triage", {}),
                "nodes": ev["nodes"][:6],
                "routes": ev.get("routes", [])[:5],
                "findings": ev["findings"][:5],
                "failure_codes": ev["failure_codes"][:6],
            })
        )
        ai_json, provider = ask_gemini_json(prompt, s.get("use_ai", True))
        findings = ev.get("findings", [])
        sev = "CRITICAL" if any(f["severity"] == "CRITICAL" for f in findings) else ("HIGH" if findings else "LOW")
        if "summary" not in ai_json:
            raise GeminiError("Gemini Call RCA response missing required 'summary' field.")
        summary = str(ai_json["summary"])
        causes = _as_str_list(ai_json.get("causes", []))
        actions = _as_str_list(ai_json.get("actions", []))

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
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "causes": causes, "actions": actions, "findings": findings, "dataset_fingerprint": fp}, "markdown": md}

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
    setattr(rep, "cached", False)
    return rep


def run_network_report(db: Session, node_filter: str | None = None, use_ai: bool = True, force_refresh: bool = False) -> Report:
    fp = _dataset_fingerprint(db, "network_report", node_filter)
    if use_ai and not force_refresh:
        cached = _find_cached_report(db, "network_report", fp)
        if cached:
            return cached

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
            "You are a Telecom Network Performance Analyst. Summarize these pre-computed network telemetry findings. "
            'Return JSON with string "summary", and lists of plain strings "anomalies" and "recommendations":\n'
            + json.dumps({
                "kpis": ev["kpis"],
                "kpi_families": ev.get("kpi_families", []),
                "co_incidents": co[:5],
                "correlated_pairs": ev.get("correlated_pairs", [])[:4],
                "top_anomalies": anoms[:6],
            })
        )
        ai_json, provider = ask_gemini_json(prompt, s.get("use_ai", True))
        sev = "CRITICAL" if sum(1 for a in anoms if a["severity"] == "CRITICAL") >= 3 or any(c.get("has_blackout") for c in co) else ("HIGH" if anoms else "LOW")
        if "summary" not in ai_json:
            raise GeminiError("Gemini Network Report response missing required 'summary' field.")
        summary = str(ai_json["summary"])
        anom_lines = _as_str_list(ai_json.get("anomalies", []))
        recs = _as_str_list(ai_json.get("recommendations", []))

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
        return {"ai_provider": provider, "payload": {"severity": sev, "summary": summary, "anomalies": anom_lines, "recommendations": recs, "dataset_fingerprint": fp}, "markdown": md}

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
    setattr(rep, "cached", False)
    return rep


def run_combined_digest(db: Session, use_ai: bool = True, force_refresh: bool = False) -> Report:
    fp = _dataset_fingerprint(db, "combined_digest")
    if use_ai and not force_refresh:
        cached = _find_cached_report(db, "combined_digest", fp)
        if cached:
            return cached

    calls = get_call_analytics(db)
    net = get_network_analytics(db)
    ck = calls.get("kpis", {})
    tr = calls.get("triage", {})
    co = net.get("co_incidents", [])
    findings = calls.get("findings", [])

    prompt = (
        "You are a Principal Telecom SRE. Write an executive digest from these pre-computed C99 call and network stats. "
        'Return JSON with string "summary", and lists of plain strings "causes" and "actions":\n'
        + json.dumps({
            "call_kpis": ck,
            "call_triage": tr,
            "call_findings": findings[:4],
            "network_kpis": net.get("kpis", {}),
            "co_incidents": co[:4],
        })
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)
    if "summary" not in ai_json:
        raise GeminiError("Gemini Combined Digest response missing required 'summary' field.")
    summary = str(ai_json["summary"])
    causes = _as_str_list(ai_json.get("causes", []))
    actions = _as_str_list(ai_json.get("actions", []))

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
        payload_json=json.dumps({"severity": sev, "summary": summary, "causes": causes, "actions": actions, "dataset_fingerprint": fp}),
    )
    db.add(rep)
    db.commit()
    db.refresh(rep)
    setattr(rep, "cached", False)
    return rep


def answer_operator_question(
    db: Session,
    question: str,
    use_ai: bool = True,
    history: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    q = question.strip()
    if not q:
        raise ValueError("Question must not be empty.")
    fp = _dataset_fingerprint(db, "ask")
    recent_turns = [
        {"role": t.get("role", "user"), "text": str(t.get("text", ""))[:300]}
        for t in (history or [])[-6:]
        if t.get("text")
    ]
    _, active_model = _resolve_gemini_config()
    db_key = str(getattr(db.get_bind(), "url", "default"))
    qa_key = (db_key, fp, q.lower(), active_model)
    if use_ai and not recent_turns and qa_key in _QA_CACHE:
        cached_ans = dict(_QA_CACHE[qa_key])
        cached_ans["cached"] = True
        return cached_ans

    calls = get_call_analytics(db)
    net = get_network_analytics(db)

    ck = calls.get("kpis", {})
    tr = calls.get("triage", {})
    nk = net.get("kpis", {})
    co = net.get("co_incidents", [])

    context = {
        "cdr_source": {
            "source_file": calls.get("source_file"),
            "c_elapsed_ms": calls.get("c_elapsed_ms"),
            "kpis": ck,
            "triage": tr,
        },
        "call_sites": calls.get("nodes", []),
        "top_routes": calls.get("routes", [])[:8],
        "network_source": {
            "total_samples": nk.get("total_samples"),
            "node_count": nk.get("node_count"),
            "kpi_families": net.get("kpi_families", []),
            "node_summary": net.get("node_summary", []),
            "multi_node_outages": co[:8],
            "correlated_pairs": net.get("correlated_pairs", [])[:6],
            "sessions_health": net.get("sessions_health", []),
            "top_anomalies": net.get("anomalies", [])[:8],
        },
    }
    prompt = (
        "You are a helpful Telecom Operations Assistant. Answer the user's question in plain, non-jargon English "
        "using ONLY the telemetry JSON provided. Return JSON with keys:\n"
        '- "answer": 2-4 clear sentences citing exact observed figures\n'
        '- "reasoning": 1-2 sentences explaining how the evidence connects to the conclusion (XAI rationale)\n'
        '- "highlights": list of 2-4 short bullet facts\n'
        '- "citations": list of 2-4 grounded evidence objects with keys "source" (e.g. "VoIP CDR (C99)" or "Network KPIs"), '
        '"scope" (e.g. "Lon-Site" or "r2..r11"), "metric", and "value"\n'
        '- "suggested_tab": one of "overview", "calls", "network", "reports"\n'
        f"Conversation history: {json.dumps(recent_turns)}\n"
        f"Question: {q}\nTelemetry JSON: {json.dumps(context)}"
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)
    if "answer" not in ai_json:
        raise GeminiError("Gemini Q&A response missing required 'answer' field.")

    citations = []
    for c in (ai_json.get("citations") or []):
        if isinstance(c, dict):
            citations.append({
                "source": str(c.get("source", "Telemetry")),
                "scope": str(c.get("scope", "Global")),
                "metric": str(c.get("metric", "metric")),
                "value": str(c.get("value", "")),
            })

    provenance = {
        "cdr_file": calls.get("source_file") or "none",
        "cdr_rows": int(ck.get("total_calls", 0) or 0),
        "c_elapsed_ms": calls.get("c_elapsed_ms"),
        "network_samples": int(nk.get("total_samples", 0) or 0),
        "network_nodes": int(nk.get("node_count", 0) or 0),
        "co_incident_count": len(co),
    }

    result = {
        "answer": str(ai_json["answer"]),
        "reasoning": str(ai_json.get("reasoning", "")),
        "highlights": _as_str_list(ai_json.get("highlights", [])),
        "citations": citations,
        "provenance": provenance,
        "suggested_tab": str(ai_json.get("suggested_tab", "overview")),
        "provider": provider,
        "cached": False,
    }
    if use_ai and not recent_turns:
        if len(_QA_CACHE) >= 128:
            _QA_CACHE.clear()
        _QA_CACHE[qa_key] = result
    return result
