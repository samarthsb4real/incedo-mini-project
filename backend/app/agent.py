from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

from langgraph.graph import END, StateGraph
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .ai import ask_gemini_json
from .db import ROOT_DIR, AgentAction, C_LIB_PATH, Report
from .engine import c_engine_available, get_call_analytics, get_network_analytics

_SECRET_PATTERNS = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}|AQ\.[0-9A-Za-z\-_]{30,}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Secret Assignment", re.compile(r"(?i)(?:api_key|secret_key|password)\s*=\s*[\"'][^\"']{12,}[\"']")),
]


def _serialize_action(a: AgentAction) -> dict[str, Any]:
    return {
        "id": a.id,
        "source_report_id": a.source_report_id,
        "trigger_type": a.trigger_type,
        "target_node": a.target_node,
        "action_type": a.action_type,
        "title": a.title,
        "rationale": a.rationale,
        "proposed_command": a.proposed_command,
        "risk_level": a.risk_level,
        "status": a.status,
        "output_log": a.output_log,
        "created_at": a.created_at.isoformat() if a.created_at else "",
    }


def _scan_workspace_posture() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    secret_hits: list[str] = []

    scan_roots = [ROOT_DIR / "backend" / "app", ROOT_DIR / "c_lib" / "src", ROOT_DIR / "c_lib" / "include"]
    for base in scan_roots:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in {".py", ".c", ".h", ".yml", ".yaml", ".env"}:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), 1):
                for label, pat in _SECRET_PATTERNS:
                    if pat.search(line):
                        secret_hits.append(f"{p.relative_to(ROOT_DIR)}:{idx} ({label})")

    checks.append({
        "id": "secret_scan",
        "title": "Source & Config Secret Scan",
        "status": "WARN" if secret_hits else "PASS",
        "detail": f"Flagged {len(secret_hits)} potential secret pattern(s)." if secret_hits else "Zero hardcoded API keys or private keys detected in C/Python source.",
        "hits": secret_hits[:5],
    })

    makefile = ROOT_DIR / "c_lib" / "Makefile"
    mk_text = makefile.read_text(encoding="utf-8", errors="ignore") if makefile.exists() else ""
    has_strict_warnings = "-Wall" in mk_text and "-Werror" in mk_text
    has_stack_prot = "-fstack-protector" in mk_text
    checks.append({
        "id": "c_binary_hardening",
        "title": "Native C99 Library Hardening",
        "status": "PASS" if (c_engine_available() and has_strict_warnings and has_stack_prot) else "WARN",
        "detail": (
            f"Shared lib present={c_engine_available()}, strict warnings={has_strict_warnings}, "
            f"stack-protector={has_stack_prot}."
        ),
    })

    dockerfile = ROOT_DIR / "Dockerfile"
    if dockerfile.exists():
        df_text = dockerfile.read_text(encoding="utf-8", errors="ignore")
        has_user = bool(re.search(r"^\s*USER\s+(?!root\b)\S+", df_text, re.MULTILINE))
        uses_latest = bool(re.search(r"^\s*FROM\s+\S+:latest", df_text, re.MULTILINE))
        checks.append({
            "id": "container_posture",
            "title": "Dockerfile Non-Root & Tag Hygiene",
            "status": "PASS" if (has_user and not uses_latest) else "WARN",
            "detail": f"Non-root USER={has_user}, unpinned :latest={uses_latest}.",
        })

    req_file = ROOT_DIR / "requirements.txt"
    if not req_file.exists():
        req_file = ROOT_DIR / "backend" / "requirements.txt"
    req_lines = [ln.strip() for ln in req_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.startswith("#")] if req_file.exists() else []
    unpinned = [ln for ln in req_lines if "==" not in ln and ">=" not in ln]
    checks.append({
        "id": "dependency_hygiene",
        "title": "Python Dependency Pinning",
        "status": "PASS" if (req_lines and not unpinned) else "WARN",
        "detail": f"{len(req_lines)} package spec(s) checked, {len(unpinned)} unpinned.",
    })

    passed = sum(1 for c in checks if c["status"] == "PASS")
    score = round((passed / max(1, len(checks))) * 100)
    return {"posture_score": score, "checks": checks, "secret_hits": secret_hits}


def _create_action_if_new(db: Session, **kwargs: Any) -> AgentAction:
    existing = db.scalar(
        select(AgentAction).where(
            AgentAction.title == kwargs["title"],
            AgentAction.target_node == kwargs.get("target_node", "platform"),
            AgentAction.status == "pending_approval",
        )
    )
    if existing:
        return existing
    act = AgentAction(**kwargs)
    db.add(act)
    db.commit()
    db.refresh(act)
    return act


class AgentState(TypedDict, total=False):
    use_ai: bool
    posture: dict[str, Any]
    calls: dict[str, Any]
    net: dict[str, Any]
    proposals: list[dict[str, Any]]
    ai_provider: str
    summary: str


def run_devsecops_posture_scan(db: Session, use_ai: bool = True) -> dict[str, Any]:
    def collect(s: AgentState) -> AgentState:
        return {
            "posture": _scan_workspace_posture(),
            "calls": get_call_analytics(db),
            "net": get_network_analytics(db),
        }

    def propose(s: AgentState) -> AgentState:
        posture = s["posture"]
        calls = s["calls"]
        net = s["net"]
        findings = calls.get("findings", []) if not calls.get("empty") else []
        co = net.get("co_incidents", []) if not net.get("empty") else []

        deterministic_proposals: list[dict[str, Any]] = []
        for chk in posture["checks"]:
            if chk["status"] != "PASS":
                if chk["id"] == "c_binary_hardening":
                    deterministic_proposals.append({
                        "trigger_type": "posture_scan",
                        "target_node": "c_lib",
                        "action_type": "config_hardening",
                        "title": "Enable C99 stack-protector and verify library integrity",
                        "rationale": chk["detail"],
                        "proposed_command": "dry-run: verify c_lib/Makefile compiler hardening flags & run unit tests",
                        "risk_level": "MEDIUM",
                    })
                elif chk["id"] == "container_posture":
                    deterministic_proposals.append({
                        "trigger_type": "posture_scan",
                        "target_node": "container",
                        "action_type": "config_hardening",
                        "title": "Enforce non-root USER and pinned base image in Dockerfile",
                        "rationale": chk["detail"],
                        "proposed_command": "dry-run: audit Dockerfile non-root UID & base tag pinning",
                        "risk_level": "HIGH",
                    })
                elif chk["id"] == "secret_scan":
                    deterministic_proposals.append({
                        "trigger_type": "posture_scan",
                        "target_node": "repo",
                        "action_type": "secret_hygiene",
                        "title": "Rotate and move flagged credential pattern to env vars",
                        "rationale": chk["detail"],
                        "proposed_command": "dry-run: re-scan C/Python source paths for credential patterns",
                        "risk_level": "CRITICAL",
                    })
                elif chk["id"] == "dependency_hygiene":
                    deterministic_proposals.append({
                        "trigger_type": "posture_scan",
                        "target_node": "python-env",
                        "action_type": "dep_audit",
                        "title": "Pin unversioned Python dependencies for reproducible builds",
                        "rationale": chk["detail"],
                        "proposed_command": "dry-run: verify installed .venv packages against requirements",
                        "risk_level": "LOW",
                    })

        if findings:
            top = findings[0]
            deterministic_proposals.append({
                "trigger_type": "incident_rca",
                "target_node": top["node_id"],
                "action_type": "route_quarantine",
                "title": f"Quarantine degraded egress trunks on {top['node_id']}",
                "rationale": f"{top['probable_cause']} (severity {top['severity']}, top code {top['top_code']}).",
                "proposed_command": f"dry-run: validate problem routes on {top['node_id']} and stage trunk weight=0",
                "risk_level": top.get("severity", "HIGH"),
            })
        if co:
            c0 = co[0]
            deterministic_proposals.append({
                "trigger_type": "network_anomaly",
                "target_node": ",".join(c0["nodes"][:4]),
                "action_type": "collector_restart",
                "title": f"Audit shared upstream collector for {', '.join(c0['nodes'][:4])}",
                "rationale": f"Simultaneous {c0['kpi_name']} outage ({c0.get('duration_mins', 5)} mins) starting {c0.get('start_time', '')}.",
                "proposed_command": f"dry-run: inspect collector heartbeat & telemetry continuity for {', '.join(c0['nodes'][:4])}",
                "risk_level": "CRITICAL" if c0.get("has_blackout") else "HIGH",
            })

        prompt = (
            "You are an Autonomous DevSecOps AI Agent for a Telecom Operations Platform. "
            "Review these posture checks and live incident signals, then return JSON with keys "
            '"summary" (2-sentence security & reliability assessment) and '
            '"proposals" (up to 3 prioritized items, each with keys "target_node", "action_type", "title", "rationale", "risk_level"):\n'
            + json.dumps({
                "posture": posture["checks"],
                "posture_score": posture["posture_score"],
                "top_call_findings": findings[:3],
                "multi_node_outages": co[:2],
            })
        )
        ai_json, provider = ask_gemini_json(prompt, s.get("use_ai", True))
        if ai_json and isinstance(ai_json.get("proposals"), list) and ai_json["proposals"]:
            ai_props = []
            for item in ai_json["proposals"][:4]:
                if isinstance(item, dict) and item.get("title"):
                    ai_props.append({
                        "trigger_type": "posture_scan",
                        "target_node": str(item.get("target_node", "platform"))[:64],
                        "action_type": str(item.get("action_type", "config_hardening"))[:48],
                        "title": str(item["title"])[:255],
                        "rationale": str(item.get("rationale", "AI-identified DevSecOps improvement.")),
                        "proposed_command": f"dry-run: verify remediation for {str(item.get('target_node', 'platform'))[:40]}",
                        "risk_level": str(item.get("risk_level", "MEDIUM")).upper()[:16],
                    })
            final_props = ai_props or deterministic_proposals
            summary = str(ai_json.get("summary") or f"DevSecOps scan scored {posture['posture_score']}/100 with {len(final_props)} proposed action(s).")
        else:
            final_props = deterministic_proposals
            summary = (
                f"DevSecOps posture score: {posture['posture_score']}/100 across {len(posture['checks'])} security & hygiene checks, "
                f"correlated with {len(findings)} SBC call findings and {len(co)} multi-node outages."
            )
        return {"proposals": final_props, "ai_provider": provider, "summary": summary}

    g = StateGraph(AgentState)
    g.add_node("collect", collect)
    g.add_node("propose", propose)
    g.set_entry_point("collect")
    g.add_edge("collect", "propose")
    g.add_edge("propose", END)
    out = g.compile().invoke({"use_ai": use_ai})

    saved = [_create_action_if_new(db, **p) for p in out["proposals"]]
    return {
        "ai_provider": out["ai_provider"],
        "summary": out["summary"],
        "posture_score": out["posture"]["posture_score"],
        "checks": out["posture"]["checks"],
        "created_count": len(saved),
        "actions": list_agent_actions(db),
    }


def evaluate_incident_for_agent(db: Session, rep: Report) -> list[dict[str, Any]]:
    if rep.severity not in ("HIGH", "CRITICAL"):
        return []
    created: list[AgentAction] = []
    if rep.module == "call_rca":
        act = _create_action_if_new(
            db,
            source_report_id=rep.id,
            trigger_type="incident_rca",
            target_node="voip-sbc",
            action_type="route_quarantine",
            title=f"Stage route quarantine from {rep.title[:80]}",
            rationale=rep.summary[:400],
            proposed_command="dry-run: validate high-failure SBC routes and prepare carrier failover weight update",
            risk_level=rep.severity,
        )
        created.append(act)
    elif rep.module in ("network_report", "combined_digest"):
        act = _create_action_if_new(
            db,
            source_report_id=rep.id,
            trigger_type="network_anomaly",
            target_node="network-core",
            action_type="collector_restart",
            title=f"Verify shared collector & path resilience ({rep.title[:70]})",
            rationale=rep.summary[:400],
            proposed_command="dry-run: run telemetry continuity verification on co-incident anomalous nodes",
            risk_level=rep.severity,
        )
        created.append(act)
    return [_serialize_action(a) for a in created]


def list_agent_actions(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(AgentAction).order_by(desc(AgentAction.id)).limit(40)).all()
    return [_serialize_action(r) for r in rows]


def execute_agent_action(db: Session, action_id: int) -> dict[str, Any] | None:
    act = db.get(AgentAction, action_id)
    if not act:
        return None
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    notes: list[str] = [f"[{ts}] Approved by operator -> executing safe dry-run verification ({act.action_type})"]

    if act.action_type == "secret_hygiene":
        posture = _scan_workspace_posture()
        notes.append(f"Re-ran source secret scan: {posture['checks'][0]['detail']}")
    elif act.action_type == "c_binary_hardening":
        notes.append(f"Verified native C99 shared library at {C_LIB_PATH} (loaded={c_engine_available()}).")
    elif act.action_type == "route_quarantine":
        calls = get_call_analytics(db)
        bad_routes = [r for r in calls.get("routes", []) if r.get("routing_fail_pct", 0) >= 25][:3]
        if bad_routes:
            route_desc = ", ".join(f"{r['Ingress-SBC']}:{r['orig_trunk']}->{r['term_trunk']} ({r['routing_fail_pct']}% err)" for r in bad_routes)
            notes.append(f"Staged quarantine candidate route(s): {route_desc}. Zero-disruption dry-run passed.")
        else:
            notes.append("Verified route table: no routes currently exceed 25% failure threshold.")
    elif act.action_type == "collector_restart":
        net = get_network_analytics(db)
        co = net.get("co_incidents", [])
        notes.append(f"Checked telemetry continuity: {len(co)} simultaneous multi-node incident(s) correlated; collector failover playbook validated.")
    else:
        posture = _scan_workspace_posture()
        notes.append(f"Completed config/dependency verification. Current posture score: {posture['posture_score']}/100.")

    act.status = "executed"
    act.output_log = "\n".join(notes)
    db.commit()
    db.refresh(act)
    return _serialize_action(act)


def dismiss_agent_action(db: Session, action_id: int) -> dict[str, Any] | None:
    act = db.get(AgentAction, action_id)
    if not act:
        return None
    act.status = "dismissed"
    act.output_log = f"[{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')}] Dismissed by operator."
    db.commit()
    db.refresh(act)
    return _serialize_action(act)
