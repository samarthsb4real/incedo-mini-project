from __future__ import annotations

import difflib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .ai import GeminiError, ask_gemini_json, call_gemini_tools
from .db import ROOT_DIR, AgentAction, C_LIB_PATH, Report
from .engine import c_engine_available, get_call_analytics, get_network_analytics, search_calls

_SECRET_PATTERNS = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}|AQ\.[0-9A-Za-z\-_]{30,}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Secret Assignment", re.compile(r"(?i)(?:api_key|secret_key|password)\s*=\s*[\"'][^\"']{12,}[\"']")),
]

_SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules", ".next", "out"}
_SYSTEM_PROMPT = (
    "You are an Autonomous DevSecOps & Telecom Reliability AI Agent inside the TelecomOps AI console. "
    "You have real workspace inspection, diagnostic, telemetry, and file-patching tools.\n"
    "Rules:\n"
    "1. NEVER guess file contents, metrics, or root causes — call the relevant tools first to observe real state.\n"
    "2. Keep tool calls focused on what the operator asked (e.g. if asked about Dockerfile, read Dockerfile before proposing a fix; "
    "if asked about an SBC site or network node, inspect telemetry; if asked for a full security scan, run run_security_audit).\n"
    "3. Only call propose_file_patch when you have read the file via read_repo_file and verified an exact old_snippet.\n"
    "4. Do NOT claim a patch is applied yet when calling propose_file_patch — it is staged for operator approval via Approve & Apply.\n"
    "5. Answer crisply in plain English citing the real lines, metrics, or command outputs you observed."
)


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


def _safe_repo_path(rel_path: str, allow_write: bool = False) -> Path:
    root = ROOT_DIR.resolve()
    target = (root / rel_path.lstrip("/")).resolve()
    if root not in target.parents and target != root:
        raise ValueError("Path escapes workspace root.")
    rel = target.relative_to(root).as_posix()
    if any(part in _SKIP_DIRS for part in target.parts) or rel == ".env" or rel.endswith(".db"):
        raise ValueError(f"Access restricted for path: {rel}")
    if allow_write and (rel.startswith("data/") or rel == ".gitignore"):
        raise ValueError(f"Write restricted for path: {rel}")
    return target


def _scan_workspace_posture() -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    secret_hits: list[str] = []

    scan_roots = [ROOT_DIR / "backend" / "app", ROOT_DIR / "c_lib" / "src", ROOT_DIR / "c_lib" / "include"]
    for base in scan_roots:
        if not base.exists():
            continue
        for p in base.rglob("*"):
            if not p.is_file() or p.suffix not in {".py", ".c", ".h", ".yml", ".yaml"}:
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


def _run_diag_command(db: Session, check: str) -> dict[str, Any]:
    if check == "git_status":
        p = subprocess.run(["git", "status", "--short"], cwd=ROOT_DIR, capture_output=True, text=True, timeout=10)
        return {"ok": p.returncode == 0, "output": (p.stdout or p.stderr or "Clean working tree").strip()[:1500]}
    if check == "c_lib_test":
        p = subprocess.run(["make", "-C", "c_lib", "clean", "all", "test"], cwd=ROOT_DIR, capture_output=True, text=True, timeout=25)
        return {"ok": p.returncode == 0, "output": (p.stdout + "\n" + p.stderr).strip()[:1800]}
    if check == "pip_list":
        py = ROOT_DIR / ".venv" / "bin" / "python"
        p = subprocess.run([str(py), "-m", "pip", "list", "--format=json"], cwd=ROOT_DIR, capture_output=True, text=True, timeout=15)
        pkgs = json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else []
        return {"ok": p.returncode == 0, "count": len(pkgs), "packages": pkgs[:25]}
    if check == "listening_ports":
        p = subprocess.run(["ss", "-tln"], capture_output=True, text=True, timeout=10)
        return {"ok": p.returncode == 0, "output": p.stdout.strip()[:1200] or p.stderr.strip()}
    if check == "recent_reports":
        reps = db.scalars(select(Report).order_by(desc(Report.id)).limit(8)).all()
        return {
            "ok": True,
            "reports": [{"id": r.id, "module": r.module, "title": r.title, "severity": r.severity, "ai_provider": r.ai_provider} for r in reps],
        }
    return {"ok": False, "error": f"Unknown diagnostic check '{check}'. Allowed: git_status, c_lib_test, pip_list, listening_ports, recent_reports."}


_TOOL_DECLARATIONS = [{
    "functionDeclarations": [
        {
            "name": "list_repo_files",
            "description": "List real source, build, config, and doc files in the repository.",
            "parameters": {
                "type": "object",
                "properties": {"subdir": {"type": "string", "description": "Optional relative subdirectory such as 'backend/app' or 'c_lib'."}},
            },
        },
        {
            "name": "read_repo_file",
            "description": "Read exact line-numbered contents from a workspace file (e.g. Dockerfile, c_lib/Makefile, backend/app/main.py).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative path from workspace root."},
                    "start_line": {"type": "integer", "description": "1-based start line (default 1)."},
                    "end_line": {"type": "integer", "description": "1-based end line (default 120)."},
                },
                "required": ["path"],
            },
        },
        {
            "name": "run_security_audit",
            "description": "Run workspace security and hygiene checks (source secret scan, C99 hardening flags, Dockerfile non-root/tag check, dependency pinning).",
            "parameters": {"type": "object", "properties": {}},
        },
        {
            "name": "run_diag_command",
            "description": "Run a real local diagnostic check safely.",
            "parameters": {
                "type": "object",
                "properties": {
                    "check": {
                        "type": "string",
                        "enum": ["git_status", "c_lib_test", "pip_list", "listening_ports", "recent_reports"],
                        "description": "Which real diagnostic command to run.",
                    }
                },
                "required": ["check"],
            },
        },
        {
            "name": "query_call_telemetry",
            "description": "Query live C99 VoIP CDR analytics, per-SBC failure breakdown, trunk routes, or search specific call records.",
            "parameters": {
                "type": "object",
                "properties": {
                    "node_id": {"type": "string", "description": "Optional SBC filter (e.g. Lon-Site, Fran-Site, Mia-Site, WaDC-Site)."},
                    "outcome": {"type": "string", "description": "Optional call outcome filter: Failed, Poor Audio, or Clean."},
                    "query": {"type": "string", "description": "Optional SIP code/trunk search term (e.g. 404, 487, UNMAPPED)."},
                },
            },
        },
        {
            "name": "query_network_telemetry",
            "description": "Query live 150k-row network KPI telemetry: KPI families, co-incident multi-node outages, correlated node pairs, and top anomaly windows.",
            "parameters": {
                "type": "object",
                "properties": {"node_id": {"type": "string", "description": "Optional node filter (e.g. r1, r6, r14)."}},
            },
        },
        {
            "name": "propose_file_patch",
            "description": "Stage a concrete, inspectable file edit (unified diff) in the Remediation Queue for operator approval. Only call after reading the target file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_file": {"type": "string", "description": "Relative file path (e.g. Dockerfile or c_lib/Makefile)."},
                    "old_snippet": {"type": "string", "description": "Exact existing text in the file to replace (must match uniquely)."},
                    "new_snippet": {"type": "string", "description": "Replacement text."},
                    "title": {"type": "string", "description": "Short actionable title."},
                    "rationale": {"type": "string", "description": "Why this patch fixes the issue."},
                    "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["target_file", "old_snippet", "new_snippet", "title", "rationale", "risk_level"],
            },
        },
        {
            "name": "propose_ops_action",
            "description": "Stage an operational telecom remediation (e.g. trunk route quarantine or collector check) for operator verification & approval.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_node": {"type": "string"},
                    "action_type": {"type": "string", "enum": ["route_quarantine", "collector_restart", "config_hardening"]},
                    "title": {"type": "string"},
                    "rationale": {"type": "string"},
                    "command_or_steps": {"type": "string"},
                    "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["target_node", "action_type", "title", "rationale", "command_or_steps", "risk_level"],
            },
        },
    ]
}]


def _dispatch_tool(
    db: Session,
    name: str,
    args: dict[str, Any],
    staged_out: list[dict[str, Any]],
    last_posture: list[dict[str, Any]],
) -> tuple[dict[str, Any], str, str]:
    """Executes a real tool call and returns (structured_response, status_badge, short_console_summary)."""
    if name == "list_repo_files":
        subdir = str(args.get("subdir") or "").strip()
        base = _safe_repo_path(subdir or ".") if subdir else ROOT_DIR.resolve()
        files = []
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(ROOT_DIR.resolve()).as_posix()
            if any(part in _SKIP_DIRS for part in p.parts) or rel == ".env" or rel.endswith(".db") or rel.startswith("data/public/"):
                continue
            files.append(rel)
            if len(files) >= 60:
                break
        return {"files": files}, "DONE", f"Listed {len(files)} file(s)"

    if name == "read_repo_file":
        rel = str(args.get("path") or "")
        p = _safe_repo_path(rel)
        if not p.is_file():
            return {"error": f"File not found: {rel}"}, "WARN", f"Missing file {rel}"
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        s = max(1, int(args.get("start_line") or 1))
        e = min(len(lines), int(args.get("end_line") or min(len(lines), s + 119)))
        numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1))
        return {"path": rel, "total_lines": len(lines), "content": numbered}, "DONE", f"Read {rel} lines {s}-{e} ({len(lines)} total)"

    if name == "run_security_audit":
        posture = _scan_workspace_posture()
        last_posture[:] = [posture]
        fails = sum(1 for c in posture["checks"] if c["status"] != "PASS")
        return posture, "WARN" if fails else "PASS", f"Score {posture['posture_score']}/100 ({fails} warning(s) across {len(posture['checks'])} checks)"

    if name == "run_diag_command":
        check = str(args.get("check") or "")
        res = _run_diag_command(db, check)
        preview = str(res.get("output") or res.get("count") or len(res.get("reports", [])))[:140]
        return res, "PASS" if res.get("ok") else "WARN", f"{check}: {preview}"

    if name == "query_call_telemetry":
        node_id = str(args.get("node_id") or "").strip() or None
        outcome = str(args.get("outcome") or "").strip() or None
        q = str(args.get("query") or "").strip() or None
        calls = get_call_analytics(db, node_id)
        if calls.get("empty"):
            return {"empty": True}, "WARN", "No CDR file loaded"
        out: dict[str, Any] = {
            "kpis": calls["kpis"],
            "triage": calls.get("triage", {}),
            "nodes": calls.get("nodes", [])[:6],
            "routes": calls.get("routes", [])[:6],
            "findings": calls.get("findings", [])[:5],
        }
        if outcome or q:
            out["matching_calls"] = search_calls(db, node_id=node_id, outcome=outcome, query=q, limit=12)
        return out, "WARN" if calls.get("findings") else "PASS", f"{calls['kpis']['total_calls']:,} calls analyzed (clean ASR {calls['kpis']['success_rate']}%)"

    if name == "query_network_telemetry":
        node_id = str(args.get("node_id") or "").strip() or None
        net = get_network_analytics(db, node_id)
        if net.get("empty"):
            return {"empty": True}, "WARN", "No network KPI rows loaded"
        out = {
            "kpis": net["kpis"],
            "kpi_families": net.get("kpi_families", []),
            "co_incidents": net.get("co_incidents", [])[:6],
            "correlated_pairs": net.get("correlated_pairs", [])[:5],
            "sessions_health": net.get("sessions_health", []),
            "top_anomalies": net.get("anomalies", [])[:8],
        }
        return out, "WARN" if net.get("co_incidents") else "PASS", f"{net['kpis']['total_samples']:,} KPI rows · {len(net.get('co_incidents', []))} multi-node outage(s)"

    if name == "propose_file_patch":
        rel = str(args.get("target_file") or "")
        old_snip = str(args.get("old_snippet") or "")
        new_snip = str(args.get("new_snippet") or "")
        p = _safe_repo_path(rel, allow_write=True)
        if not p.is_file():
            return {"error": f"Cannot patch missing file {rel}"}, "WARN", f"Patch target missing: {rel}"
        text = p.read_text(encoding="utf-8")
        occurrences = text.count(old_snip) if old_snip else 0
        if occurrences != 1:
            return {"error": f"old_snippet matched {occurrences} times in {rel}; must match exactly once."}, "WARN", f"Patch snippet non-unique ({occurrences} matches)"
        updated = text.replace(old_snip, new_snip, 1)
        diff = "".join(difflib.unified_diff(
            text.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        ))
        patch_payload = json.dumps({
            "kind": "file_patch",
            "target_file": rel,
            "old_snippet": old_snip,
            "new_snippet": new_snip,
            "diff": diff,
        })
        act = _create_action_if_new(
            db,
            trigger_type="ai_patch_proposal",
            target_node=rel[:64],
            action_type="file_patch",
            title=str(args.get("title") or f"Patch {rel}")[:255],
            rationale=str(args.get("rationale") or ""),
            proposed_command=patch_payload,
            risk_level=str(args.get("risk_level") or "MEDIUM").upper()[:16],
        )
        ser = _serialize_action(act)
        staged_out.append(ser)
        return {"staged_action_id": act.id, "diff": diff}, "DONE", f"Staged real diff #{act.id} on {rel}"

    if name == "propose_ops_action":
        act = _create_action_if_new(
            db,
            trigger_type="ai_ops_proposal",
            target_node=str(args.get("target_node") or "platform")[:64],
            action_type=str(args.get("action_type") or "route_quarantine")[:48],
            title=str(args.get("title") or "Operational action")[:255],
            rationale=str(args.get("rationale") or ""),
            proposed_command=str(args.get("command_or_steps") or "")[:600],
            risk_level=str(args.get("risk_level") or "HIGH").upper()[:16],
        )
        ser = _serialize_action(act)
        staged_out.append(ser)
        return {"staged_action_id": act.id}, "DONE", f"Staged ops proposal #{act.id} ({act.target_node})"

    return {"error": f"Unknown tool: {name}"}, "WARN", f"Unknown tool {name}"


def run_devsecops_posture_scan(db: Session, use_ai: bool = True) -> dict[str, Any]:
    posture = _scan_workspace_posture()
    calls = get_call_analytics(db)
    net = get_network_analytics(db)
    findings = calls.get("findings", []) if not calls.get("empty") else []
    co = net.get("co_incidents", []) if not net.get("empty") else []

    prompt = (
        "You are a DevSecOps Agent. Summarize these posture checks and live incident signals in JSON with "
        'keys "summary" (2 crisp sentences) and "proposals" (up to 3 ops actions, each with target_node, action_type, title, rationale, risk_level):\n'
        + json.dumps({"posture": posture, "call_findings": findings[:3], "co_incidents": co[:2]})
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)
    if "summary" not in ai_json:
        raise GeminiError("Gemini posture scan response missing required 'summary' field.")
    props: list[dict[str, Any]] = []
    if isinstance(ai_json.get("proposals"), list):
        for item in ai_json["proposals"][:4]:
            if isinstance(item, dict) and item.get("title"):
                props.append({
                    "trigger_type": "posture_scan",
                    "target_node": str(item.get("target_node", "platform"))[:64],
                    "action_type": str(item.get("action_type", "config_hardening"))[:48],
                    "title": str(item["title"])[:255],
                    "rationale": str(item.get("rationale", "")),
                    "proposed_command": f"verify: audit remediation on {str(item.get('target_node', 'platform'))[:40]}",
                    "risk_level": str(item.get("risk_level", "MEDIUM")).upper()[:16],
                })

    saved = [_create_action_if_new(db, **p) for p in props]
    return {
        "ai_provider": provider,
        "summary": str(ai_json["summary"]),
        "posture_score": posture["posture_score"],
        "checks": posture["checks"],
        "created_count": len(saved),
        "actions": list_agent_actions(db),
    }


def evaluate_incident_for_agent(db: Session, rep: Report) -> list[dict[str, Any]]:
    if rep.severity not in ("HIGH", "CRITICAL"):
        return []
    created: list[AgentAction] = []
    if rep.module == "call_rca":
        created.append(_create_action_if_new(
            db,
            source_report_id=rep.id,
            trigger_type="incident_rca",
            target_node="voip-sbc",
            action_type="route_quarantine",
            title=f"Verify failing SBC routes from {rep.title[:80]}",
            rationale=rep.summary[:400],
            proposed_command="verify: audit high-failure SBC routes and carrier trunk health",
            risk_level=rep.severity,
        ))
    elif rep.module in ("network_report", "combined_digest"):
        created.append(_create_action_if_new(
            db,
            source_report_id=rep.id,
            trigger_type="network_anomaly",
            target_node="network-core",
            action_type="collector_restart",
            title=f"Verify shared collector & path resilience ({rep.title[:70]})",
            rationale=rep.summary[:400],
            proposed_command="verify: inspect telemetry continuity across co-incident anomalous nodes",
            risk_level=rep.severity,
        ))
    return [_serialize_action(a) for a in created]


def list_agent_actions(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(AgentAction).order_by(desc(AgentAction.id)).limit(40)).all()
    return [_serialize_action(r) for r in rows]


def _execute_action_steps(db: Session, act: AgentAction) -> list[tuple[str, str]]:
    """Executes an approved action: applies real file_patch diffs or runs real verification diagnostics."""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    steps: list[tuple[str, str]] = [("DONE", f"[{ts}] Approved by operator ({act.action_type})")]

    if act.action_type == "file_patch":
        try:
            spec = json.loads(act.proposed_command)
            rel = spec["target_file"]
            p = _safe_repo_path(rel, allow_write=True)
            content = p.read_text(encoding="utf-8")
            if content.count(spec["old_snippet"]) != 1:
                steps.append(("WARN", f"Skipped patch on {rel}: target snippet no longer matches uniquely."))
                return steps
            p.write_text(content.replace(spec["old_snippet"], spec["new_snippet"], 1), encoding="utf-8")
            steps.append(("PASS", f"Applied patch cleanly to {rel}"))
            if rel.startswith("c_lib/"):
                res = _run_diag_command(db, "c_lib_test")
                steps.append(("PASS" if res["ok"] else "WARN", f"Rebuilt C99 library & ran unit tests: {res['output'].splitlines()[-1] if res['output'] else res['ok']}"))
            posture = _scan_workspace_posture()
            steps.append(("PASS", f"Re-audited workspace security posture: {posture['posture_score']}/100"))
        except Exception as e:
            steps.append(("WARN", f"Patch failed: {e}"))
        return steps

    if act.action_type == "secret_hygiene":
        posture = _scan_workspace_posture()
        steps.append((posture["checks"][0]["status"], f"Re-ran source secret scan: {posture['checks'][0]['detail']}"))
    elif act.action_type == "route_quarantine":
        calls = get_call_analytics(db)
        bad_routes = [r for r in calls.get("routes", []) if r.get("routing_fail_pct", 0) >= 25][:3]
        if bad_routes:
            desc_str = ", ".join(f"{r['Ingress-SBC']}:{r['orig_trunk']}->{r['term_trunk']} ({r['routing_fail_pct']}% err)" for r in bad_routes)
            steps.append(("DONE", f"Verified {len(bad_routes)} high-failure trunk route(s): {desc_str}"))
        else:
            steps.append(("PASS", "Verified live route table: no routes exceed 25% failure threshold."))
    elif act.action_type == "collector_restart":
        net = get_network_analytics(db)
        co = net.get("co_incidents", [])
        steps.append(("DONE", f"Correlated {len(co)} simultaneous multi-node incident(s) across {net.get('kpis', {}).get('node_count', 0)} nodes."))
    else:
        posture = _scan_workspace_posture()
        steps.append(("DONE", f"Re-ran workspace posture check: score {posture['posture_score']}/100."))
    return steps


def execute_agent_action(db: Session, action_id: int) -> dict[str, Any] | None:
    act = db.get(AgentAction, action_id)
    if not act:
        return None
    steps = _execute_action_steps(db, act)
    act.status = "executed"
    act.output_log = "\n".join(msg for _, msg in steps)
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


def _sse(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def stream_execute_agent_action(db: Session, action_id: int) -> Iterator[str]:
    act = db.get(AgentAction, action_id)
    if not act:
        yield _sse({"type": "error", "message": f"Action #{action_id} not found."})
        yield _sse({"type": "done"})
        return

    yield _sse({"type": "tool_start", "tool": act.action_type, "label": f"Executing #{act.id}: {act.title}"})
    steps = _execute_action_steps(db, act)
    for st, line in steps:
        yield _sse({"type": "tool_result", "tool": act.action_type, "status": st, "output": line})

    act.status = "executed"
    act.output_log = "\n".join(msg for _, msg in steps)
    db.commit()
    db.refresh(act)
    posture = _scan_workspace_posture()
    yield _sse({"type": "action_updated", "action": _serialize_action(act)})
    yield _sse({
        "type": "message",
        "ai_provider": "devsecops-executor",
        "text": f"Completed action #{act.id} ({act.title}).",
        "highlights": [msg for _, msg in steps[1:]],
        "posture_score": posture["posture_score"],
        "checks": posture["checks"],
        "actions": list_agent_actions(db),
    })
    yield _sse({"type": "done"})


def stream_devsecops_chat(
    db: Session,
    message: str,
    history: list[dict[str, str]] | None = None,
    use_ai: bool = True,
) -> Iterator[str]:
    msg = message.strip()
    id_match = re.search(r"\b(?:approve|run|execute|apply)\s*#?(\d+)\b", msg.lower())
    if id_match:
        yield from stream_execute_agent_action(db, int(id_match.group(1)))
        return

    contents: list[dict[str, Any]] = []
    for turn in (history or [])[-8:]:
        role = "model" if turn.get("role") == "agent" else "user"
        txt = str(turn.get("text") or "").strip()
        if txt:
            contents.append({"role": role, "parts": [{"text": txt}]})
    contents.append({"role": "user", "parts": [{"text": msg}]})

    staged: list[dict[str, Any]] = []
    last_posture: list[dict[str, Any]] = []
    provider = ""
    final_text = ""

    # Multi-turn ReAct tool-calling loop driven strictly by Gemini (no fallback)
    for _ in range(1, 7):
        try:
            model_content, prov = call_gemini_tools(contents, _TOOL_DECLARATIONS, _SYSTEM_PROMPT, use_ai=use_ai)
        except GeminiError as e:
            yield _sse({"type": "error", "message": str(e)})
            yield _sse({"type": "done"})
            return
        provider = prov

        contents.append(model_content)
        parts = model_content.get("parts", [])
        fcs = [p["functionCall"] for p in parts if isinstance(p, dict) and "functionCall" in p]
        if not fcs:
            final_text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text") and not p.get("thought")).strip()
            if not final_text:
                final_text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict) and p.get("text")).strip()
            break

        fn_responses = []
        for fc in fcs:
            t_name = str(fc.get("name") or "")
            t_args = fc.get("args") or {}
            arg_str = ", ".join(f"{k}={json.dumps(v)}" for k, v in list(t_args.items())[:3])
            yield _sse({"type": "tool_start", "tool": t_name, "label": f"{t_name}({arg_str})"})
            try:
                before_n = len(staged)
                resp_obj, st, summary = _dispatch_tool(db, t_name, t_args, staged, last_posture)
                for act in staged[before_n:]:
                    yield _sse({"type": "proposal", "action": act})
                yield _sse({"type": "tool_result", "tool": t_name, "status": st, "output": summary})
            except Exception as e:
                resp_obj = {"error": str(e)}
                yield _sse({"type": "tool_result", "tool": t_name, "status": "WARN", "output": str(e)})
            fn_resp: dict[str, Any] = {"name": t_name, "response": resp_obj}
            if fc.get("id"):
                fn_resp["id"] = fc["id"]
            fn_responses.append({"functionResponse": fn_resp})
        contents.append({"role": "user", "parts": fn_responses})
    else:
        final_text = "Completed multi-step DevSecOps inspection across workspace and telemetry tools."

    posture_now = last_posture[0] if last_posture else None
    yield _sse({
        "type": "message",
        "ai_provider": provider,
        "text": final_text,
        "posture_score": posture_now["posture_score"] if posture_now else None,
        "checks": posture_now["checks"] if posture_now else [],
        "actions": list_agent_actions(db),
    })
    yield _sse({"type": "done"})
