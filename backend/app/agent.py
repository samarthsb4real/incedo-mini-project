from __future__ import annotations

import difflib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from .ai import GeminiError, ask_gemini_json, call_gemini_tools
from .db import ROOT_DIR, AgentAction

_SECRET_PATTERNS = [
    ("Google/Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}|AQ\.[0-9A-Za-z\-_]{30,}")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("Generic Secret Assignment", re.compile(r"(?i)(?:api_key|secret_key|password)\s*=\s*[\"'][^\"']{12,}[\"']")),
]

_SKIP_DIRS = {".git", ".venv", "__pycache__", ".pytest_cache", "node_modules", ".next", "out"}
_SYSTEM_PROMPT = (
    "You are an Autonomous DevSecOps AI Agent. You help engineers audit repositories, harden containers and builds, "
    "detect leaked secrets, inspect git state, run CI tests, stage real unified-diff file patches, and execute approved queue actions.\n"
    "Rules:\n"
    "1. NEVER invent file contents, test outputs, or queue IDs — call tools first to observe real state.\n"
    "2. If and ONLY if the engineer explicitly asks to execute/run/apply/approve an action (e.g. 'execute action #12', 'run pending fixes', 'approve #4'), call "
    "list_queued_actions if needed and then execute_queued_action(action_id); otherwise leave staged patches pending for review.\n"
    "3. Only call propose_file_patch after reading the target file via read_repo_file and verifying an exact unique old_snippet.\n"
    "4. Summarize concisely in plain English citing the real lines, diffs, or test outputs you observed."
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


def _resolve_repo_root(repo_path: str | None = None) -> Path:
    base_root = ROOT_DIR.resolve()
    raw = (repo_path or "").strip()
    if not raw or raw == ".":
        return base_root
    candidate = Path(raw).expanduser().resolve()
    if not candidate.is_dir():
        raise ValueError(f"Target repository directory does not exist: {raw}")
    extra = [Path(p.strip()).expanduser().resolve() for p in os.getenv("DEVSECOPS_ALLOWED_REPOS", "").split(",") if p.strip()]
    allowed_roots = [base_root, *extra]
    if not any(candidate == r or r in candidate.parents for r in allowed_roots):
        raise ValueError("Repository path is outside allowed DevSecOps workspace roots.")
    return candidate


def _safe_repo_path(rel_path: str, allow_write: bool = False, repo_root: Path | None = None) -> Path:
    root = (repo_root or ROOT_DIR).resolve()
    target = (root / rel_path.lstrip("/")).resolve()
    if root not in target.parents and target != root:
        raise ValueError("Path escapes target repository root.")
    rel = target.relative_to(root).as_posix()
    if any(part in _SKIP_DIRS for part in target.parts) or rel == ".env" or rel.endswith(".db"):
        raise ValueError(f"Access restricted for path: {rel}")
    if allow_write and (rel.startswith("data/") or rel == ".gitignore"):
        raise ValueError(f"Write restricted for path: {rel}")
    return target


def _scan_workspace_posture(repo_root: Path | None = None) -> dict[str, Any]:
    root = (repo_root or ROOT_DIR).resolve()
    checks: list[dict[str, Any]] = []
    secret_hits: list[str] = []

    for p in root.rglob("*"):
        if not p.is_file() or any(part in _SKIP_DIRS for part in p.parts):
            continue
        rel = p.relative_to(root).as_posix()
        if rel == ".env" or rel.startswith(("data/", "backend/tests/")) or "tests" in p.parts or p.suffix not in {".py", ".c", ".h", ".js", ".ts", ".yml", ".yaml", ".json", ".sh"}:
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(text.splitlines(), 1):
            for label, pat in _SECRET_PATTERNS:
                if pat.search(line):
                    secret_hits.append(f"{rel}:{idx} ({label})")

    checks.append({
        "id": "secret_scan",
        "title": "Source & Config Secret Scan",
        "status": "WARN" if secret_hits else "PASS",
        "detail": f"Flagged {len(secret_hits)} potential secret pattern(s)." if secret_hits else "Zero hardcoded API keys, tokens, or private keys found in tracked source.",
        "hits": secret_hits[:5],
    })

    makefile = root / "c_lib" / "Makefile"
    if makefile.exists():
        mk_text = makefile.read_text(encoding="utf-8", errors="ignore")
        has_strict_warnings = "-Wall" in mk_text and "-Werror" in mk_text
        has_stack_prot = "-fstack-protector" in mk_text
        lib_exists = (root / "c_lib" / "libcalllog.so").exists()
        c_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in (root / "c_lib" / "src").glob("*.c")) if (root / "c_lib" / "src").is_dir() else ""
        no_popen = "popen(" not in c_src
        checks.append({
            "id": "c_binary_hardening",
            "title": "Native C/C++ Build Hardening",
            "status": "PASS" if (lib_exists and has_strict_warnings and has_stack_prot and no_popen) else "WARN",
            "detail": f"Shared lib={lib_exists}, -Wall/-Werror={has_strict_warnings}, -fstack-protector={has_stack_prot}, no-shell-popen={no_popen}.",
        })

    dockerfile = root / "Dockerfile"
    if dockerfile.exists():
        df_text = dockerfile.read_text(encoding="utf-8", errors="ignore")
        has_user = bool(re.search(r"^\s*USER\s+(?!root\b)\S+", df_text, re.MULTILINE))
        uses_latest = bool(re.search(r"^\s*FROM\s+\S+:latest", df_text, re.MULTILINE))
        di_file = root / ".dockerignore"
        di_text = di_file.read_text(encoding="utf-8", errors="ignore") if di_file.exists() else ""
        has_dockerignore = di_file.exists() and ".env" in di_text and "*.db" in di_text
        checks.append({
            "id": "container_posture",
            "title": "Container Non-Root & Build Context Hygiene",
            "status": "PASS" if (has_user and not uses_latest and has_dockerignore) else "WARN",
            "detail": f"Non-root USER={has_user}, :latest={uses_latest}, .dockerignore (.env/*.db)={has_dockerignore}.",
        })

    req_file = root / "requirements.txt"
    if not req_file.exists():
        req_file = root / "backend" / "requirements.txt"
    if req_file.exists():
        req_lines = [ln.strip() for ln in req_file.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip() and not ln.startswith("#")]
        unpinned = [ln for ln in req_lines if "==" not in ln]
        checks.append({
            "id": "dependency_hygiene",
            "title": "Python Dependency Lock Pinning",
            "status": "PASS" if (req_lines and not unpinned) else "WARN",
            "detail": f"{len(req_lines)} package(s) pinned cleanly (==)." if not unpinned else f"{len(req_lines)} package spec(s), {len(unpinned)} without exact == pin.",
        })

    gitignore = root / ".gitignore"
    gi_text = gitignore.read_text(encoding="utf-8", errors="ignore") if gitignore.exists() else ""
    env_ignored = bool(re.search(r"^\s*\.env\s*$", gi_text, re.MULTILINE)) and "*.db" in gi_text
    checks.append({
        "id": "repo_hygiene",
        "title": "Secret & DB Exclusion (.gitignore)",
        "status": "PASS" if env_ignored else "WARN",
        "detail": ".env and *.db excluded from git." if env_ignored else ".env or *.db missing from .gitignore.",
    })

    main_py = root / "backend" / "app" / "main.py"
    if main_py.exists():
        mp_text = main_py.read_text(encoding="utf-8", errors="ignore")
        has_token_guard = "_require_api_token" in mp_text
        has_sec_headers = "Content-Security-Policy" in mp_text and "X-Content-Type-Options" in mp_text
        no_wildcard_cors = 'allow_origins=["*"]' not in mp_text and "allow_origins=['*']" not in mp_text
        checks.append({
            "id": "api_security_hygiene",
            "title": "API Auth Guard & Security Headers",
            "status": "PASS" if (has_token_guard and has_sec_headers and no_wildcard_cors) else "WARN",
            "detail": f"Token guard={has_token_guard}, CSP/nosniff headers={has_sec_headers}, no wildcard CORS={no_wildcard_cors}.",
        })

    passed = sum(1 for c in checks if c["status"] == "PASS")
    score = round((passed / max(1, len(checks))) * 100)
    return {"repo_root": str(root), "posture_score": score, "checks": checks, "secret_hits": secret_hits}


def _create_action_if_new(db: Session, **kwargs: Any) -> AgentAction:
    existing = db.scalar(
        select(AgentAction).where(
            AgentAction.title == kwargs["title"],
            AgentAction.target_node == kwargs.get("target_node", "workspace"),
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


def _run_ci_command(cmd_name: str, repo_root: Path | None = None) -> dict[str, Any]:
    root = (repo_root or ROOT_DIR).resolve()
    if cmd_name == "git_status":
        p = subprocess.run(["git", "status", "--short"], cwd=root, capture_output=True, text=True, timeout=10)
        return {"ok": p.returncode == 0, "output": (p.stdout or p.stderr or "Clean working tree").strip()[:2000]}
    if cmd_name == "git_diff":
        p = subprocess.run(["git", "diff", "--stat"], cwd=root, capture_output=True, text=True, timeout=10)
        return {"ok": p.returncode == 0, "output": (p.stdout or p.stderr or "No unstaged diff").strip()[:2000]}
    if cmd_name == "c_lib_test":
        if not (root / "c_lib" / "Makefile").exists():
            return {"ok": False, "error": "No c_lib/Makefile in target repository."}
        p = subprocess.run(["make", "-C", "c_lib", "clean", "all", "test"], cwd=root, capture_output=True, text=True, timeout=30)
        return {"ok": p.returncode == 0, "output": (p.stdout + "\n" + p.stderr).strip()[:2000]}
    if cmd_name == "pytest_suite":
        py = ROOT_DIR / ".venv" / "bin" / "pytest"
        cmd = [str(py if py.exists() else "pytest"), "-q"]
        if (root / "backend" / "tests").is_dir():
            cmd.append("backend/tests")
        p = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=60)
        return {"ok": p.returncode == 0, "output": (p.stdout + "\n" + p.stderr).strip()[:2000]}
    if cmd_name == "pip_list":
        py = ROOT_DIR / ".venv" / "bin" / "python"
        p = subprocess.run([str(py if py.exists() else "python3"), "-m", "pip", "list", "--format=json"], cwd=root, capture_output=True, text=True, timeout=15)
        pkgs = json.loads(p.stdout) if p.returncode == 0 and p.stdout.strip() else []
        return {"ok": p.returncode == 0, "count": len(pkgs), "packages": pkgs[:30]}
    if cmd_name == "pip_check":
        py = ROOT_DIR / ".venv" / "bin" / "python"
        p = subprocess.run([str(py if py.exists() else "python3"), "-m", "pip", "check"], cwd=root, capture_output=True, text=True, timeout=15)
        return {"ok": p.returncode == 0, "output": (p.stdout + "\n" + p.stderr).strip()[:1500]}
    if cmd_name == "listening_ports":
        p = subprocess.run(["ss", "-tln"], capture_output=True, text=True, timeout=10)
        return {"ok": p.returncode == 0, "output": (p.stdout or p.stderr).strip()[:1500]}
    return {"ok": False, "error": f"Unknown CI command '{cmd_name}'."}


_TOOL_DECLARATIONS = [{
    "functionDeclarations": [
        {
            "name": "list_repo_files",
            "description": "List source, CI, container, dependency, and doc files in the target repository.",
            "parameters": {"type": "object", "properties": {"subdir": {"type": "string"}}},
        },
        {
            "name": "read_repo_file",
            "description": "Read exact line-numbered contents of a repository file (e.g. Dockerfile, c_lib/Makefile, .gitignore).",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "search_repo_code",
            "description": "Search code and config files for a regex or literal string.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string"},
                    "subdir": {"type": "string"},
                },
                "required": ["pattern"],
            },
        },
        {
            "name": "run_security_audit",
            "description": "Run workspace security checks (secret scan, C/C++ build hardening, Dockerfile non-root/tag hygiene, dependency pinning, .gitignore).",
            "parameters": {"type": "object", "properties": {}},
        },
        {
            "name": "run_ci_command",
            "description": "Run a real local DevOps/CI check.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {
                        "type": "string",
                        "enum": ["git_status", "git_diff", "c_lib_test", "pytest_suite", "pip_list", "pip_check", "listening_ports"],
                    }
                },
                "required": ["command"],
            },
        },
        {
            "name": "propose_file_patch",
            "description": "Stage a concrete unified-diff file patch in the Remediation Queue. Only call after reading the target file.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target_file": {"type": "string"},
                    "old_snippet": {"type": "string"},
                    "new_snippet": {"type": "string"},
                    "title": {"type": "string"},
                    "rationale": {"type": "string"},
                    "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                },
                "required": ["target_file", "old_snippet", "new_snippet", "title", "rationale", "risk_level"],
            },
        },
        {
            "name": "list_queued_actions",
            "description": "List staged remediation actions and their IDs/statuses from the DevSecOps Remediation Queue.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["all", "pending_approval", "executed", "dismissed"]},
                },
            },
        },
        {
            "name": "execute_queued_action",
            "description": "Execute a queued DevSecOps action by ID (applies file_patch diffs or runs verification checks, then updates status to executed).",
            "parameters": {
                "type": "object",
                "properties": {"action_id": {"type": "integer"}},
                "required": ["action_id"],
            },
        },
    ]
}]


def _dispatch_tool(
    db: Session,
    name: str,
    args: dict[str, Any],
    repo_root: Path,
    staged_out: list[dict[str, Any]],
    updated_out: list[dict[str, Any]],
    last_posture: list[dict[str, Any]],
) -> tuple[dict[str, Any], str, str]:
    if name == "list_repo_files":
        subdir = str(args.get("subdir") or "").strip()
        base = _safe_repo_path(subdir or ".", repo_root=repo_root) if subdir else repo_root
        files = []
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(repo_root).as_posix()
            if any(part in _SKIP_DIRS for part in p.parts) or rel == ".env" or rel.endswith(".db") or rel.startswith("data/public/"):
                continue
            files.append(rel)
            if len(files) >= 80:
                break
        return {"repo_root": str(repo_root), "files": files}, "DONE", f"Listed {len(files)} file(s)"

    if name == "read_repo_file":
        rel = str(args.get("path") or "")
        p = _safe_repo_path(rel, repo_root=repo_root)
        if not p.is_file():
            return {"error": f"File not found: {rel}"}, "WARN", f"Missing file {rel}"
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        s = max(1, int(args.get("start_line") or 1))
        e = min(len(lines), int(args.get("end_line") or min(len(lines), s + 139)))
        numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(s, e + 1))
        return {"path": rel, "total_lines": len(lines), "content": numbered}, "DONE", f"Read {rel} lines {s}-{e} ({len(lines)} total)"

    if name == "search_repo_code":
        pat_raw = str(args.get("pattern") or "")
        subdir = str(args.get("subdir") or "").strip()
        base = _safe_repo_path(subdir or ".", repo_root=repo_root) if subdir else repo_root
        rx = re.compile(pat_raw, re.IGNORECASE)
        matches = []
        for p in sorted(base.rglob("*")):
            if not p.is_file() or any(part in _SKIP_DIRS for part in p.parts):
                continue
            rel = p.relative_to(repo_root).as_posix()
            if rel == ".env" or rel.endswith(".db") or rel.startswith("data/"):
                continue
            for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                if rx.search(line):
                    matches.append(f"{rel}:{idx}: {line.strip()[:120]}")
                    if len(matches) >= 30:
                        return {"matches": matches, "truncated": True}, "DONE", f"Found {len(matches)}+ matches for '{pat_raw}'"
        return {"matches": matches, "truncated": False}, "DONE", f"Found {len(matches)} match(es) for '{pat_raw}'"

    if name == "run_security_audit":
        posture = _scan_workspace_posture(repo_root)
        last_posture[:] = [posture]
        warns = sum(1 for c in posture["checks"] if c["status"] != "PASS")
        return posture, "WARN" if warns else "PASS", f"Score {posture['posture_score']}/100 ({warns} warning(s) across {len(posture['checks'])} checks)"

    if name == "run_ci_command":
        cmd_name = str(args.get("command") or "")
        res = _run_ci_command(cmd_name, repo_root)
        preview = str(res.get("output") or res.get("count") or res.get("error") or "")[:140].replace("\n", " ")
        return res, "PASS" if res.get("ok") else "WARN", f"{cmd_name}: {preview}"

    if name == "propose_file_patch":
        rel = str(args.get("target_file") or "")
        old_snip = str(args.get("old_snippet") or "")
        new_snip = str(args.get("new_snippet") or "")
        p = _safe_repo_path(rel, allow_write=True, repo_root=repo_root)
        if not p.is_file():
            return {"error": f"Cannot patch missing file {rel}"}, "WARN", f"Target missing: {rel}"
        text = p.read_text(encoding="utf-8")
        occurrences = text.count(old_snip) if old_snip else 0
        if occurrences != 1:
            return {"error": f"old_snippet matched {occurrences} times in {rel}; must match uniquely."}, "WARN", f"Snippet non-unique ({occurrences} matches)"
        updated = text.replace(old_snip, new_snip, 1)
        diff = "".join(difflib.unified_diff(
            text.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        ))
        patch_payload = json.dumps({
            "kind": "file_patch",
            "repo_root": str(repo_root),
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
        return {"staged_action_id": act.id, "diff": diff}, "DONE", f"Staged diff #{act.id} on {rel}"

    if name == "list_queued_actions":
        st_filter = str(args.get("status") or "pending_approval")
        q = select(AgentAction).order_by(desc(AgentAction.id)).limit(30)
        if st_filter != "all":
            q = select(AgentAction).where(AgentAction.status == st_filter).order_by(desc(AgentAction.id)).limit(30)
        rows = [_serialize_action(r) for r in db.scalars(q).all()]
        return {"actions": rows}, "DONE", f"Listed {len(rows)} queued action(s) ({st_filter})"

    if name == "execute_queued_action":
        action_id = int(args.get("action_id") or 0)
        act = db.get(AgentAction, action_id)
        if not act:
            return {"ok": False, "error": f"Action #{action_id} not found"}, "WARN", f"Action #{action_id} not found"
        steps = _execute_action_steps(db, act, repo_root)
        failed = any(st == "WARN" for st, _ in steps)
        act.status = "failed" if (act.action_type == "file_patch" and failed) else "executed"
        act.output_log = "\n".join(m for _, m in steps)
        db.commit()
        db.refresh(act)
        ser = _serialize_action(act)
        updated_out.append(ser)
        last_posture[:] = [_scan_workspace_posture(repo_root)]
        return {"ok": not failed, "action": ser, "steps": [m for _, m in steps]}, ("WARN" if failed else "PASS"), steps[-1][1]

    return {"error": f"Unknown tool: {name}"}, "WARN", f"Unknown tool {name}"


def run_devsecops_posture_scan(db: Session, use_ai: bool = True, repo_path: str | None = None) -> dict[str, Any]:
    root = _resolve_repo_root(repo_path)
    posture = _scan_workspace_posture(root)
    prompt = (
        "You are an Autonomous DevSecOps Agent. Review these repository security & CI hygiene checks and return JSON "
        'with keys "summary" (2 crisp sentences) and "proposals" (only for failing/WARN checks, up to 3 items with '
        'keys "target_node", "action_type" ("ci_verify" or "config_hardening" or "secret_hygiene"), "title", "rationale", "risk_level"):\n'
        + json.dumps(posture)
    )
    ai_json, provider = ask_gemini_json(prompt, use_ai)
    if "summary" not in ai_json:
        raise GeminiError("Gemini DevSecOps scan response missing required 'summary' field.")

    saved = []
    for item in (ai_json.get("proposals") or [])[:4]:
        if isinstance(item, dict) and item.get("title"):
            saved.append(_create_action_if_new(
                db,
                trigger_type="posture_scan",
                target_node=str(item.get("target_node", "workspace"))[:64],
                action_type=str(item.get("action_type", "ci_verify"))[:48],
                title=str(item["title"])[:255],
                rationale=str(item.get("rationale", "")),
                proposed_command=str(root),
                risk_level=str(item.get("risk_level", "MEDIUM")).upper()[:16],
            ))
    return {
        "ai_provider": provider,
        "summary": str(ai_json["summary"]),
        "posture_score": posture["posture_score"],
        "checks": posture["checks"],
        "repo_root": str(root),
        "created_count": len(saved),
        "actions": list_agent_actions(db),
    }


def list_agent_actions(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(AgentAction).order_by(desc(AgentAction.id)).limit(40)).all()
    return [_serialize_action(r) for r in rows]


def _execute_action_steps(db: Session, act: AgentAction, repo_root: Path | None = None) -> list[tuple[str, str]]:
    root = (repo_root or ROOT_DIR).resolve()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    steps: list[tuple[str, str]] = [("DONE", f"[{ts}] Operator approved action #{act.id} ({act.action_type})")]

    if act.action_type == "file_patch":
        try:
            spec = json.loads(act.proposed_command)
            patch_root = _resolve_repo_root(spec.get("repo_root")) if spec.get("repo_root") else root
            rel = spec["target_file"]
            p = _safe_repo_path(rel, allow_write=True, repo_root=patch_root)
            content = p.read_text(encoding="utf-8")
            if content.count(spec["old_snippet"]) != 1:
                steps.append(("WARN", f"Skipped patch on {rel}: target snippet no longer matches uniquely."))
                return steps
            p.write_text(content.replace(spec["old_snippet"], spec["new_snippet"], 1), encoding="utf-8")
            steps.append(("PASS", f"Applied unified patch to {rel}"))
            if rel.startswith("c_lib/"):
                res = _run_ci_command("c_lib_test", patch_root)
                steps.append(("PASS" if res["ok"] else "WARN", f"Rebuilt C99 library & tests: {res.get('output', '').splitlines()[-1] if res.get('output') else res.get('ok')}"))
            posture = _scan_workspace_posture(patch_root)
            steps.append(("PASS", f"Re-audited workspace security posture: {posture['posture_score']}/100"))
        except Exception as e:
            steps.append(("WARN", f"Patch execution failed: {e}"))
        return steps

    if act.action_type == "secret_hygiene":
        posture = _scan_workspace_posture(root)
        steps.append((posture["checks"][0]["status"], f"Secret scan: {posture['checks'][0]['detail']}"))
    else:
        c_res = _run_ci_command("c_lib_test", root) if (root / "c_lib" / "Makefile").exists() else {"ok": True, "output": "Skipped C build"}
        if "output" in c_res:
            steps.append(("PASS" if c_res["ok"] else "WARN", f"Build/test check: {c_res['output'].splitlines()[-1]}"))
        posture = _scan_workspace_posture(root)
        steps.append(("DONE", f"Re-verified repository posture ({posture['posture_score']}/100)."))
    return steps


def execute_agent_action(db: Session, action_id: int, repo_path: str | None = None) -> dict[str, Any] | None:
    act = db.get(AgentAction, action_id)
    if not act:
        return None
    root = _resolve_repo_root(repo_path)
    steps = _execute_action_steps(db, act, root)
    failed = any(st == "WARN" for st, _ in steps)
    act.status = "failed" if (act.action_type == "file_patch" and failed) else "executed"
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


def stream_execute_agent_action(db: Session, action_id: int, repo_path: str | None = None) -> Iterator[str]:
    act = db.get(AgentAction, action_id)
    if not act:
        yield _sse({"type": "error", "message": f"Action #{action_id} not found."})
        yield _sse({"type": "done"})
        return
    try:
        root = _resolve_repo_root(repo_path)
    except ValueError as e:
        yield _sse({"type": "error", "message": str(e)})
        yield _sse({"type": "done"})
        return

    yield _sse({"type": "tool_start", "tool": act.action_type, "label": f"Executing #{act.id}: {act.title}"})
    steps = _execute_action_steps(db, act, root)
    for st, line in steps:
        yield _sse({"type": "tool_result", "tool": act.action_type, "status": st, "output": line})

    failed = any(st == "WARN" for st, _ in steps)
    act.status = "failed" if (act.action_type == "file_patch" and failed) else "executed"
    act.output_log = "\n".join(msg for _, msg in steps)
    db.commit()
    db.refresh(act)
    posture = _scan_workspace_posture(root)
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
    repo_path: str | None = None,
) -> Iterator[str]:
    try:
        root = _resolve_repo_root(repo_path)
    except ValueError as e:
        yield _sse({"type": "error", "message": str(e)})
        yield _sse({"type": "done"})
        return

    contents: list[dict[str, Any]] = []
    for turn in (history or [])[-8:]:
        role = "model" if turn.get("role") == "agent" else "user"
        txt = str(turn.get("text") or "").strip()
        if txt:
            contents.append({"role": role, "parts": [{"text": txt}]})
    contents.append({"role": "user", "parts": [{"text": f"[Target repo: {root}]\n{message.strip()}"}]})

    staged: list[dict[str, Any]] = []
    updated: list[dict[str, Any]] = []
    last_posture: list[dict[str, Any]] = []
    provider = ""
    final_text = ""

    # Multi-turn ReAct tool-calling loop driven strictly by Gemini (up to 10 steps)
    for _ in range(1, 11):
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
                before_s, before_u = len(staged), len(updated)
                resp_obj, st, summary = _dispatch_tool(db, t_name, t_args, root, staged, updated, last_posture)
                for act in staged[before_s:]:
                    yield _sse({"type": "proposal", "action": act})
                for act in updated[before_u:]:
                    yield _sse({"type": "action_updated", "action": act})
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
        # Final synthesis call with tools disabled if budget reached mid-tool
        try:
            summary_content, provider = call_gemini_tools(contents, [], _SYSTEM_PROMPT + "\nProvide final summary now.", use_ai=use_ai)
            final_text = "\n".join(str(p.get("text", "")) for p in summary_content.get("parts", []) if isinstance(p, dict) and p.get("text") and not p.get("thought")).strip()
        except GeminiError:
            final_text = "Completed multi-step DevSecOps execution across repository tools."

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
