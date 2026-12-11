from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.agent import _resolve_repo_root, _safe_repo_path  # noqa: E402
from app.ai import GeminiError, run_call_rca, run_network_report, set_gemini_config  # noqa: E402
from app.db import AgentBase, Base, get_agent_db, get_db  # noqa: E402
from app.engine import (  # noqa: E402
    analyze_cdr_csv_with_c,
    get_call_analytics,
    get_network_analytics,
    ingest_network_csv,
    normalize_cdr_csv,
    register_cdr_file,
)
from app import main as main_mod  # noqa: E402
from app.main import MAX_UPLOAD_BYTES, app  # noqa: E402


class FakeResp:
    def __init__(self, payload, status_code=200):
        self.status_code = status_code
        self._p = payload
        self.text = json.dumps(payload)

    def json(self):
        return self._p


@pytest.fixture()
def db(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 'test_telecom.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(eng)
    session = sessionmaker(bind=eng, autoflush=False, autocommit=False)()
    try:
        yield session
    finally:
        session.close()
        eng.dispose()


@pytest.fixture()
def agent_db(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 'test_devsecops.db'}", connect_args={"check_same_thread": False})
    AgentBase.metadata.create_all(eng)
    session = sessionmaker(bind=eng, autoflush=False, autocommit=False)()
    try:
        yield session
    finally:
        session.close()
        eng.dispose()


def _fake_gemini_router(url, **kw):
    assert "generativelanguage.googleapis.com" in url
    prompt_text = json.dumps(kw.get("json", {}))
    if '"status": "connected"' in prompt_text:
        reply = '{"ok": true, "status": "connected"}'
    elif "Network Performance Analyst" in prompt_text:
        reply = '{"summary":"14 nodes analyzed across 4 KPI families.","anomalies":["r2 blackout"],"recommendations":["Audit collector"]}'
    elif "Principal Telecom SRE" in prompt_text:
        reply = '{"summary":"Combined digest correlates Lon-Site SIP 404 with session drops.","causes":["Route miss"],"actions":["Fix trunk"]}'
    elif "Telecom Operations Assistant" in prompt_text:
        reply = '{"answer":"Calls are failing at Lon-Site due to SIP 404 No Route.","reasoning":"Lon-Site recorded the highest volume of SIP 404 errors in C99 CDR analysis.","highlights":["964 problem calls"],"citations":[{"source":"VoIP CDR (C99)","scope":"Lon-Site","metric":"Problem Rate","value":"35.27%"}],"suggested_tab":"calls"}'
    elif "Autonomous DevSecOps Agent" in prompt_text:
        reply = '{"summary":"Posture score 100/100 across all 5 checks.","proposals":[{"target_node":"workspace","action_type":"ci_verify","title":"Run C99 & lock checks","rationale":"Periodic check","risk_level":"LOW"}]}'
    else:
        reply = '{"summary":"Lon-Site SIP 404 surge.","causes":["Route miss"],"actions":["Fix trunk"]}'
    return FakeResp({"candidates": [{"content": {"parts": [{"text": reply}]}}]})


def test_c_library_analyzes_public_voip_cdrs():
    res = analyze_cdr_csv_with_c(ROOT / "data" / "public" / "voip_cdr_public.csv")
    assert res["kpis"]["total_calls"] == 5000
    assert res["kpis"]["avg_pdd_ms"] > 200
    assert res["kpis"]["avg_mos"] > res["kpis"]["raw_mos_with_zeros"]
    assert 50 < res["kpis"]["avg_r_factor"] < 100
    assert res["kpis"]["time_missing_rows"] == 86
    assert res["kpis"]["disposition_conflicts"] > 1000
    assert res["kpis"]["success_rate"] < res["kpis"]["raw_answered_rate"]
    assert res["triage"]["routing_signaling_errors"] > 0
    assert len(res["routes"]) >= 1
    assert len(res["findings"]) >= 1
    assert res["c_elapsed_ms"] < 300.0


def test_cdr_upload_normalization_and_limits(db, agent_db):
    alt_csv = b"call_id,src_sbc,dst_sbc,status,sip_code,pdd_ms,mos\nC1,Sbc-A,Sbc-B,call-attempt,503,950,0\nC2,Sbc-A,Sbc-B,answered,200,180,4.1\n"
    norm = normalize_cdr_csv(alt_csv)
    assert b"Ingress-SBC" in norm and b"Session-Disposition" in norm

    with pytest.raises(ValueError):
        normalize_cdr_csv(b"foo,bar\n1,2\n")

    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_agent_db] = lambda: agent_db
    os.environ["AUTO_LOAD_PUBLIC"] = "false"
    with TestClient(app) as client:
        assert client.post("/api/v1/upload/cdrs", files={"file": ("empty.csv", b"", "text/csv")}).status_code == 400
        assert client.post("/api/v1/upload/cdrs", files={"file": ("bad.csv", b"foo,bar\n1,2\n", "text/csv")}).status_code == 422
        oversized = b"x" * (MAX_UPLOAD_BYTES + 1)
        assert client.post("/api/v1/upload/cdrs", files={"file": ("big.csv", oversized, "text/csv")}).status_code == 413

        assert client.post("/api/v1/upload/network", files={"file": ("empty.csv", b"", "text/csv")}).status_code == 400
        assert client.post("/api/v1/upload/network", files={"file": ("bad.csv", b"foo,bar\n1,2\n", "text/csv")}).status_code == 422
        assert client.post("/api/v1/upload/network", files={"file": ("big.csv", oversized, "text/csv")}).status_code == 413
        wide_net = b"timestamp,node_id,internet,sessions\n2025-06-01T00:00:00Z,r1,120.5,950\n"
        up_net = client.post("/api/v1/upload/network", files={"file": ("wide.csv", wide_net, "text/csv")})
        assert up_net.status_code == 200 and up_net.json()["ingested_rows"] == 2
    app.dependency_overrides.clear()


def test_network_ingestion_anomaly_detection_and_caching(db):
    net_bytes = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_bytes()
    res = ingest_network_csv(db, net_bytes)
    assert res["ingested_rows"] == 150332

    analytics = get_network_analytics(db)
    assert analytics["kpis"]["node_count"] == 14
    assert len(analytics["anomalies"]) >= 10
    assert len(analytics["kpi_families"]) == 4
    assert len(analytics["sessions_health"]) == 10
    assert len(analytics["co_incidents"]) >= 1

    gt = analytics["ground_truth_eval"]
    assert gt["labeled_incidents"] == 15
    assert gt["detected_incidents"] == 15
    assert "precision_pct" not in gt and "recall_pct" not in gt and "f1_pct" not in gt

    t0 = time.perf_counter()
    cached = get_network_analytics(db)
    assert cached["kpis"]["node_count"] == 14
    assert (time.perf_counter() - t0) * 1000.0 < 50.0


def test_gemini_strict_no_fallback_and_xai_api(db, agent_db, tmp_path, monkeypatch):
    monkeypatch.setattr(main_mod, "UPLOAD_DIR", tmp_path / "uploads")
    register_cdr_file(db, ROOT / "data" / "public" / "voip_cdr_public.csv")
    net_lines = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_text().splitlines()[:3001]
    ingest_network_csv(db, "\n".join(net_lines).encode())
    set_gemini_config(clear_key=True, model="gemini-2.5-flash")

    with pytest.raises(GeminiError):
        run_call_rca(db, use_ai=True)
    with pytest.raises(GeminiError):
        run_network_report(db, use_ai=True)

    monkeypatch.setattr(httpx, "post", _fake_gemini_router)
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_agent_db] = lambda: agent_db
    os.environ["AUTO_LOAD_PUBLIC"] = "false"

    with TestClient(app) as client:
        home_resp = client.get("/")
        assert home_resp.status_code == 200
        assert home_resp.headers.get("x-content-type-options") == "nosniff"
        assert home_resp.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in home_resp.headers.get("content-security-policy", "")

        assert client.get("/api/v1/status").json()["cdr_rows"] == 5000
        assert client.post("/api/v1/ask", json={"question": "   ", "use_ai": True}).status_code == 422
        assert client.post("/api/v1/agent/chat/stream", json={"message": "  ", "use_ai": True}).status_code == 422
        assert client.post("/api/v1/ask", json={"question": "Test", "use_ai": True}).status_code == 502
        assert client.post("/api/v1/settings/gemini/test").status_code == 502
        assert client.post("/api/v1/settings/gemini", json={"model": "../bad/model"}).status_code == 422

        assert client.post("/api/v1/settings/gemini", json={"api_key": "dummy-test-token", "model": "gemini-2.5-flash"}).json()["configured"] is True
        assert client.post("/api/v1/settings/gemini/test").json()["ok"] is True

        rep1 = run_call_rca(db, use_ai=True)
        rep2 = run_network_report(db, use_ai=True)
        digest = client.post("/api/v1/reports/digest", json={"use_ai": True}).json()
        assert rep1.ai_provider == "gemini/gemini-2.5-flash"
        assert rep2.ai_provider == "gemini/gemini-2.5-flash"
        assert "agent_proposals" not in digest
        assert len(client.get("/api/v1/reports").json()) == 3
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=md").status_code == 200
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=html").status_code == 200

        # Unchanged dataset reuses cached network report without burning Gemini calls
        calls_counter = {"n": 0}

        def _counting_router(url, **kw):
            calls_counter["n"] += 1
            if calls_counter["n"] == 1 and "gemini-2.5-flash:" in url:
                return FakeResp({"error": {"code": 503, "status": "UNAVAILABLE"}}, status_code=503)
            return _fake_gemini_router(url, **kw)

        monkeypatch.setattr(httpx, "post", _counting_router)
        cached_net = client.post("/api/v1/network/report", json={"use_ai": True}).json()
        assert cached_net["id"] == rep2.id and cached_net["cached"] is True
        assert calls_counter["n"] == 0

        # Forced refresh tests 503 failover from gemini-2.5-flash -> gemini-3.1-flash-lite
        fresh_net = client.post("/api/v1/network/report", json={"use_ai": True, "force_refresh": True}).json()
        assert fresh_net["id"] != rep2.id and fresh_net["cached"] is False
        assert fresh_net["ai_provider"] == "gemini/gemini-3.1-flash-lite"
        assert calls_counter["n"] == 2
        monkeypatch.setattr(httpx, "post", _fake_gemini_router)

        ask_json = client.post("/api/v1/ask", json={"question": "Why are calls failing at Lon-Site?", "history": [{"role": "user", "text": "Hi"}], "use_ai": True}).json()
        assert ask_json["provider"] == "gemini/gemini-2.5-flash"
        assert ask_json["reasoning"]
        assert ask_json["citations"][0]["source"] == "VoIP CDR (C99)"
        assert ask_json["provenance"]["cdr_rows"] == 5000

        # Window + Call search + CSV formula neutralization
        win = client.get("/api/v1/network/window?node_id=r1&start_step=10&end_step=20").json()
        assert len(win["points"]) > 0 and win["baseline"] > 0
        search_rows = client.get("/api/v1/calls/search?outcome=Failed&q=404").json()
        assert len(search_rows) > 0 and "diagnosis" in search_rows[0]

        inj_csv = (
            "Ingress-SBC,Egress-SBC,Session-Disposition,Sip-Status,PostDialDelay,Originating-Trunk-Group\n"
            "=cmd('calc'),Sbc-B,call-attempt,503,950,+SUM(1)\n"
        ).encode()
        assert client.post("/api/v1/upload/cdrs", files={"file": ("inj.csv", inj_csv, "text/csv")}).status_code == 200
        # Status reflects active file (1 row), not accumulated total
        assert client.get("/api/v1/status").json()["cdr_rows"] == 1
        exported = client.get("/api/v1/calls/export-problems").text
        assert "'=cmd('calc')" in exported and "'+SUM(1)" in exported

    set_gemini_config(clear_key=True, model="gemini-2.5-flash")
    app.dependency_overrides.clear()


def test_devsecops_isolated_db_react_and_guardrails(db, agent_db, tmp_path, monkeypatch):
    monkeypatch.setattr(httpx, "post", _fake_gemini_router)
    app.dependency_overrides[get_db] = lambda: db
    app.dependency_overrides[get_agent_db] = lambda: agent_db
    os.environ["AUTO_LOAD_PUBLIC"] = "false"

    with TestClient(app) as client:
        # Unconfigured SSE chat errors cleanly (zero silent fallback)
        set_gemini_config(clear_key=True, model="gemini-2.5-flash")
        err_stream = client.post("/api/v1/agent/chat/stream", json={"message": "Run scan", "use_ai": True})
        assert '"type": "error"' in err_stream.text

        # Configure runtime key & verify 100/100 workspace posture across all 6 checks
        client.post("/api/v1/settings/gemini", json={"api_key": "dummy-test-token", "model": "gemini-2.5-flash"})
        scan_json = client.post("/api/v1/agent/scan", json={"use_ai": True, "repo_path": "."}).json()
        assert scan_json["posture_score"] == 100
        assert len(scan_json["checks"]) == 6

        actions = client.get("/api/v1/agent/actions").json()["actions"]
        first_id = actions[0]["id"]
        assert client.post(f"/api/v1/agent/actions/{first_id}/run").json()["status"] == "executed"

        # Real file_patch execution confined to explicit DEVSECOPS_ALLOWED_REPOS
        sandbox_repo = tmp_path / "sandbox_repo"
        sandbox_repo.mkdir()
        target_cfg = sandbox_repo / "sample.cfg"
        target_cfg.write_text("USER root\n", encoding="utf-8")

        with pytest.raises(ValueError):
            _resolve_repo_root(str(sandbox_repo))

        monkeypatch.setenv("DEVSECOPS_ALLOWED_REPOS", str(sandbox_repo))
        react_turns = iter([
            FakeResp({"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "read_repo_file", "args": {"path": "sample.cfg"}, "id": "c1"}}]}}]}),
            FakeResp({"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "propose_file_patch", "args": {"target_file": "sample.cfg", "old_snippet": "USER root", "new_snippet": "USER appuser", "title": "Enforce non-root USER", "rationale": "Harden container", "risk_level": "HIGH"}, "id": "c2"}}]}}]}),
            FakeResp({"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "list_queued_actions", "args": {"status": "pending_approval"}, "id": "c3"}}]}}]}),
            FakeResp({"candidates": [{"content": {"role": "model", "parts": [{"text": "Staged non-root USER diff."}]}}]}),
        ])
        monkeypatch.setattr(httpx, "post", lambda *a, **kw: next(react_turns))
        react_res = client.post(
            "/api/v1/agent/chat/stream",
            json={"message": "Inspect sample.cfg and stage non-root patch", "history": [{"role": "user", "text": "Hi"}], "repo_path": str(sandbox_repo), "use_ai": True},
        )
        assert react_res.status_code == 200
        for tool_name in ("read_repo_file", "propose_file_patch", "list_queued_actions"):
            assert tool_name in react_res.text

        pending_patch = next(a for a in client.get("/api/v1/agent/actions").json()["actions"] if a["action_type"] == "file_patch" and a["status"] == "pending_approval")
        run_patch = client.post(f"/api/v1/agent/actions/{pending_patch['id']}/run?repo_path={sandbox_repo}").json()
        assert run_patch["status"] == "executed"
        assert "USER appuser" in target_cfg.read_text(encoding="utf-8")

        # API token guard enforcement across ALL mutating, AI, and agent routes
        monkeypatch.setenv("TELECOMOPS_API_TOKEN", "secret-admin-token")
        assert client.post("/api/v1/settings/gemini", json={"clear_key": True}).status_code == 401
        assert client.post("/api/v1/ask", json={"question": "Hi"}).status_code == 401
        assert client.post("/api/v1/agent/scan", json={"repo_path": "."}).status_code == 401
        assert client.post("/api/v1/agent/chat/stream", json={"message": "audit"}).status_code == 401
        assert client.post("/api/v1/settings/gemini", json={"clear_key": True}, headers={"X-API-Token": "secret-admin-token"}).status_code == 200

        # Path & root boundaries
        with pytest.raises(ValueError):
            _safe_repo_path(".env")
        with pytest.raises(ValueError):
            _resolve_repo_root("/etc")

    set_gemini_config(clear_key=True, model="gemini-2.5-flash")
    app.dependency_overrides.clear()
