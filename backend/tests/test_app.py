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

from app.ai import GeminiError, run_call_rca, run_network_report, set_gemini_config  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.engine import (  # noqa: E402
    analyze_cdr_csv_with_c,
    get_call_analytics,
    get_network_analytics,
    ingest_network_csv,
    register_cdr_file,
)
from app.main import app  # noqa: E402


@pytest.fixture()
def db(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread": False})
    Base.metadata.create_all(eng)
    session = sessionmaker(bind=eng, autoflush=False, autocommit=False)()
    try:
        yield session
    finally:
        session.close()
        eng.dispose()


def test_c_library_analyzes_public_voip_cdrs():
    res = analyze_cdr_csv_with_c(ROOT / "data" / "public" / "voip_cdr_public.csv")
    assert res["kpis"]["total_calls"] == 5000
    assert res["kpis"]["avg_pdd_ms"] > 200
    assert res["kpis"]["avg_mos"] > res["kpis"]["raw_mos_with_zeros"]
    assert res["kpis"]["avg_r_factor"] > 50 and res["kpis"]["avg_r_factor"] < 100
    assert res["kpis"]["time_missing_rows"] == 86
    assert res["kpis"]["disposition_conflicts"] > 1000
    assert res["kpis"]["success_rate"] < res["kpis"]["raw_answered_rate"]
    assert res["triage"]["routing_signaling_errors"] > 0
    assert len(res["routes"]) >= 1
    assert len(res["findings"]) >= 1
    assert res["c_elapsed_ms"] < 300.0


def test_network_ingestion_and_caching(db):
    net_bytes = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_bytes()
    res = ingest_network_csv(db, net_bytes)
    assert res["ingested_rows"] == 150332

    analytics = get_network_analytics(db)
    assert analytics["kpis"]["node_count"] == 14
    assert len(analytics["anomalies"]) >= 10
    assert len(analytics["kpi_families"]) == 4
    assert len(analytics["sessions_health"]) == 10
    assert len(analytics["co_incidents"]) >= 1

    # Second call hits in-memory cache and completes in <50ms
    t0 = time.perf_counter()
    cached = get_network_analytics(db)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert cached["kpis"]["node_count"] == 14
    assert elapsed_ms < 50.0


def test_end_to_end_api_gemini_mock_and_devsecops_agent(db, monkeypatch):
    register_cdr_file(db, ROOT / "data" / "public" / "voip_cdr_public.csv")
    net_lines = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_text().splitlines()[:3001]
    ingest_network_csv(db, "\n".join(net_lines).encode())

    set_gemini_config(clear_key=True, model="gemini-2.5-flash")
    assert get_call_analytics(db)["triage"]["routing_signaling_errors"] > 0

    # No-fallback guarantee: unconfigured Gemini must raise GeminiError instead of falling back
    with pytest.raises(GeminiError):
        run_call_rca(db, use_ai=True)
    with pytest.raises(GeminiError):
        run_network_report(db, use_ai=True)

    # Mocked Google Gemini REST path
    class FakeResp:
        def __init__(self, payload):
            self.status_code = 200
            self._p = payload

        def json(self):
            return self._p

    def fake_gemini_router(url, **kw):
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
        elif "DevSecOps Agent" in prompt_text:
            reply = '{"summary":"Posture score 50/100 with container warning.","proposals":[{"target_node":"container","action_type":"config_hardening","title":"Add non-root USER","rationale":"Root default","risk_level":"HIGH"}]}'
        else:
            reply = '{"summary":"Lon-Site SIP 404 surge.","causes":["Route miss"],"actions":["Fix trunk"]}'
        return FakeResp({"candidates": [{"content": {"parts": [{"text": reply}]}}]})

    monkeypatch.setattr(httpx, "post", fake_gemini_router)
    set_gemini_config(api_key="AIzaFakeTestKey1234567890", model="gemini-2.5-flash")
    try:
        rep1 = run_call_rca(db, use_ai=True)
        rep2 = run_network_report(db, use_ai=True)
        assert rep1.ai_provider == "gemini/gemini-2.5-flash"
        assert rep2.ai_provider == "gemini/gemini-2.5-flash"
        assert "Lon-Site" in rep1.summary
    finally:
        set_gemini_config(clear_key=True, model="gemini-2.5-flash")

    # FastAPI endpoints + static UI + DevSecOps agent
    app.dependency_overrides[get_db] = lambda: db
    os.environ["AUTO_LOAD_PUBLIC"] = "false"
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        status_json = client.get("/api/v1/status").json()
        assert status_json["cdr_rows"] == 5000
        assert status_json["gemini_model"] == "gemini-2.5-flash"

        # Missing key must return HTTP 502 instead of falling back
        assert client.post("/api/v1/ask", json={"question": "Test", "use_ai": True}).status_code == 502
        assert client.post("/api/v1/settings/gemini/test").status_code == 502

        # Runtime Gemini key update + connection test endpoint
        cfg_res = client.post("/api/v1/settings/gemini", json={"api_key": "AIzaFakeRuntimeKey9999999", "model": "gemini-2.5-flash"}).json()
        assert cfg_res["configured"] is True
        test_res = client.post("/api/v1/settings/gemini/test")
        assert test_res.status_code == 200
        assert test_res.json()["ok"] is True

        calls_json = client.get("/api/v1/calls").json()
        assert calls_json["triage"]["routing_signaling_errors"] > 0
        assert calls_json["eda_diff"]["disposition_conflicts_resolved"] > 1000
        assert calls_json["eda_diff"]["clean_mos_mean"] > calls_json["eda_diff"]["raw_mos_with_zeros"]
        assert len(calls_json["ml_outliers"]) >= 1
        assert len(calls_json["routes"]) >= 1
        assert len(calls_json["worst_calls"]) == 10

        win_json = client.get("/api/v1/network/window?node_id=r1&start_step=10&end_step=20").json()
        assert len(win_json["points"]) > 0
        assert win_json["baseline"] > 0

        search_rows = client.get("/api/v1/calls/search?outcome=Failed&q=404").json()
        assert len(search_rows) > 0 and "diagnosis" in search_rows[0]

        ask_json = client.post("/api/v1/ask", json={"question": "Why are calls failing at Lon-Site?", "history": [{"role": "user", "text": "Hello"}], "use_ai": True}).json()
        assert ask_json["provider"] == "gemini/gemini-2.5-flash"
        assert "Lon-Site" in ask_json["answer"]
        assert ask_json["reasoning"]
        assert ask_json["citations"][0]["source"] == "VoIP CDR (C99)"
        assert ask_json["provenance"]["cdr_rows"] == 5000

        digest_json = client.post("/api/v1/reports/digest", json={"use_ai": True}).json()
        assert digest_json["id"] >= 1
        assert digest_json["ai_provider"] == "gemini/gemini-2.5-flash"
        assert "agent_proposals" not in digest_json  # Point 3 cleanly decoupled from Telecom reports
        assert len(client.get("/api/v1/reports").json()) == 3
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=md").status_code == 200
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=html").status_code == 200

        # Autonomous DevSecOps AI Agent endpoints (decoupled pure DevSecOps + ReAct queue execution)
        scan_json = client.post("/api/v1/agent/scan", json={"use_ai": True, "repo_path": "."}).json()
        assert scan_json["ai_provider"] == "gemini/gemini-2.5-flash"
        assert scan_json["posture_score"] >= 0
        assert len(scan_json["checks"]) >= 3
        actions = client.get("/api/v1/agent/actions").json()["actions"]
        assert len(actions) >= 1
        first_id = actions[0]["id"]
        run_res = client.post(f"/api/v1/agent/actions/{first_id}/run").json()
        assert run_res["status"] == "executed"
        assert "Operator approved action" in run_res["output_log"]

        # Unconfigured SSE chat must emit explicit error (never silent fallback)
        clear_res = client.post("/api/v1/settings/gemini", json={"clear_key": True, "model": "gemini-2.5-flash"}).json()
        assert clear_res["configured"] is False
        err_stream = client.post("/api/v1/agent/chat/stream", json={"message": "Run scan", "use_ai": True})
        assert '"type": "error"' in err_stream.text

        # Multi-turn Gemini ReAct tool-calling mock (read Dockerfile -> propose patch -> list queue -> execute queued action)
        react_turns = iter([
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "read_repo_file", "args": {"path": "Dockerfile"}, "id": "c1"}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "propose_file_patch", "args": {"target_file": "Dockerfile", "old_snippet": 'EXPOSE 8000\nCMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]', "new_snippet": 'RUN useradd -m appuser\nUSER appuser\nEXPOSE 8000\nCMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]', "title": "Run container as non-root appuser", "rationale": "Dockerfile currently runs as root.", "risk_level": "HIGH"}, "id": "c2"}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "list_queued_actions", "args": {"status": "pending_approval"}, "id": "c3"}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"functionCall": {"name": "execute_queued_action", "args": {"action_id": first_id}, "id": "c4"}}]}}]},
            {"candidates": [{"content": {"role": "model", "parts": [{"text": "Staged Dockerfile patch and verified queued action execution."}]}}]},
        ])
        monkeypatch.setattr(httpx, "post", lambda *a, **kw: FakeResp(next(react_turns)))
        set_gemini_config(api_key="AIzaFakeTestKey1234567890", model="gemini-2.5-flash")
        try:
            react_res = client.post(
                "/api/v1/agent/chat/stream",
                json={"message": "Inspect Dockerfile, propose non-root fix, and execute pending action", "history": [{"role": "user", "text": "Hi"}], "repo_path": ".", "use_ai": True},
            )
            assert react_res.status_code == 200
            assert "read_repo_file" in react_res.text
            assert "propose_file_patch" in react_res.text
            assert "list_queued_actions" in react_res.text
            assert "execute_queued_action" in react_res.text
            assert '"action_type": "file_patch"' in react_res.text
            assert "USER appuser" in react_res.text
            assert '"ai_provider": "gemini/gemini-2.5-flash"' in react_res.text
        finally:
            set_gemini_config(clear_key=True, model="gemini-2.5-flash")

        # Security boundary check: never allow reading .env via tool or invalid repo_path
        from app.agent import _resolve_repo_root, _safe_repo_path
        with pytest.raises(ValueError):
            _safe_repo_path(".env")
        with pytest.raises(ValueError):
            _resolve_repo_root("/nonexistent_repo_path_xyz")

        if len(actions) > 1:
            stream_exec = client.post(f"/api/v1/agent/actions/{actions[1]['id']}/run/stream")
            assert stream_exec.status_code == 200
            assert '"type": "action_updated"' in stream_exec.text
            assert '"status": "executed"' in stream_exec.text
        if len(actions) > 2:
            dis_res = client.post(f"/api/v1/agent/actions/{actions[2]['id']}/dismiss").json()
            assert dis_res["status"] == "dismissed"
    app.dependency_overrides.clear()
