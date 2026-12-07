from __future__ import annotations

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

from app.ai import run_call_rca, run_network_report, set_gemini_config  # noqa: E402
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

    # Deterministic fallback workflows
    rep1 = run_call_rca(db, use_ai=False)
    rep2 = run_network_report(db, use_ai=False)
    assert rep1.module == "call_rca"
    assert rep1.ai_provider == "deterministic-fallback"
    assert rep2.module == "network_report"

    # Mocked Google Gemini Free Tier REST path
    class FakeResp:
        def __init__(self, payload):
            self.status_code = 200
            self._p = payload

        def json(self):
            return self._p

    def fake_post(url, **kw):
        assert "generativelanguage.googleapis.com" in url
        assert kw["headers"]["x-goog-api-key"] == "AIzaFakeTestKey1234567890"
        return FakeResp({
            "candidates": [{
                "content": {
                    "parts": [{"text": '{"summary":"Lon-Site SIP 404 surge.","causes":["Route miss"],"actions":["Fix trunk"]}'}]
                }
            }]
        })

    monkeypatch.setattr(httpx, "post", fake_post)
    set_gemini_config(api_key="AIzaFakeTestKey1234567890", model="gemini-2.5-flash")
    try:
        rep_ai = run_call_rca(db, use_ai=True)
        assert rep_ai.ai_provider == "gemini/gemini-2.5-flash"
        assert "Lon-Site" in rep_ai.summary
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

        # Runtime Gemini key update in memory (never written to disk)
        cfg_res = client.post("/api/v1/settings/gemini", json={"api_key": "AIzaFakeRuntimeKey9999999", "model": "gemini-2.5-flash-lite"}).json()
        assert cfg_res["configured"] is True
        assert cfg_res["model"] == "gemini-2.5-flash-lite"
        clear_res = client.post("/api/v1/settings/gemini", json={"clear_key": True, "model": "gemini-2.5-flash"}).json()
        assert clear_res["configured"] is False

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

        ask_json = client.post("/api/v1/ask", json={"question": "Why are calls failing at Lon-Site?", "use_ai": False}).json()
        assert "Lon-Site" in ask_json["answer"]

        digest_json = client.post("/api/v1/reports/digest", json={"use_ai": False}).json()
        assert digest_json["id"] >= 1
        assert len(client.get("/api/v1/reports").json()) == 4
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=md").status_code == 200
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=html").status_code == 200

        # Autonomous DevSecOps AI Agent endpoints
        scan_json = client.post("/api/v1/agent/scan", json={"use_ai": False}).json()
        assert scan_json["posture_score"] >= 0
        assert len(scan_json["checks"]) >= 2
        actions = client.get("/api/v1/agent/actions").json()["actions"]
        assert len(actions) >= 1
        first_id = actions[0]["id"]
        run_res = client.post(f"/api/v1/agent/actions/{first_id}/run").json()
        assert run_res["status"] == "executed"
        assert "Approved by operator" in run_res["output_log"]
        if len(actions) > 1:
            dis_res = client.post(f"/api/v1/agent/actions/{actions[1]['id']}/dismiss").json()
            assert dis_res["status"] == "dismissed"
    app.dependency_overrides.clear()
