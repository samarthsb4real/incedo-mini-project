from __future__ import annotations

import os
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.ai import run_call_rca, run_network_report  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.engine import analyze_cdr_csv_with_c, get_network_analytics, ingest_network_csv, register_cdr_file  # noqa: E402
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
    assert len(res["findings"]) >= 1
    assert res["c_elapsed_ms"] < 300.0


def test_network_ingestion_and_anomaly_detection(db):
    net_bytes = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_bytes()
    res = ingest_network_csv(db, net_bytes)
    assert res["ingested_rows"] == 150332

    analytics = get_network_analytics(db)
    assert analytics["kpis"]["node_count"] == 14
    assert len(analytics["anomalies"]) >= 10
    assert len(analytics["kpi_families"]) == 4
    assert len(analytics["sessions_health"]) == 10
    assert len(analytics["co_incidents"]) >= 1


def test_end_to_end_api_and_ollama_mock(db, monkeypatch):
    register_cdr_file(db, ROOT / "data" / "public" / "voip_cdr_public.csv")
    net_lines = (ROOT / "data" / "public" / "network_operator_kpis.csv").read_text().splitlines()[:3001]
    ingest_network_csv(db, "\n".join(net_lines).encode())

    # Deterministic fallback workflows
    rep1 = run_call_rca(db, use_ollama=False)
    rep2 = run_network_report(db, use_ollama=False)
    assert rep1.module == "call_rca"
    assert rep2.module == "network_report"

    # Mocked Ollama path
    class FakeResp:
        def __init__(self, payload):
            self.status_code = 200
            self._p = payload
        def json(self):
            return self._p

    monkeypatch.setattr(httpx, "get", lambda *a, **kw: FakeResp({"models": [{"name": "qwen2.5:7b"}]}))
    monkeypatch.setattr(
        httpx,
        "post",
        lambda *a, **kw: FakeResp({"response": '{"summary":"Lon-Site SIP 404 surge.","causes":["Route miss"],"actions":["Fix trunk"]}'}),
    )
    rep_ai = run_call_rca(db, use_ollama=True)
    assert rep_ai.ai_provider == "ollama/qwen2.5:7b"

    # FastAPI endpoints + static UI
    app.dependency_overrides[get_db] = lambda: db
    os.environ["AUTO_LOAD_PUBLIC"] = "false"
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        assert client.get("/api/v1/status").json()["cdr_rows"] == 5000
        calls_json = client.get("/api/v1/calls").json()
        assert calls_json["triage"]["routing_signaling_errors"] > 0
        assert calls_json["eda_diff"]["disposition_conflicts_resolved"] > 1000
        assert calls_json["eda_diff"]["clean_mos_mean"] > calls_json["eda_diff"]["raw_mos_with_zeros"]
        assert len(calls_json["ml_outliers"]) >= 1
        assert len(calls_json["routes"]) >= 1
        assert len(calls_json["worst_calls"]) == 10
        win_json = client.get("/api/v1/network/window?node_id=r1&start_step=10&end_step=20").json()
        assert len(win_json["points"]) > 0
        assert len(client.get("/api/v1/reports").json()) == 3
        assert client.get(f"/api/v1/reports/{rep1.id}/download?format=md").status_code == 200
    app.dependency_overrides.clear()
