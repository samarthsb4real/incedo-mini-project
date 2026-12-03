from __future__ import annotations

import json
from pathlib import Path

import httpx
from app import ai_orchestrator
from app.ingestion import ingest_cdr_bytes, ingest_network_bytes

ROOT = Path(__file__).resolve().parents[2]


def test_ollama_model_preference_and_json_parsing(monkeypatch, db_session):
    ingest_cdr_bytes(db_session, (ROOT / "data" / "samples" / "cdr_sample.csv").read_bytes(), "cdr.csv")
    ingest_network_bytes(
        db_session, (ROOT / "data" / "samples" / "network_counters_sample.csv").read_bytes(), "net.csv"
    )

    class FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    def fake_get(url, timeout=1.5):
        assert url.endswith("/api/tags")
        return FakeResp(200, {"models": [{"name": "llama3.2:latest"}, {"name": "qwen2.5:7b"}]})

    def fake_post(url, json=None, timeout=20.0):
        assert url.endswith("/api/generate")
        assert json["model"] == "qwen2.5:7b"
        return FakeResp(
            200,
            {
                "response": '{"executive_summary":"Backhaul congestion on TOWER-MUM-04.",'
                '"probable_root_causes":["Backhaul link saturation on TOWER-MUM-04"],'
                '"supporting_evidence":["TOWER-MUM-04 packet_loss > 6%"],'
                '"affected_components":["TOWER-MUM-04","S1-U Backhaul"],'
                '"recommended_actions":["Reroute backhaul traffic"]}'
            },
        )

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)

    res = ai_orchestrator.run_call_rca_workflow(db_session, use_ollama=True)
    assert res["ai_provider"] == "ollama"
    assert res["ai_model"] == "qwen2.5:7b"
    assert "TOWER-MUM-04" in res["rca_output"]["executive_summary"]
    assert len(res["rca_output"]["recommended_actions"]) == 1
