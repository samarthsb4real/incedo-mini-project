from __future__ import annotations

from pathlib import Path
from app.analytics_calls import compute_call_analytics
from app.analytics_network import compute_network_analytics
from app.ingestion import ingest_cdr_bytes, ingest_network_bytes

ROOT = Path(__file__).resolve().parents[2]


def _seed(db_session):
    ingest_cdr_bytes(db_session, (ROOT / "data" / "samples" / "cdr_sample.csv").read_bytes(), "cdr.csv")
    ingest_network_bytes(
        db_session, (ROOT / "data" / "samples" / "network_counters_sample.csv").read_bytes(), "net.csv"
    )


def test_call_analytics_detects_all_injected_incidents(db_session):
    _seed(db_session)
    res = compute_call_analytics(db_session)
    assert res["empty"] is False
    assert res["kpis"]["total_calls"] == 3600
    assert res["c_engine"]["available"] is True

    burst_towers = {b["cell_tower_id"] for b in res["burst_anomalies"]}
    assert "TOWER-MUM-04" in burst_towers
    assert "TOWER-DEL-02" in burst_towers
    assert "TOWER-BLR-07" in burst_towers
    assert len(res["error_correlations"]) >= 3
    assert "avg_latency" in res["metric_cdr_correlations"]


def test_network_analytics_detects_congestion_and_ml_anomalies(db_session):
    _seed(db_session)
    res = compute_network_analytics(db_session)
    assert res["empty"] is False
    assert res["kpis"]["total_samples"] == 3456

    cong_towers = {c["cell_tower_id"] for c in res["congestion_events"]}
    assert "TOWER-MUM-04" in cong_towers

    ml_towers = {m["cell_tower_id"] for m in res["ml_anomalies"]}
    assert {"TOWER-MUM-04", "TOWER-DEL-02", "TOWER-BLR-07"}.issubset(ml_towers)
    assert len(res["threshold_violations"]) >= 5
    assert "latency" in res["correlation_matrix"]


def test_full_api_workflows_and_report_downloads(client):
    seed_resp = client.post("/api/v1/ingest/load-samples")
    assert seed_resp.status_code == 200
    assert seed_resp.json()["cdr_ingestion"]["ingested_rows"] == 3600

    overview = client.get("/api/v1/overview")
    assert overview.status_code == 200
    assert overview.json()["counts"]["cdr_records"] == 3600
    assert overview.json()["counts"]["network_records"] == 3456

    rca_resp = client.post("/api/v1/calls/investigate", json={"use_ollama": False})
    assert rca_resp.status_code == 200
    rca_data = rca_resp.json()
    assert rca_data["report_id"] >= 1
    assert len(rca_data["rca"]["probable_root_causes"]) >= 1

    net_resp = client.post("/api/v1/network/report", json={"use_ollama": False})
    assert net_resp.status_code == 200
    net_data = net_resp.json()
    assert net_data["report"]["health_assessment"]["score"] < 100

    reports_list = client.get("/api/v1/reports")
    assert reports_list.status_code == 200
    assert len(reports_list.json()) == 2

    rid = rca_data["report_id"]
    for fmt in ("md", "html", "json"):
        dl = client.get(f"/api/v1/reports/{rid}/download?format={fmt}")
        assert dl.status_code == 200
        assert len(dl.text) > 50

    ext_resp = client.get("/api/v1/extensions")
    assert ext_resp.status_code == 200
    assert ext_resp.json()["extensions"][0]["name"] == "devsecops-autonomous-agent"
