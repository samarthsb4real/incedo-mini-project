from __future__ import annotations

import json
from pathlib import Path
from app.ingestion import ingest_cdr_bytes, ingest_network_bytes

ROOT = Path(__file__).resolve().parents[2]


def test_ingest_cdr_csv_and_deduplication(db_session):
    csv_bytes = (ROOT / "data" / "samples" / "cdr_sample.csv").read_bytes()
    res1 = ingest_cdr_bytes(db_session, csv_bytes, "cdr_sample.csv")
    assert res1.ingested_rows == 3600
    assert res1.source_format == "csv"

    # Re-ingesting same CSV skips duplicates cleanly
    res2 = ingest_cdr_bytes(db_session, csv_bytes, "cdr_sample.csv")
    assert res2.ingested_rows == 0
    assert res2.skipped_duplicates == 3600


def test_ingest_cdr_json_and_normalization(db_session):
    payload = [
        {
            "call_id": "  CDR-J-1 ",
            "timestamp": "2026-12-02T11:00:00Z",
            "source": "+919800000001",
            "destination": "+919800000002",
            "cell_tower_id": " tower-hyd-01 ",
            "call_duration": -5,
            "call_status": "answered",
            "failure_code": "SOMETHING",
        },
        {
            "call_id": "",
            "timestamp": "2026-12-02T11:05:00Z",
            "source": "+919800000001",
            "destination": "+919800000002",
            "cell_tower_id": "TOWER-HYD-01",
            "call_duration": 0,
            "call_status": "FAILED",
            "failure_code": "SIP_503",
        },
    ]
    res = ingest_cdr_bytes(db_session, json.dumps(payload).encode("utf-8"), "sample.json")
    assert res.ingested_rows == 1
    assert res.rejected_rows == 1


def test_ingest_network_csv_and_json(db_session):
    csv_bytes = (ROOT / "data" / "samples" / "network_counters_sample.csv").read_bytes()
    res = ingest_network_bytes(db_session, csv_bytes, "network_counters_sample.csv")
    assert res.ingested_rows == 3456
    assert res.rejected_rows == 0

    json_bytes = (ROOT / "data" / "samples" / "network_counters_sample.json").read_bytes()
    res_dup = ingest_network_bytes(db_session, json_bytes, "network_counters_sample.json")
    assert res_dup.ingested_rows == 0
    assert res_dup.skipped_duplicates == 500
