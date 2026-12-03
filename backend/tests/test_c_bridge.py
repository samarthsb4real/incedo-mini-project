from __future__ import annotations

from pathlib import Path
from app.c_bridge import CCallLogBridge

ROOT = Path(__file__).resolve().parents[2]


def test_c_library_analyzes_sample_csv():
    bridge = CCallLogBridge()
    assert bridge.available is True
    res = bridge.analyze_csv(ROOT / "data" / "samples" / "cdr_sample.csv")
    assert res["available"] is True
    assert "error" not in res
    assert res["summary"]["total_calls"] == 3600
    assert len(res["summary"]["towers"]) == 12
    assert res["c_rca"]["finding_count"] >= 1
    assert res["elapsed_ms"] < 200.0


def test_c_library_analyzes_in_memory_records():
    bridge = CCallLogBridge()
    rows = []
    for t in ["TOWER-1", "TOWER-2", "TOWER-3", "TOWER-4"]:
        for i in range(15):
            rows.append(
                {
                    "call_id": f"{t}-{i}",
                    "timestamp": "2026-12-02T10:00:00Z",
                    "source": "+9111",
                    "destination": "+9122",
                    "cell_tower_id": t,
                    "call_duration": 100.0,
                    "call_status": "COMPLETED",
                    "failure_code": "NONE",
                }
            )
    for i in range(15):
        rows.append(
            {
                "call_id": f"BAD-{i}",
                "timestamp": "2026-12-02T10:05:00Z",
                "source": "+9111",
                "destination": "+9122",
                "cell_tower_id": "TOWER-BAD",
                "call_duration": 10.0,
                "call_status": "DROPPED" if i < 10 else "COMPLETED",
                "failure_code": "ERR_RTP_TIMEOUT" if i < 10 else "NONE",
            }
        )
    res = bridge.analyze_records(rows)
    assert res["summary"]["total_calls"] == 75
    assert res["c_rca"]["findings"][0]["cell_tower_id"] == "TOWER-BAD"
    assert res["c_rca"]["findings"][0]["primary_failure_code"] == "ERR_RTP_TIMEOUT"
