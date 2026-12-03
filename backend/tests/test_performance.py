from __future__ import annotations

import time
import tracemalloc
from app.c_bridge import CCallLogBridge


def test_c_engine_scalability_25k_records():
    """Phase 6 check: measure C library speed and Python memory overhead on 25,000 CDRs."""
    bridge = CCallLogBridge()
    assert bridge.available is True

    rows = []
    for i in range(25000):
        tower = f"TOWER-{i % 20:02d}"
        is_bad = tower == "TOWER-03" and (i % 3 != 0)
        rows.append(
            {
                "call_id": f"PERF-{i:06d}",
                "timestamp": f"2026-12-02T{(i // 1100) % 24:02d}:15:00Z",
                "source": "+919800000001",
                "destination": "+919700000002",
                "cell_tower_id": tower,
                "call_duration": 18.0 if is_bad else 140.0,
                "call_status": "DROPPED" if is_bad else "COMPLETED",
                "failure_code": "ERR_RTP_TIMEOUT" if is_bad else "NONE",
            }
        )

    tracemalloc.start()
    t0 = time.perf_counter()
    res = bridge.analyze_records(rows)
    elapsed_s = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert res["summary"]["total_calls"] == 25000
    assert res["c_rca"]["findings"][0]["cell_tower_id"] == "TOWER-03"
    assert elapsed_s < 2.0
    assert peak_bytes < 50 * 1024 * 1024
