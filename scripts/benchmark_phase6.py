#!/usr/bin/env python3
"""Phase 6 Testing & Optimization benchmark for TelecomOps AI.

Evaluates:
  - C99 & Polars processing speed across 1k, 10k, 25k, 50k CDR rows
  - Peak Python memory consumption via tracemalloc
  - Anomaly detection precision/recall against known injected incident windows
  - Root cause analysis reliability & latency (deterministic + optional Ollama)
"""

from __future__ import annotations

import json
import random
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(ROOT / "data"))

from app.ai_orchestrator import _resolve_ollama_model, run_call_rca_workflow, run_network_report_workflow  # noqa: E402
from app.analytics_calls import compute_call_analytics  # noqa: E402
from app.analytics_network import compute_network_analytics  # noqa: E402
from app.c_bridge import CCallLogBridge  # noqa: E402
from app.db import Base  # noqa: E402
from app.ingestion import ingest_cdr_bytes, ingest_network_bytes  # noqa: E402
from generate_datasets import generate_cdrs  # noqa: E402


def bench_scalability() -> list[dict]:
    bridge = CCallLogBridge()
    results = []
    for n in (1000, 10000, 25000, 50000):
        rng = random.Random(100 + n)
        rows = generate_cdrs(rng, total_calls=n)
        tracemalloc.start()
        t0 = time.perf_counter()
        c_res = bridge.analyze_records(rows)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        results.append(
            {
                "cdr_rows": n,
                "c_engine_total_ms": round(elapsed_ms, 2),
                "c_internal_ms": c_res.get("elapsed_ms"),
                "peak_python_mb": round(peak_bytes / (1024 * 1024), 2),
            }
        )
    return results


def bench_accuracy_and_ai() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        engine = create_engine(f"sqlite:///{tmp}/bench.db", connect_args={"check_same_thread": False})
        Session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
        Base.metadata.create_all(bind=engine)
        with Session() as db:
            t0 = time.perf_counter()
            ingest_cdr_bytes(db, (ROOT / "data" / "samples" / "cdr_sample.csv").read_bytes(), "cdr.csv")
            ingest_network_bytes(
                db, (ROOT / "data" / "samples" / "network_counters_sample.csv").read_bytes(), "net.csv"
            )
            ingest_ms = (time.perf_counter() - t0) * 1000.0

            t1 = time.perf_counter()
            call_res = compute_call_analytics(db)
            call_ms = (time.perf_counter() - t1) * 1000.0

            t2 = time.perf_counter()
            net_res = compute_network_analytics(db)
            net_ms = (time.perf_counter() - t2) * 1000.0

            expected_towers = {"TOWER-MUM-04", "TOWER-DEL-02", "TOWER-BLR-07"}
            detected_call_towers = {b["cell_tower_id"] for b in call_res["burst_anomalies"]}
            detected_ml_towers = {m["cell_tower_id"] for m in net_res["ml_anomalies"]}

            tp_call = len(expected_towers & detected_call_towers)
            recall_call = tp_call / len(expected_towers)
            precision_call = tp_call / max(len(detected_call_towers), 1)

            tp_net = len(expected_towers & detected_ml_towers)
            recall_net = tp_net / len(expected_towers)
            precision_net = tp_net / max(len(detected_ml_towers), 1)

            ollama_ok, ollama_model = _resolve_ollama_model()
            t3 = time.perf_counter()
            rca = run_call_rca_workflow(db, use_ollama=ollama_ok)
            rca_ms = (time.perf_counter() - t3) * 1000.0

            t4 = time.perf_counter()
            net_rep = run_network_report_workflow(db, use_ollama=ollama_ok)
            net_rep_ms = (time.perf_counter() - t4) * 1000.0

            return {
                "ingestion_sample_ms": round(ingest_ms, 2),
                "call_analytics_ms": round(call_ms, 2),
                "network_analytics_ms": round(net_ms, 2),
                "call_anomaly_recall": round(recall_call, 3),
                "call_anomaly_precision": round(precision_call, 3),
                "network_ml_recall": round(recall_net, 3),
                "network_ml_precision": round(precision_net, 3),
                "ollama_reachable": ollama_ok,
                "ollama_model": ollama_model,
                "rca_workflow_ms": round(rca_ms, 2),
                "rca_provider": rca["ai_provider"],
                "network_report_ms": round(net_rep_ms, 2),
                "network_report_provider": net_rep["ai_provider"],
            }


if __name__ == "__main__":
    report = {
        "scalability": bench_scalability(),
        "accuracy_and_ai": bench_accuracy_and_ai(),
    }
    print(json.dumps(report, indent=2))
