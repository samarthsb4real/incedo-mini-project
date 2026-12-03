from __future__ import annotations

from datetime import timezone
from typing import Any

import numpy as np
import polars as pl
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.orm import Session

from .c_bridge import c_bridge
from .db import CallDetailRecord, NetworkCounterRecord


def _load_cdr_rows(db: Session, cell_tower_id: str | None = None) -> list[dict[str, Any]]:
    stmt = select(CallDetailRecord)
    if cell_tower_id:
        stmt = stmt.where(CallDetailRecord.cell_tower_id == cell_tower_id.upper())
    records = db.scalars(stmt).all()
    return [
        {
            "call_id": r.call_id,
            "timestamp": r.timestamp.replace(tzinfo=timezone.utc) if r.timestamp.tzinfo is None else r.timestamp,
            "source": r.source,
            "destination": r.destination,
            "cell_tower_id": r.cell_tower_id,
            "call_duration": float(r.call_duration),
            "call_status": r.call_status,
            "failure_code": r.failure_code,
        }
        for r in records
    ]


def _load_network_df(db: Session, cell_tower_id: str | None = None) -> pl.DataFrame:
    stmt = select(NetworkCounterRecord)
    if cell_tower_id:
        stmt = stmt.where(NetworkCounterRecord.cell_tower_id == cell_tower_id.upper())
    rows = db.scalars(stmt).all()
    if not rows:
        return pl.DataFrame()
    return pl.DataFrame(
        [
            {
                "timestamp": r.timestamp.replace(tzinfo=timezone.utc) if r.timestamp.tzinfo is None else r.timestamp,
                "cell_tower_id": r.cell_tower_id,
                "cpu_utilization": float(r.cpu_utilization),
                "memory_utilization": float(r.memory_utilization),
                "network_throughput": float(r.network_throughput),
                "latency": float(r.latency),
                "packet_loss": float(r.packet_loss),
                "call_drop_rate": float(r.call_drop_rate),
                "network_availability": float(r.network_availability),
            }
            for r in rows
        ]
    )


def compute_call_analytics(db: Session, cell_tower_id: str | None = None) -> dict[str, Any]:
    rows = _load_cdr_rows(db, cell_tower_id)
    if not rows:
        return {
            "empty": True,
            "kpis": {
                "total_calls": 0,
                "completed_calls": 0,
                "dropped_calls": 0,
                "failed_calls": 0,
                "busy_calls": 0,
                "no_answer_calls": 0,
                "success_rate": 0.0,
                "drop_rate": 0.0,
                "failure_rate": 0.0,
                "avg_duration": 0.0,
            },
            "c_engine": {"available": c_bridge.available},
            "tower_breakdown": [],
            "failure_distribution": [],
            "hourly_trends": [],
            "burst_anomalies": [],
            "error_correlations": [],
        }

    # 1. Native C library analysis for speed & core KPIs
    c_result = c_bridge.analyze_records(rows)

    # 2. Polars vectorized analytics & time-windowed burst detection
    df = pl.DataFrame(rows).with_columns(
        pl.col("timestamp").dt.truncate("1h").alias("hour_bucket"),
        pl.col("call_status").is_in(["DROPPED", "FAILED"]).alias("is_problem"),
    )

    total = df.height
    completed = df.filter(pl.col("call_status") == "COMPLETED").height
    dropped = df.filter(pl.col("call_status") == "DROPPED").height
    failed = df.filter(pl.col("call_status") == "FAILED").height
    busy = df.filter(pl.col("call_status") == "BUSY").height
    no_answer = df.filter(pl.col("call_status") == "NO_ANSWER").height
    established = completed + dropped
    avg_dur = (
        df.filter(pl.col("call_status").is_in(["COMPLETED", "DROPPED"]))["call_duration"].mean() or 0.0
    )

    kpis = {
        "total_calls": total,
        "completed_calls": completed,
        "dropped_calls": dropped,
        "failed_calls": failed,
        "busy_calls": busy,
        "no_answer_calls": no_answer,
        "success_rate": round((completed / total) * 100.0, 2) if total else 0.0,
        "drop_rate": round((dropped / established) * 100.0, 2) if established else 0.0,
        "failure_rate": round((failed / total) * 100.0, 2) if total else 0.0,
        "avg_duration": round(float(avg_dur), 2),
    }

    # Tower-wise breakdown
    tower_df = (
        df.group_by("cell_tower_id")
        .agg(
            pl.len().alias("total_calls"),
            (pl.col("call_status") == "COMPLETED").sum().alias("completed_calls"),
            (pl.col("call_status") == "DROPPED").sum().alias("dropped_calls"),
            (pl.col("call_status") == "FAILED").sum().alias("failed_calls"),
            pl.col("is_problem").sum().alias("problem_calls"),
            pl.col("call_duration").mean().alias("avg_duration"),
        )
        .with_columns(
            ((pl.col("completed_calls") / pl.col("total_calls")) * 100.0).round(2).alias("success_rate"),
            ((pl.col("problem_calls") / pl.col("total_calls")) * 100.0).round(2).alias("problem_rate"),
            ((pl.col("dropped_calls") / pl.col("total_calls")) * 100.0).round(2).alias("drop_rate"),
            ((pl.col("failed_calls") / pl.col("total_calls")) * 100.0).round(2).alias("failure_rate"),
            pl.col("avg_duration").round(2),
        )
        .sort("problem_rate", descending=True)
    )

    # Failure code distribution
    fail_rows = df.filter(pl.col("is_problem"))
    total_probs = max(fail_rows.height, 1)
    fail_dist_df = (
        fail_rows.group_by("failure_code")
        .agg(pl.len().alias("count"))
        .with_columns(((pl.col("count") / total_probs) * 100.0).round(2).alias("pct_of_failures"))
        .sort("count", descending=True)
    )

    # Hourly trends across fleet
    hourly_df = (
        df.group_by("hour_bucket")
        .agg(
            pl.len().alias("total_calls"),
            (pl.col("call_status") == "COMPLETED").sum().alias("completed_calls"),
            (pl.col("call_status") == "DROPPED").sum().alias("dropped_calls"),
            (pl.col("call_status") == "FAILED").sum().alias("failed_calls"),
            pl.col("is_problem").sum().alias("problem_calls"),
        )
        .with_columns(((pl.col("problem_calls") / pl.col("total_calls")) * 100.0).round(2).alias("problem_rate"))
        .sort("hour_bucket")
    )
    hourly_trends = [
        {
            "hour": r["hour_bucket"].strftime("%Y-%m-%dT%H:%M:%SZ"),
            "total_calls": int(r["total_calls"]),
            "completed_calls": int(r["completed_calls"]),
            "dropped_calls": int(r["dropped_calls"]),
            "failed_calls": int(r["failed_calls"]),
            "problem_calls": int(r["problem_calls"]),
            "problem_rate": float(r["problem_rate"]),
        }
        for r in hourly_df.to_dicts()
    ]

    # Time-windowed (tower x hour) burst anomaly detection + IsolationForest
    th_df = (
        df.group_by(["cell_tower_id", "hour_bucket"])
        .agg(
            pl.len().alias("calls"),
            (pl.col("call_status") == "DROPPED").sum().alias("dropped"),
            (pl.col("call_status") == "FAILED").sum().alias("failed"),
            pl.col("is_problem").sum().alias("problems"),
        )
        .filter(pl.col("calls") >= 5)
        .with_columns(((pl.col("problems") / pl.col("calls")) * 100.0).alias("problem_rate"))
    )

    # Top failure code per (tower, hour)
    top_codes_df = (
        df.filter(pl.col("is_problem"))
        .group_by(["cell_tower_id", "hour_bucket", "failure_code"])
        .agg(pl.len().alias("code_cnt"))
        .sort("code_cnt", descending=True)
        .unique(subset=["cell_tower_id", "hour_bucket"], keep="first")
    )
    th_joined = th_df.join(top_codes_df, on=["cell_tower_id", "hour_bucket"], how="left")

    burst_anomalies: list[dict[str, Any]] = []
    if th_joined.height >= 8:
        probs_arr = th_joined["problem_rate"].to_numpy()
        mean_p = float(np.mean(probs_arr))
        std_p = float(np.std(probs_arr)) or 1.0

        feats = th_joined.select(["calls", "dropped", "failed", "problem_rate"]).to_numpy()
        iso = IsolationForest(contamination=0.08, random_state=42)
        iso_preds = iso.fit_predict(feats)

        for idx, row in enumerate(th_joined.to_dicts()):
            pr = float(row["problem_rate"])
            probs_cnt = int(row["problems"])
            z = (pr - mean_p) / std_p
            if probs_cnt >= 4 and ((pr >= 22.0 and z >= 1.65) or (iso_preds[idx] == -1 and pr >= 22.0)):
                burst_anomalies.append(
                    {
                        "cell_tower_id": row["cell_tower_id"],
                        "hour": row["hour_bucket"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "calls": int(row["calls"]),
                        "dropped": int(row["dropped"]),
                        "failed": int(row["failed"]),
                        "problem_rate": round(pr, 2),
                        "z_score": round(z, 2),
                        "top_failure_code": row.get("failure_code") or "ERR_UNSPECIFIED",
                        "severity": "CRITICAL" if (pr >= 40.0 or z >= 3.0) else "HIGH",
                    }
                )
        burst_anomalies.sort(key=lambda x: x["problem_rate"], reverse=True)

    # Cross-dataset error correlation (CDR tower-hour vs Network Counters tower-hour)
    net_df = _load_network_df(db, cell_tower_id)
    error_correlations: list[dict[str, Any]] = []
    metric_cdr_correlations: dict[str, float] = {}

    if not net_df.is_empty() and th_joined.height > 0:
        net_hourly = (
            net_df.with_columns(pl.col("timestamp").dt.truncate("1h").alias("hour_bucket"))
            .group_by(["cell_tower_id", "hour_bucket"])
            .agg(
                pl.col("cpu_utilization").mean().round(2).alias("avg_cpu"),
                pl.col("memory_utilization").mean().round(2).alias("avg_memory"),
                pl.col("network_throughput").mean().round(2).alias("avg_throughput"),
                pl.col("latency").mean().round(2).alias("avg_latency"),
                pl.col("packet_loss").mean().round(3).alias("avg_packet_loss"),
                pl.col("network_availability").mean().round(2).alias("avg_availability"),
            )
        )
        joined = th_joined.join(net_hourly, on=["cell_tower_id", "hour_bucket"], how="inner")
        if joined.height >= 5:
            p_vec = joined["problem_rate"].to_numpy()
            for col_name in [
                "avg_cpu",
                "avg_memory",
                "avg_throughput",
                "avg_latency",
                "avg_packet_loss",
                "avg_availability",
            ]:
                m_vec = joined[col_name].to_numpy()
                if np.std(m_vec) > 1e-6 and np.std(p_vec) > 1e-6:
                    corr = float(np.corrcoef(p_vec, m_vec)[0, 1])
                    metric_cdr_correlations[col_name] = round(corr, 3)

            # Attach co-temporal network telemetry to each burst anomaly
            joined_map = {
                (r["cell_tower_id"], r["hour_bucket"].strftime("%Y-%m-%dT%H:%M:%SZ")): r
                for r in joined.to_dicts()
            }
            for b in burst_anomalies:
                match = joined_map.get((b["cell_tower_id"], b["hour"]))
                if match:
                    error_correlations.append(
                        {
                            "cell_tower_id": b["cell_tower_id"],
                            "hour": b["hour"],
                            "cdr_problem_rate": b["problem_rate"],
                            "top_failure_code": b["top_failure_code"],
                            "avg_cpu": float(match["avg_cpu"]),
                            "avg_memory": float(match["avg_memory"]),
                            "avg_throughput": float(match["avg_throughput"]),
                            "avg_latency": float(match["avg_latency"]),
                            "avg_packet_loss": float(match["avg_packet_loss"]),
                            "avg_availability": float(match["avg_availability"]),
                        }
                    )

    return {
        "empty": False,
        "kpis": kpis,
        "c_engine": {
            "available": c_result.get("available", False),
            "elapsed_ms": c_result.get("elapsed_ms"),
            "anomalous_towers": c_result.get("c_rca", {}).get("findings", []),
        },
        "tower_breakdown": tower_df.to_dicts(),
        "failure_distribution": fail_dist_df.to_dicts(),
        "hourly_trends": hourly_trends,
        "burst_anomalies": burst_anomalies[:30],
        "error_correlations": error_correlations[:20],
        "metric_cdr_correlations": metric_cdr_correlations,
    }
