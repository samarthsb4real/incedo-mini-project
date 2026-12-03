from __future__ import annotations

from datetime import timezone
from typing import Any

import numpy as np
import pandas as pd
import polars as pl
from sklearn.ensemble import IsolationForest
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import NetworkCounterRecord

THRESHOLDS = {
    "cpu_utilization": {"warn": 80.0, "crit": 92.0, "op": "gt", "unit": "%"},
    "memory_utilization": {"warn": 82.0, "crit": 92.0, "op": "gt", "unit": "%"},
    "latency": {"warn": 45.0, "crit": 85.0, "op": "gt", "unit": "ms"},
    "packet_loss": {"warn": 1.5, "crit": 4.0, "op": "gt", "unit": "%"},
    "call_drop_rate": {"warn": 2.5, "crit": 6.0, "op": "gt", "unit": "%"},
    "network_availability": {"warn": 99.0, "crit": 96.5, "op": "lt", "unit": "%"},
    "network_throughput": {"warn": 80.0, "crit": 35.0, "op": "lt", "unit": "Mbps"},
}

COUNTER_COLS = [
    "cpu_utilization",
    "memory_utilization",
    "network_throughput",
    "latency",
    "packet_loss",
    "call_drop_rate",
    "network_availability",
]


def compute_network_analytics(db: Session, cell_tower_id: str | None = None) -> dict[str, Any]:
    stmt = select(NetworkCounterRecord)
    if cell_tower_id:
        stmt = stmt.where(NetworkCounterRecord.cell_tower_id == cell_tower_id.upper())
    records = db.scalars(stmt).all()

    if not records:
        return {
            "empty": True,
            "kpis": {},
            "hourly_trends": [],
            "tower_summary": [],
            "threshold_violations": [],
            "fluctuations": [],
            "congestion_events": [],
            "ml_anomalies": [],
            "correlation_matrix": {},
        }

    raw_rows = [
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
        for r in records
    ]

    df = pl.DataFrame(raw_rows).sort(["cell_tower_id", "timestamp"])

    kpis = {
        "total_samples": df.height,
        "tower_count": df["cell_tower_id"].n_unique(),
        "avg_cpu": round(float(df["cpu_utilization"].mean() or 0.0), 2),
        "avg_memory": round(float(df["memory_utilization"].mean() or 0.0), 2),
        "avg_throughput": round(float(df["network_throughput"].mean() or 0.0), 2),
        "avg_latency": round(float(df["latency"].mean() or 0.0), 2),
        "avg_packet_loss": round(float(df["packet_loss"].mean() or 0.0), 3),
        "avg_call_drop_rate": round(float(df["call_drop_rate"].mean() or 0.0), 3),
        "avg_availability": round(float(df["network_availability"].mean() or 0.0), 3),
        "p95_latency": round(float(df["latency"].quantile(0.95) or 0.0), 2),
    }

    # Hourly fleet performance trends
    hourly_df = (
        df.with_columns(pl.col("timestamp").dt.truncate("1h").alias("hour"))
        .group_by("hour")
        .agg(
            pl.col("cpu_utilization").mean().round(2).alias("cpu_utilization"),
            pl.col("memory_utilization").mean().round(2).alias("memory_utilization"),
            pl.col("network_throughput").mean().round(2).alias("network_throughput"),
            pl.col("latency").mean().round(2).alias("latency"),
            pl.col("packet_loss").mean().round(3).alias("packet_loss"),
            pl.col("call_drop_rate").mean().round(3).alias("call_drop_rate"),
            pl.col("network_availability").mean().round(3).alias("network_availability"),
        )
        .sort("hour")
    )
    hourly_trends = [
        {**{k: v for k, v in r.items() if k != "hour"}, "hour": r["hour"].strftime("%Y-%m-%dT%H:%M:%SZ")}
        for r in hourly_df.to_dicts()
    ]

    # Per-tower health summary
    tower_df = (
        df.group_by("cell_tower_id")
        .agg(
            pl.len().alias("samples"),
            pl.col("cpu_utilization").mean().round(2).alias("avg_cpu"),
            pl.col("cpu_utilization").max().round(2).alias("max_cpu"),
            pl.col("memory_utilization").mean().round(2).alias("avg_memory"),
            pl.col("memory_utilization").max().round(2).alias("max_memory"),
            pl.col("network_throughput").mean().round(2).alias("avg_throughput"),
            pl.col("latency").mean().round(2).alias("avg_latency"),
            pl.col("latency").max().round(2).alias("max_latency"),
            pl.col("packet_loss").mean().round(3).alias("avg_packet_loss"),
            pl.col("call_drop_rate").mean().round(3).alias("avg_call_drop_rate"),
            pl.col("network_availability").mean().round(3).alias("avg_availability"),
        )
        .sort("avg_call_drop_rate", descending=True)
    )

    # KPI threshold violations summarized per (tower, metric)
    violations: list[dict[str, Any]] = []
    for metric, rule in THRESHOLDS.items():
        if rule["op"] == "gt":
            viol_df = df.filter(pl.col(metric) > rule["warn"])
            crit_expr = (pl.col(metric) > rule["crit"]).sum()
            peak_expr = pl.col(metric).max()
        else:
            viol_df = df.filter(pl.col(metric) < rule["warn"])
            crit_expr = (pl.col(metric) < rule["crit"]).sum()
            peak_expr = pl.col(metric).min()

        if viol_df.is_empty():
            continue
        grouped = (
            viol_df.group_by("cell_tower_id")
            .agg(
                pl.len().alias("violation_count"),
                crit_expr.alias("critical_count"),
                peak_expr.round(3).alias("extreme_value"),
                pl.col("timestamp").min().alias("first_seen"),
                pl.col("timestamp").max().alias("last_seen"),
            )
            .sort("violation_count", descending=True)
        )
        for row in grouped.to_dicts():
            violations.append(
                {
                    "cell_tower_id": row["cell_tower_id"],
                    "metric": metric,
                    "unit": rule["unit"],
                    "threshold_warn": rule["warn"],
                    "threshold_crit": rule["crit"],
                    "violation_count": int(row["violation_count"]),
                    "critical_count": int(row["critical_count"]),
                    "extreme_value": float(row["extreme_value"]),
                    "severity": "CRITICAL" if row["critical_count"] > 0 else "WARNING",
                    "first_seen": row["first_seen"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "last_seen": row["last_seen"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )
    violations.sort(key=lambda x: (0 if x["severity"] == "CRITICAL" else 1, -x["violation_count"]))

    # Sudden metric fluctuations via Pandas interval-over-interval deltas
    pdf = pd.DataFrame(raw_rows).sort_values(["cell_tower_id", "timestamp"]).reset_index(drop=True)
    fluctuations: list[dict[str, Any]] = []
    for metric in ["latency", "packet_loss", "cpu_utilization", "network_throughput"]:
        deltas = pdf.groupby("cell_tower_id")[metric].diff().abs().fillna(0.0)
        mean_d = float(deltas.mean())
        std_d = float(deltas.std()) or 1.0
        z_deltas = (deltas - mean_d) / std_d
        spike_mask = z_deltas >= 4.5
        if spike_mask.any():
            spikes = pdf.loc[spike_mask, ["timestamp", "cell_tower_id", metric]].copy()
            spikes["delta"] = deltas[spike_mask]
            spikes["z_delta"] = z_deltas[spike_mask]
            top_spikes = spikes.sort_values("z_delta", ascending=False).head(8)
            for _, sr in top_spikes.iterrows():
                fluctuations.append(
                    {
                        "cell_tower_id": sr["cell_tower_id"],
                        "timestamp": pd.Timestamp(sr["timestamp"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "metric": metric,
                        "value": round(float(sr[metric]), 3),
                        "jump_magnitude": round(float(sr["delta"]), 3),
                        "z_score": round(float(sr["z_delta"]), 2),
                    }
                )
    fluctuations.sort(key=lambda x: x["z_score"], reverse=True)

    # Network congestion detection
    cong_df = df.filter(
        (pl.col("network_throughput") < 90.0)
        & ((pl.col("latency") > 55.0) | (pl.col("packet_loss") > 2.0))
    )
    congestion_events: list[dict[str, Any]] = []
    if not cong_df.is_empty():
        cong_grouped = (
            cong_df.group_by("cell_tower_id")
            .agg(
                pl.len().alias("intervals"),
                pl.col("network_throughput").mean().round(2).alias("avg_throughput"),
                pl.col("latency").mean().round(2).alias("avg_latency"),
                pl.col("packet_loss").mean().round(3).alias("avg_packet_loss"),
                pl.col("call_drop_rate").mean().round(3).alias("avg_call_drop_rate"),
                pl.col("timestamp").min().alias("start_time"),
                pl.col("timestamp").max().alias("end_time"),
            )
            .sort("intervals", descending=True)
        )
        for row in cong_grouped.to_dicts():
            congestion_events.append(
                {
                    "cell_tower_id": row["cell_tower_id"],
                    "intervals": int(row["intervals"]),
                    "avg_throughput": float(row["avg_throughput"]),
                    "avg_latency": float(row["avg_latency"]),
                    "avg_packet_loss": float(row["avg_packet_loss"]),
                    "avg_call_drop_rate": float(row["avg_call_drop_rate"]),
                    "start_time": row["start_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "end_time": row["end_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                }
            )

    # Multivariate Scikit-learn IsolationForest anomaly detection
    ml_anomalies: list[dict[str, Any]] = []
    if len(pdf) >= 20:
        x_mat = pdf[COUNTER_COLS].to_numpy(dtype=float)
        iso = IsolationForest(contamination=0.05, random_state=42)
        preds = iso.fit_predict(x_mat)
        scores = -iso.score_samples(x_mat)
        pdf["is_anomaly"] = preds == -1
        pdf["anomaly_score"] = scores
        anom_pdf = pdf[pdf["is_anomaly"]]
        if not anom_pdf.empty:
            grouped_ml = (
                anom_pdf.groupby("cell_tower_id")
                .agg(
                    anomaly_points=("anomaly_score", "count"),
                    peak_score=("anomaly_score", "max"),
                    avg_cpu=("cpu_utilization", "mean"),
                    avg_memory=("memory_utilization", "mean"),
                    avg_latency=("latency", "mean"),
                    avg_packet_loss=("packet_loss", "mean"),
                    avg_throughput=("network_throughput", "mean"),
                    avg_availability=("network_availability", "mean"),
                    start_time=("timestamp", "min"),
                    end_time=("timestamp", "max"),
                )
                .reset_index()
                .sort_values("anomaly_points", ascending=False)
            )
            for _, row in grouped_ml.iterrows():
                if int(row["anomaly_points"]) < 5:
                    continue
                is_degraded = (
                    float(row["avg_latency"]) > 35.0
                    or float(row["avg_packet_loss"]) > 1.0
                    or float(row["avg_cpu"]) > 70.0
                    or float(row["avg_memory"]) > 75.0
                    or float(row["avg_availability"]) < 99.2
                )
                if not is_degraded:
                    continue
                ml_anomalies.append(
                    {
                        "cell_tower_id": row["cell_tower_id"],
                        "anomaly_points": int(row["anomaly_points"]),
                        "peak_anomaly_score": round(float(row["peak_score"]), 3),
                        "avg_cpu": round(float(row["avg_cpu"]), 2),
                        "avg_memory": round(float(row["avg_memory"]), 2),
                        "avg_latency": round(float(row["avg_latency"]), 2),
                        "avg_packet_loss": round(float(row["avg_packet_loss"]), 3),
                        "avg_throughput": round(float(row["avg_throughput"]), 2),
                        "avg_availability": round(float(row["avg_availability"]), 2),
                        "window_start": pd.Timestamp(row["start_time"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "window_end": pd.Timestamp(row["end_time"]).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    }
                )

    # Pearson correlation matrix across network counters
    corr_df = pdf[COUNTER_COLS].corr().round(3).fillna(0.0)
    correlation_matrix = {
        col: {row_k: float(corr_df.loc[row_k, col]) for row_k in COUNTER_COLS}
        for col in COUNTER_COLS
    }

    return {
        "empty": False,
        "kpis": kpis,
        "hourly_trends": hourly_trends,
        "tower_summary": tower_df.to_dicts(),
        "threshold_violations": violations[:25],
        "fluctuations": fluctuations[:20],
        "congestion_events": congestion_events,
        "ml_anomalies": ml_anomalies,
        "correlation_matrix": correlation_matrix,
    }
