from __future__ import annotations

import ctypes
import io
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import polars as pl
from sklearn.ensemble import IsolationForest
from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from .db import C_LIB_PATH, CallSourceFile, NetworkKpi

# --- 1. Native C99 Call Log Bridge (20 lines) ---

_lib = None
if C_LIB_PATH.exists():
    _lib = ctypes.CDLL(str(C_LIB_PATH))
    _lib.calllog_analyze_csv_json.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    _lib.calllog_analyze_csv_json.restype = ctypes.c_void_p
    _lib.calllog_free_str.argtypes = [ctypes.c_void_p]
    _lib.calllog_free_str.restype = None


def c_engine_available() -> bool:
    return _lib is not None


def analyze_cdr_csv_with_c(csv_path: str | Path, node_filter: str | None = None) -> dict[str, Any]:
    if not _lib:
        raise RuntimeError(f"C library not compiled at {C_LIB_PATH}")
    t0 = time.perf_counter()
    flt = node_filter.encode("utf-8") if node_filter else None
    ptr = _lib.calllog_analyze_csv_json(str(csv_path).encode("utf-8"), flt)
    if not ptr:
        raise RuntimeError(f"Failed to parse CDR CSV: {csv_path}")
    try:
        raw = ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8")
        data = json.loads(raw)
        data["c_elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return data
    finally:
        _lib.calllog_free_str(ptr)


def register_cdr_file(db: Session, path: Path, filename: str | None = None) -> CallSourceFile:
    resolved = str(path.resolve())
    row_count = max(0, sum(1 for _ in path.open("r", encoding="utf-8", errors="ignore")) - 1)
    existing = db.scalar(select(CallSourceFile).where(CallSourceFile.file_path == resolved))
    if existing:
        existing.row_count = row_count
        db.commit()
        return existing
    rec = CallSourceFile(filename=filename or path.name, file_path=resolved, row_count=row_count)
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _cdr_drilldown(csv_path: str | Path, node_filter: str | None = None) -> dict[str, Any]:
    df = pl.read_csv(csv_path, ignore_errors=True)
    if "Ingress-SBC" not in df.columns or "Session-Disposition" not in df.columns:
        return {"triage": {}, "eda_diff": {}, "routes": [], "worst_calls": [], "ml_outliers": []}

    if node_filter:
        df = df.filter(pl.col("Ingress-SBC") == node_filter)
    if df.is_empty():
        return {"triage": {}, "eda_diff": {}, "routes": [], "worst_calls": [], "ml_outliers": []}

    # EDA transformations: Time padding + missing flag, NoTG -> UNMAPPED, sentinel 0 -> NULL, x100 rescale,
    # protocol precedence over Session-Disposition, and log1p skew transforms for ML.
    df = (
        df.with_columns(
            pl.col("Time").is_null().alias("time_missing"),
            pl.col("Originating-Trunk-Group").cast(pl.Utf8).replace("NoTG", "UNMAPPED").fill_null("UNMAPPED").alias("orig_trunk"),
            pl.col("Terminating-Trunk-Group").cast(pl.Utf8).replace("NoTG", "UNMAPPED").fill_null("UNMAPPED").alias("term_trunk"),
            pl.col("Sip-Status").cast(pl.Int64, strict=False).fill_null(0).alias("sip"),
            pl.col("Disconnect-Cause").cast(pl.Int64, strict=False).fill_null(0).alias("q850"),
            pl.col("PostDialDelay").cast(pl.Float64, strict=False).fill_null(0.0).clip(lower_bound=0.0).alias("pdd"),
            (
                pl.col("Calling-RTP-Packets-Lost").cast(pl.Float64, strict=False).fill_null(0.0)
                + pl.col("Called-RTP-Packets-Lost").cast(pl.Float64, strict=False).fill_null(0.0)
            ).alias("rtp_lost"),
            pl.max_horizontal(
                pl.col("Calling-RTP-Avg-Jitter").cast(pl.Float64, strict=False).fill_null(0.0),
                pl.col("Called-RTP-Avg-Jitter").cast(pl.Float64, strict=False).fill_null(0.0),
            ).alias("worst_jitter"),
            pl.min_horizontal(
                pl.when(pl.col("Calling-MOS").cast(pl.Float64, strict=False) > 0).then(pl.col("Calling-MOS").cast(pl.Float64, strict=False)).otherwise(None),
                pl.when(pl.col("Called-MOS").cast(pl.Float64, strict=False) > 0).then(pl.col("Called-MOS").cast(pl.Float64, strict=False)).otherwise(None),
            ).alias("mos_raw"),
            pl.min_horizontal(
                pl.when(pl.col("Calling-R-Factor").cast(pl.Float64, strict=False) > 0).then(pl.col("Calling-R-Factor").cast(pl.Float64, strict=False)).otherwise(None),
                pl.when(pl.col("Called-R-Factor").cast(pl.Float64, strict=False) > 0).then(pl.col("Called-R-Factor").cast(pl.Float64, strict=False)).otherwise(None),
            ).alias("rf_raw"),
        )
        .with_columns(
            pl.when(pl.col("mos_raw") > 10.0).then(pl.col("mos_raw") / 100.0).otherwise(pl.col("mos_raw")).alias("mos"),
            pl.when(pl.col("rf_raw") > 100.0).then(pl.col("rf_raw") / 100.0).otherwise(pl.col("rf_raw")).alias("r_factor"),
            pl.col("pdd").log1p().alias("log_pdd"),
            pl.col("rtp_lost").log1p().alias("log_rtp_lost"),
            (
                pl.col("sip").is_in([404, 484, 487, 500, 503])
                | pl.col("q850").is_in([1, 3, 21, 28, 102, 127])
                | (pl.col("Session-Disposition") == "call-attempt")
            ).alias("is_routing_err"),
            (
                pl.col("sip").is_in([480, 486])
                | pl.col("q850").is_in([17, 18, 19, 20])
                | (pl.col("Session-Disposition") == "ringing")
            ).alias("is_sub_unans"),
        )
        .with_columns(
            (
                (pl.col("Session-Disposition") == "answered")
                & (~pl.col("is_routing_err"))
                & (~pl.col("is_sub_unans"))
                & (((pl.col("mos").is_not_null()) & (pl.col("mos") < 3.6)) | (pl.col("rtp_lost") >= 10.0) | (pl.col("worst_jitter") >= 8.0))
            ).alias("is_media_deg")
        )
    )

    routing_err = df.filter(pl.col("is_routing_err")).height
    media_deg = df.filter(pl.col("is_media_deg")).height
    sub_unans = df.filter((~pl.col("is_routing_err")) & pl.col("is_sub_unans")).height
    healthy = max(0, df.height - routing_err - media_deg - sub_unans)

    # Quantiles & EDA before/after impact metrics
    raw_disp_asr = round((df.filter(pl.col("Session-Disposition") == "answered").height / df.height) * 100.0, 2)
    true_asr = round((df.filter((pl.col("Session-Disposition") == "answered") & (~pl.col("is_routing_err")) & (~pl.col("is_sub_unans"))).height / df.height) * 100.0, 2)
    raw_mos_with_zeros = round(float(df["mos"].fill_null(0.0).mean() or 0.0), 2)
    clean_mos = round(float(df["mos"].drop_nulls().mean() or 0.0), 2)

    eda_diff = {
        "raw_columns": 19,
        "clean_columns": 15,
        "time_missing_rows": df.filter(pl.col("time_missing")).height,
        "notg_unmapped_rows": df.filter(pl.col("orig_trunk") == "UNMAPPED").height,
        "disposition_conflicts_resolved": df.filter((pl.col("Session-Disposition") == "answered") & (pl.col("is_routing_err") | pl.col("is_sub_unans"))).height,
        "sentinel_zero_mos_excluded": df.filter(pl.col("mos").is_null()).height,
        "raw_disposition_asr_pct": raw_disp_asr,
        "true_protocol_asr_pct": true_asr,
        "raw_mos_with_zeros": raw_mos_with_zeros,
        "clean_mos_mean": clean_mos,
        "clean_r_factor_mean": round(float(df["r_factor"].drop_nulls().mean() or 0.0), 2),
        "p50_pdd_ms": round(float(df["pdd"].median() or 0.0), 1),
        "p95_pdd_ms": round(float(df["pdd"].quantile(0.95) or 0.0), 1),
        "p95_rtp_lost": round(float(df["rtp_lost"].quantile(0.95) or 0.0), 1),
    }

    routes = (
        df.group_by(["Ingress-SBC", "Egress-SBC", "orig_trunk", "term_trunk"])
        .agg(
            pl.len().alias("calls"),
            pl.col("is_routing_err").sum().alias("routing_errors"),
            pl.col("is_media_deg").sum().alias("media_degraded"),
            pl.col("pdd").median().round(1).alias("p50_pdd_ms"),
            pl.col("mos").drop_nulls().mean().fill_null(0.0).round(2).alias("avg_mos"),
            pl.col("rtp_lost").sum().cast(pl.Int64).alias("rtp_lost"),
        )
        .with_columns(((pl.col("routing_errors") / pl.col("calls")) * 100.0).round(1).alias("routing_fail_pct"))
        .sort("calls", descending=True)
        .head(10)
        .to_dicts()
    )

    worst_df = (
        df.filter((pl.col("rtp_lost") > 0) | (pl.col("pdd") >= 800) | pl.col("is_routing_err"))
        .sort(["rtp_lost", "pdd"], descending=[True, True])
        .head(10)
        .select(["Record_Id", "Date", "Time", "Ingress-SBC", "Egress-SBC", "orig_trunk", "term_trunk", "sip", "q850", "pdd", "mos", "r_factor", "rtp_lost"])
    )

    # Skew-safe IsolationForest using log1p transforms & robust median/IQR scaling
    ml_outliers: list[dict[str, Any]] = []
    if df.height >= 20:
        mat = df.select(["log_pdd", "log_rtp_lost", "worst_jitter"]).to_numpy()
        med = np.median(mat, axis=0)
        iqr = np.maximum(np.percentile(mat, 75, axis=0) - np.percentile(mat, 25, axis=0), 1.0)
        scaled = (mat - med) / iqr
        iso = IsolationForest(contamination=0.02, random_state=42)
        preds = iso.fit_predict(scaled)
        scores = -iso.score_samples(scaled)
        outlier_idx = np.where(preds == -1)[0]
        if len(outlier_idx) > 0:
            sub = df[outlier_idx.tolist()].with_columns(pl.Series("ml_score", scores[outlier_idx])).sort("ml_score", descending=True).head(8)
            ml_outliers = [
                {
                    "call_id": r["Record_Id"],
                    "sbc": r["Ingress-SBC"],
                    "trunk": f"{r['orig_trunk']} -> {r['term_trunk']}",
                    "pdd_ms": round(float(r["pdd"]), 1),
                    "rtp_lost": int(r["rtp_lost"]),
                    "jitter_ms": round(float(r["worst_jitter"]), 1),
                    "mos": round(float(r["mos"]), 2) if r["mos"] is not None else None,
                    "ml_score": round(float(r["ml_score"]), 3),
                }
                for r in sub.to_dicts()
            ]

    return {
        "triage": {
            "routing_signaling_errors": routing_err,
            "media_degraded_answered": media_deg,
            "subscriber_unanswered_busy": sub_unans,
            "healthy_calls": healthy,
        },
        "eda_diff": eda_diff,
        "routes": routes,
        "worst_calls": worst_df.to_dicts(),
        "ml_outliers": ml_outliers,
    }


def get_call_analytics(db: Session, node_filter: str | None = None) -> dict[str, Any]:
    src = db.scalars(select(CallSourceFile).order_by(CallSourceFile.id.desc())).first()
    if not src or not Path(src.file_path).exists():
        return {"empty": True, "c_available": c_engine_available()}
    res = analyze_cdr_csv_with_c(src.file_path, node_filter)
    res.update(_cdr_drilldown(src.file_path, node_filter))
    res["empty"] = False
    res["source_file"] = src.filename
    res["c_available"] = True
    return res


# --- 2. Network KPI Ingestion & Anomaly Analytics (Polars + Pandas + IsolationForest) ---

def _parse_ts(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s[:-1] + "+00:00" if s.endswith("Z") else s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def ingest_network_csv(db: Session, content: bytes) -> dict[str, int]:
    df = pl.read_csv(io.BytesIO(content), ignore_errors=True)
    cols = set(df.columns)
    if {"timestamp", "node_id", "kpi_name", "kpi_value"}.issubset(cols):
        pass
    elif "timestamp" in cols and ("node_id" in cols or "cell_tower_id" in cols):
        id_col = "node_id" if "node_id" in cols else "cell_tower_id"
        metrics = [c for c in df.columns if c not in ("timestamp", id_col, "step_index")]
        df = df.unpivot(index=["timestamp", id_col], on=metrics, variable_name="kpi_name", value_name="kpi_value").rename({id_col: "node_id"})
    else:
        raise ValueError("Network CSV requires (timestamp, node_id, kpi_name, kpi_value) or wide metric columns.")

    if "step_index" not in df.columns:
        df = df.with_columns(pl.lit(0).alias("step_index"))

    df = (
        df.with_columns(
            pl.col("node_id").cast(pl.Utf8).str.strip_chars(),
            pl.col("kpi_name").cast(pl.Utf8).str.strip_chars(),
            pl.col("kpi_value").cast(pl.Float64, strict=False),
            pl.col("step_index").cast(pl.Int64, strict=False).fill_null(0),
        )
        .drop_nulls(subset=["timestamp", "node_id", "kpi_name", "kpi_value"])
        .unique(subset=["node_id", "kpi_name", "timestamp"], keep="first")
    )

    existing = {
        (n, k, t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t)
        for n, k, t in db.execute(select(NetworkKpi.node_id, NetworkKpi.kpi_name, NetworkKpi.timestamp)).all()
    }
    rows = []
    for r in df.to_dicts():
        ts = _parse_ts(r["timestamp"])
        if ts and (r["node_id"], r["kpi_name"], ts) not in existing:
            existing.add((r["node_id"], r["kpi_name"], ts))
            rows.append({
                "timestamp": ts,
                "step_index": int(r["step_index"]),
                "node_id": r["node_id"][:64],
                "kpi_name": r["kpi_name"][:64],
                "kpi_value": float(r["kpi_value"]),
            })

    for i in range(0, len(rows), 10000):
        db.execute(insert(NetworkKpi), rows[i : i + 10000])
    db.commit()
    return {"ingested_rows": len(rows), "skipped_duplicates": max(0, df.height - len(rows))}


def get_network_analytics(db: Session, node_filter: str | None = None) -> dict[str, Any]:
    stmt = select(NetworkKpi)
    if node_filter:
        stmt = stmt.where(NetworkKpi.node_id == node_filter)
    recs = db.scalars(stmt).all()
    if not recs:
        return {"empty": True}

    raw = [
        {
            "timestamp": r.timestamp.replace(tzinfo=timezone.utc) if r.timestamp.tzinfo is None else r.timestamp,
            "step_index": r.step_index,
            "node_id": r.node_id,
            "kpi_name": r.kpi_name,
            "kpi_value": float(r.kpi_value),
        }
        for r in recs
    ]
    df = pl.DataFrame(raw).sort(["node_id", "kpi_name", "timestamp"])

    kpis = {
        "total_samples": df.height,
        "node_count": df["node_id"].n_unique(),
        "kpi_types": sorted(df["kpi_name"].unique().to_list()),
        "mean_value": round(float(df["kpi_value"].mean() or 0.0), 2),
        "p95_value": round(float(df["kpi_value"].quantile(0.95) or 0.0), 2),
    }

    trend_df = (
        df.with_columns(pl.col("timestamp").dt.truncate("6h").alias("bucket"))
        .group_by(["bucket", "kpi_name"])
        .agg(pl.col("kpi_value").mean().round(2).alias("val"))
        .sort("bucket")
    )
    trends: dict[str, dict[str, Any]] = {}
    for r in trend_df.to_dicts():
        b = r["bucket"].strftime("%Y-%m-%dT%H:%M:%SZ")
        trends.setdefault(b, {"timestamp": b})[r["kpi_name"]] = float(r["val"])

    node_summary = (
        df.group_by(["node_id", "kpi_name"])
        .agg(
            pl.len().alias("samples"),
            pl.col("kpi_value").mean().round(2).alias("mean"),
            pl.col("kpi_value").min().round(2).alias("min"),
            pl.col("kpi_value").quantile(0.95).round(2).alias("p95"),
            pl.col("kpi_value").max().round(2).alias("max"),
        )
        .sort(["node_id", "kpi_name"])
        .to_dicts()
    )

    pdf = pd.DataFrame(raw).sort_values(["node_id", "kpi_name", "timestamp"]).reset_index(drop=True)
    anomalies: list[dict[str, Any]] = []

    for (node_id, kpi_name), grp in pdf.groupby(["node_id", "kpi_name"]):
        g = grp.sort_values("step_index").copy()
        if len(g) < 12:
            continue
        win = min(144, max(24, len(g) // 20))
        med = g["kpi_value"].rolling(win, center=True, min_periods=6).median().bfill().ffill()
        mad = (g["kpi_value"] - med).abs().rolling(win, center=True, min_periods=6).median().bfill().ffill()
        g_mad = float((g["kpi_value"] - g["kpi_value"].median()).abs().median())
        scale = np.maximum(1.4826 * mad, max(1.4826 * g_mad * 0.25, 1.0))
        g["z"] = (g["kpi_value"] - med) / scale
        g["delta"] = g["kpi_value"].diff().abs().fillna(0.0)
        d_med = float(g["delta"].median())
        d_mad = max(1.4826 * float((g["delta"] - d_med).abs().median()), 1.0)
        g["abs_z"] = np.maximum(g["z"].abs(), (g["delta"] - d_med) / d_mad)

        iso = IsolationForest(contamination=0.015, random_state=42)
        g["iso"] = iso.fit_predict(np.column_stack([g["kpi_value"], g["kpi_value"] - med, g["delta"]]))
        flagged = g[(g["abs_z"] >= 4.0) | ((g["iso"] == -1) & (g["abs_z"] >= 3.2))].sort_values("step_index")
        if flagged.empty:
            continue

        # Merge nearby flagged points (<=12 steps apart) into incident windows
        cur: list[pd.Series] = []
        node_wins: list[dict[str, Any]] = []
        for _, row in flagged.iterrows():
            if cur and int(row["step_index"]) - int(cur[-1]["step_index"]) > 12:
                sub = pd.DataFrame(cur)
                node_wins.append({
                    "node_id": str(node_id),
                    "kpi_name": str(kpi_name),
                    "start_step": int(sub["step_index"].min()),
                    "end_step": int(sub["step_index"].max()),
                    "points": len(sub),
                    "peak_z": round(float(sub["abs_z"].max()), 2),
                    "min_val": round(float(sub["kpi_value"].min()), 2),
                    "max_val": round(float(sub["kpi_value"].max()), 2),
                    "severity": "CRITICAL" if (float(sub["abs_z"].max()) >= 5.0 or len(sub) >= 15) else "HIGH",
                })
                cur = []
            cur.append(row)
        if cur:
            sub = pd.DataFrame(cur)
            node_wins.append({
                "node_id": str(node_id),
                "kpi_name": str(kpi_name),
                "start_step": int(sub["step_index"].min()),
                "end_step": int(sub["step_index"].max()),
                "points": len(sub),
                "peak_z": round(float(sub["abs_z"].max()), 2),
                "min_val": round(float(sub["kpi_value"].min()), 2),
                "max_val": round(float(sub["kpi_value"].max()), 2),
                "severity": "CRITICAL" if (float(sub["abs_z"].max()) >= 5.0 or len(sub) >= 15) else "HIGH",
            })

        nonzero = sorted([w for w in node_wins if w["min_val"] > 0], key=lambda x: x["peak_z"], reverse=True)
        zeros = sorted([w for w in node_wins if w["min_val"] <= 0], key=lambda x: x["points"], reverse=True)
        anomalies.extend(nonzero[:8] + zeros[:4])

    anomalies.sort(key=lambda x: x["peak_z"], reverse=True)
    anomalies = anomalies[:80]

    # Per-KPI-family summary (avoid blending waves with session ceilings)
    kpi_families = (
        df.group_by("kpi_name")
        .agg(
            pl.col("node_id").n_unique().alias("nodes"),
            pl.col("kpi_value").mean().round(2).alias("mean"),
            pl.col("kpi_value").median().round(2).alias("median"),
            pl.col("kpi_value").min().round(2).alias("min"),
            pl.col("kpi_value").max().round(2).alias("max"),
        )
        .sort("kpi_name")
        .to_dicts()
    )

    # Sessions nodes health strip (flatline ceiling nodes like r2..r11)
    sess_df = df.filter(pl.col("kpi_name") == "sessions")
    sessions_health = []
    if not sess_df.is_empty():
        for r in (
            sess_df.sort("step_index")
            .group_by("node_id")
            .agg(
                pl.col("kpi_value").mean().round(1).alias("mean"),
                (pl.col("kpi_value") == 0.0).sum().alias("zero_steps"),
                pl.col("kpi_value").last().round(1).alias("latest_val"),
            )
            .sort("node_id")
            .to_dicts()
        ):
            st = "DOWN" if r["latest_val"] <= 0.0 else ("DEGRADED" if r["zero_steps"] > 0 else "HEALTHY")
            sessions_health.append({**r, "status": st})

    # Co-incident grouping: merge anomalies from >= 2 nodes whose step windows overlap
    co_incidents: list[dict[str, Any]] = []
    for a in sorted(anomalies, key=lambda x: x["start_step"]):
        matched = next(
            (
                c
                for c in co_incidents
                if c["kpi_name"] == a["kpi_name"]
                and not (a["end_step"] + 6 < c["start_step"] or c["end_step"] + 6 < a["start_step"])
            ),
            None,
        )
        if matched:
            matched["start_step"] = min(matched["start_step"], a["start_step"])
            matched["end_step"] = max(matched["end_step"], a["end_step"])
            if a["node_id"] not in matched["nodes"]:
                matched["nodes"].append(a["node_id"])
            matched["peak_z"] = max(matched["peak_z"], a["peak_z"])
            matched["has_blackout"] = matched["has_blackout"] or (a["min_val"] <= 0.0)
        else:
            co_incidents.append(
                {
                    "kpi_name": a["kpi_name"],
                    "start_step": a["start_step"],
                    "end_step": a["end_step"],
                    "nodes": [a["node_id"]],
                    "peak_z": a["peak_z"],
                    "has_blackout": a["min_val"] <= 0.0,
                }
            )
    co_incidents = [c for c in co_incidents if len(c["nodes"]) >= 2]
    co_incidents.sort(key=lambda c: (len(c["nodes"]), c["peak_z"]), reverse=True)

    return {
        "empty": False,
        "kpis": kpis,
        "kpi_families": kpi_families,
        "sessions_health": sessions_health,
        "co_incidents": co_incidents[:15],
        "trends": list(trends.values()),
        "node_summary": node_summary,
        "anomalies": anomalies,
    }


def get_network_window(
    db: Session, node_id: str, start_step: int, end_step: int, pad: int = 50
) -> dict[str, Any]:
    lo = max(0, start_step - pad)
    hi = end_step + pad
    rows = db.scalars(
        select(NetworkKpi)
        .where(
            NetworkKpi.node_id == node_id,
            NetworkKpi.step_index >= lo,
            NetworkKpi.step_index <= hi,
        )
        .order_by(NetworkKpi.step_index)
    ).all()
    return {
        "node_id": node_id,
        "start_step": start_step,
        "end_step": end_step,
        "points": [
            {"step": r.step_index, "value": round(float(r.kpi_value), 2), "kpi_name": r.kpi_name}
            for r in rows
        ],
    }
