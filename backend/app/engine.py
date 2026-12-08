from __future__ import annotations

import ctypes
import io
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import polars as pl
from sklearn.ensemble import IsolationForest
from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from .db import C_LIB_PATH, PUBLIC_DIR, CallSourceFile, NetworkKpi

_call_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
_net_cache: dict[tuple[Any, ...], dict[str, Any]] = {}


def invalidate_caches() -> None:
    _call_cache.clear()
    _net_cache.clear()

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
        invalidate_caches()
        return existing
    rec = CallSourceFile(filename=filename or path.name, file_path=resolved, row_count=row_count)
    db.add(rec)
    db.commit()
    db.refresh(rec)
    invalidate_caches()
    return rec


_CDR_ALIASES = {
    "record_id": "Record_Id", "call_id": "Record_Id",
    "date": "Date", "time": "Time",
    "ingress_sbc": "Ingress-SBC", "src_sbc": "Ingress-SBC", "origin_sbc": "Ingress-SBC", "sbc": "Ingress-SBC", "site": "Ingress-SBC",
    "egress_sbc": "Egress-SBC", "dst_sbc": "Egress-SBC", "dest_sbc": "Egress-SBC",
    "originating_trunk_group": "Originating-Trunk-Group", "orig_trunk": "Originating-Trunk-Group",
    "terminating_trunk_group": "Terminating-Trunk-Group", "term_trunk": "Terminating-Trunk-Group",
    "session_disposition": "Session-Disposition", "disposition": "Session-Disposition", "status": "Session-Disposition",
    "sip_status": "Sip-Status", "sip_code": "Sip-Status",
    "disconnect_cause": "Disconnect-Cause", "q850": "Disconnect-Cause", "cause_code": "Disconnect-Cause",
    "postdialdelay": "PostDialDelay", "post_dial_delay": "PostDialDelay", "pdd_ms": "PostDialDelay", "pdd": "PostDialDelay",
    "calling_mos": "Calling-MOS", "mos": "Calling-MOS", "called_mos": "Called-MOS",
    "calling_r_factor": "Calling-R-Factor", "r_factor": "Calling-R-Factor", "called_r_factor": "Called-R-Factor",
    "calling_rtp_packets_lost": "Calling-RTP-Packets-Lost", "rtp_lost": "Calling-RTP-Packets-Lost",
    "called_rtp_packets_lost": "Called-RTP-Packets-Lost",
    "calling_rtp_avg_jitter": "Calling-RTP-Avg-Jitter", "jitter": "Calling-RTP-Avg-Jitter",
    "called_rtp_avg_jitter": "Called-RTP-Avg-Jitter",
}
_CANONICAL_CDR_COLS = [
    "Record_Id", "Date", "Time", "Ingress-SBC", "Egress-SBC", "Originating-Trunk-Group",
    "Terminating-Trunk-Group", "Session-Disposition", "Sip-Status", "Disconnect-Cause",
    "PostDialDelay", "Calling-MOS", "Called-MOS", "Calling-R-Factor", "Called-R-Factor",
    "Calling-RTP-Packets-Lost", "Called-RTP-Packets-Lost", "Calling-RTP-Avg-Jitter", "Called-RTP-Avg-Jitter",
]


def normalize_cdr_csv(content: bytes) -> bytes:
    """Normalizes common CDR column aliases into the C99 SBC schema and validates required fields."""
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("Uploaded CDR CSV must be UTF-8 encoded.") from e
    df = pl.read_csv(io.BytesIO(content), ignore_errors=True)
    if df.is_empty():
        raise ValueError("Uploaded CDR CSV contains no rows.")
    if set(_CANONICAL_CDR_COLS).issubset(set(df.columns)):
        return content

    rename_map: dict[str, str] = {}
    used_targets = set(df.columns)
    for col in df.columns:
        canon = _CDR_ALIASES.get(re.sub(r"[^a-z0-9]+", "_", col.strip().lower()).strip("_"))
        if canon and canon not in used_targets:
            rename_map[col] = canon
            used_targets.add(canon)
    if rename_map:
        df = df.rename(rename_map)

    if "Ingress-SBC" not in df.columns or "Session-Disposition" not in df.columns:
        raise ValueError("CDR CSV requires Ingress-SBC (or src_sbc/site) and Session-Disposition (or disposition/status).")

    if "Called-MOS" not in df.columns and "Calling-MOS" in df.columns:
        df = df.with_columns(pl.col("Calling-MOS").alias("Called-MOS"))
    if "Called-R-Factor" not in df.columns and "Calling-R-Factor" in df.columns:
        df = df.with_columns(pl.col("Calling-R-Factor").alias("Called-R-Factor"))

    missing_exprs = []
    for idx, col in enumerate(_CANONICAL_CDR_COLS):
        if col not in df.columns:
            if col == "Record_Id":
                missing_exprs.append(pl.Series("Record_Id", [f"CDR-{i:05d}" for i in range(df.height)]))
            elif col in ("Date", "Time", "Egress-SBC", "Originating-Trunk-Group", "Terminating-Trunk-Group"):
                missing_exprs.append(pl.lit("Unknown" if "SBC" in col or "Trunk" in col else "").alias(col))
            else:
                missing_exprs.append(pl.lit(0).alias(col))
    if missing_exprs:
        df = df.with_columns(missing_exprs)
    return df.select(_CANONICAL_CDR_COLS).write_csv().encode("utf-8")


def _cdr_drilldown(csv_path: str | Path, node_filter: str | None = None) -> dict[str, Any]:
    df = pl.read_csv(csv_path, ignore_errors=True)
    if "Ingress-SBC" not in df.columns or "Session-Disposition" not in df.columns:
        return {"eda_diff": {}, "worst_calls": [], "ml_outliers": []}

    if node_filter:
        df = df.filter(pl.col("Ingress-SBC") == node_filter)
    if df.is_empty():
        return {"eda_diff": {}, "worst_calls": [], "ml_outliers": []}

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
        "eda_diff": eda_diff,
        "worst_calls": worst_df.to_dicts(),
        "ml_outliers": ml_outliers,
    }


def get_call_analytics(db: Session, node_filter: str | None = None) -> dict[str, Any]:
    src = db.scalars(select(CallSourceFile).order_by(CallSourceFile.id.desc())).first()
    if not src or not Path(src.file_path).exists():
        return {"empty": True, "c_available": c_engine_available()}
    mtime = Path(src.file_path).stat().st_mtime_ns
    cache_key = (src.id, src.row_count, mtime, node_filter or "")
    if cache_key in _call_cache:
        return dict(_call_cache[cache_key])
    res = analyze_cdr_csv_with_c(src.file_path, node_filter)
    res.update(_cdr_drilldown(src.file_path, node_filter))
    res["empty"] = False
    res["source_file"] = src.filename
    res["c_available"] = True
    _call_cache[cache_key] = res
    return dict(res)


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
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError("Uploaded Network CSV must be UTF-8 encoded.") from e
    df = pl.read_csv(io.BytesIO(content), ignore_errors=True)
    if df.is_empty():
        raise ValueError("Uploaded Network CSV contains no rows.")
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
    if not rows and df.height == 0:
        raise ValueError("Network CSV contains no valid timestamped KPI measurements.")
    db.commit()
    invalidate_caches()
    return {"ingested_rows": len(rows), "skipped_duplicates": max(0, df.height - len(rows))}


def get_network_analytics(db: Session, node_filter: str | None = None) -> dict[str, Any]:
    net_count, net_max_id = db.execute(select(func.count(NetworkKpi.id), func.max(NetworkKpi.id))).one()
    if not net_count:
        return {"empty": True}
    cache_key = (int(net_count), int(net_max_id or 0), node_filter or "")
    if cache_key in _net_cache:
        return dict(_net_cache[cache_key])

    stmt = select(NetworkKpi.timestamp, NetworkKpi.step_index, NetworkKpi.node_id, NetworkKpi.kpi_name, NetworkKpi.kpi_value)
    if node_filter:
        stmt = stmt.where(NetworkKpi.node_id == node_filter)
    recs = db.execute(stmt).all()
    if not recs:
        return {"empty": True}

    raw = [
        {
            "timestamp": ts.replace(tzinfo=timezone.utc) if ts.tzinfo is None else ts,
            "step_index": step_idx,
            "node_id": nid,
            "kpi_name": kname,
            "kpi_value": float(kval),
        }
        for ts, step_idx, nid, kname, kval in recs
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
    all_windows: list[dict[str, Any]] = []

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
        node_med = float(g["kpi_value"].median())

        def _make_win(buf: list[pd.Series]) -> dict[str, Any]:
            sub = pd.DataFrame(buf)
            s0, s1 = int(sub["step_index"].min()), int(sub["step_index"].max())
            t0 = pd.Timestamp(sub["timestamp"].min()).strftime("%b %d, %H:%M")
            t1 = pd.Timestamp(sub["timestamp"].max()).strftime("%b %d, %H:%M")
            min_v, max_v = round(float(sub["kpi_value"].min()), 1), round(float(sub["kpi_value"].max()), 1)
            drop_pct = round(max(0.0, (node_med - min_v) / max(node_med, 1.0) * 100.0), 1)
            return {
                "node_id": str(node_id),
                "kpi_name": str(kpi_name),
                "start_step": s0,
                "end_step": s1,
                "start_time": t0,
                "end_time": t1,
                "duration_mins": max(5, (s1 - s0 + 1) * 5),
                "points": len(sub),
                "peak_z": round(float(sub["abs_z"].max()), 2),
                "baseline_val": round(node_med, 1),
                "drop_pct": drop_pct,
                "min_val": min_v,
                "max_val": max_v,
                "severity": "CRITICAL" if (float(sub["abs_z"].max()) >= 5.0 or len(sub) >= 15) else "HIGH",
            }

        cur: list[pd.Series] = []
        node_wins: list[dict[str, Any]] = []
        for _, row in flagged.iterrows():
            if cur and int(row["step_index"]) - int(cur[-1]["step_index"]) > 12:
                if len(cur) >= 2 or max(float(r["abs_z"]) for r in cur) >= 8.0:
                    node_wins.append(_make_win(cur))
                cur = []
            cur.append(row)
        if cur and (len(cur) >= 2 or max(float(r["abs_z"]) for r in cur) >= 8.0):
            node_wins.append(_make_win(cur))

        all_windows.extend(node_wins)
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
        sessions_health.sort(
            key=lambda r: (0, int(r["node_id"][1:])) if r["node_id"][1:].isdigit() else (1, r["node_id"])
        )

    # Co-incident grouping across ALL detected incident windows (before UI top-80 cap)
    co_incidents: list[dict[str, Any]] = []
    for a in sorted(all_windows, key=lambda x: x["start_step"]):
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
            matched["end_time"] = a["end_time"]
            matched["duration_mins"] = max(5, (matched["end_step"] - matched["start_step"] + 1) * 5)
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
                    "start_time": a["start_time"],
                    "end_time": a["end_time"],
                    "duration_mins": a["duration_mins"],
                    "nodes": [a["node_id"]],
                    "peak_z": a["peak_z"],
                    "has_blackout": a["min_val"] <= 0.0,
                }
            )
    co_incidents = [c for c in co_incidents if len(c["nodes"]) >= 2]
    co_incidents.sort(key=lambda c: (len(c["nodes"]), c["peak_z"]), reverse=True)

    # Top strongly correlated node pairs (helps find shared upstream dependencies)
    pivoted = pdf.pivot_table(index="step_index", columns="node_id", values="kpi_value", aggfunc="mean")
    corr_df = pivoted.corr().fillna(0.0)
    node_cols = list(corr_df.columns)
    correlated_pairs = []
    for i in range(len(node_cols)):
        for j in range(i + 1, len(node_cols)):
            r_val = float(corr_df.iloc[i, j])
            if r_val >= 0.75:
                correlated_pairs.append({"node_a": node_cols[i], "node_b": node_cols[j], "correlation": round(r_val, 2)})
    correlated_pairs.sort(key=lambda x: x["correlation"], reverse=True)

    # Validate detected anomalies against documented ground-truth incidents (Zenodo 8147768)
    ground_truth_eval: dict[str, Any] = {"labeled_incidents": 0, "detected_incidents": 0, "recall_pct": 0.0, "details": []}
    gt_path = PUBLIC_DIR / "network_operator_incidents.json"
    if gt_path.exists():
        max_step = int(df["step_index"].max() or 0)
        gt_all = json.loads(gt_path.read_text(encoding="utf-8"))
        gt_items = [g for g in gt_all if not node_filter or g["node_id"] == node_filter]
        matched_count = 0
        details = []
        for g in gt_items:
            gt_end = g["end_step"] if g["end_step"] >= g["start_step"] else max_step
            hit = next(
                (
                    a
                    for a in all_windows
                    if a["node_id"] == g["node_id"]
                    and a["kpi_name"] == g["kpi_name"]
                    and a["end_step"] >= (g["start_step"] - 3)
                    and a["start_step"] <= (gt_end + 3)
                ),
                None,
            )
            if hit:
                matched_count += 1
            details.append({
                "node_id": g["node_id"],
                "kpi_name": g["kpi_name"],
                "gt_steps": f"{g['start_step']}..{g['end_step']}",
                "detected": bool(hit),
                "matched_window": f"{hit['start_step']}..{hit['end_step']}" if hit else None,
            })
        if gt_items:
            matched_wins = sum(
                1
                for w in all_windows
                if any(
                    w["node_id"] == g["node_id"]
                    and w["kpi_name"] == g["kpi_name"]
                    and w["end_step"] >= (g["start_step"] - 3)
                    and w["start_step"] <= ((g["end_step"] if g["end_step"] >= g["start_step"] else max_step) + 3)
                    for g in gt_items
                )
            )
            blackouts = sum(1 for w in all_windows if w["min_val"] <= 0 and w["kpi_name"] == "sessions")
            non_blackout_wins = sum(1 for w in all_windows if not (w["min_val"] <= 0 and w["kpi_name"] == "sessions"))
            rec = round((matched_count / len(gt_items)) * 100.0, 1)
            # Precision measured across detected incident windows vs total flagged windows
            prec = round((matched_wins / max(1, len(all_windows))) * 100.0, 1)
            nb_prec = round((matched_wins / max(1, non_blackout_wins)) * 100.0, 1)
            f1 = round((2 * rec * prec) / max(1e-6, rec + prec), 1)
            ground_truth_eval = {
                "labeled_incidents": len(gt_items),
                "detected_incidents": matched_count,
                "recall_pct": rec,
                "total_flagged_windows": len(all_windows),
                "blackout_windows": blackouts,
                "non_blackout_flagged_windows": non_blackout_wins,
                "matched_windows": matched_wins,
                "precision_pct": prec,
                "non_blackout_precision_pct": nb_prec,
                "f1_pct": f1,
                "details": details,
            }

    res = {
        "empty": False,
        "kpis": kpis,
        "kpi_families": kpi_families,
        "sessions_health": sessions_health,
        "co_incidents": co_incidents[:15],
        "correlated_pairs": correlated_pairs[:10],
        "trends": list(trends.values()),
        "node_summary": node_summary,
        "anomalies": anomalies,
        "ground_truth_eval": ground_truth_eval,
    }
    _net_cache[cache_key] = res
    return dict(res)


def search_calls(
    db: Session,
    node_id: str | None = None,
    outcome: str | None = None,
    query: str | None = None,
    limit: int = 30,
) -> list[dict[str, Any]]:
    src = db.scalars(select(CallSourceFile).order_by(CallSourceFile.id.desc())).first()
    if not src or not Path(src.file_path).exists():
        return []
    df = pl.read_csv(src.file_path, ignore_errors=True)
    if "Ingress-SBC" not in df.columns:
        return []

    df = (
        df.with_columns(
            pl.col("Originating-Trunk-Group").cast(pl.Utf8).replace("NoTG", "Unknown").fill_null("Unknown").alias("orig_trunk"),
            pl.col("Terminating-Trunk-Group").cast(pl.Utf8).replace("NoTG", "Unknown").fill_null("Unknown").alias("term_trunk"),
            pl.col("Sip-Status").cast(pl.Int64, strict=False).fill_null(0).alias("sip"),
            pl.col("Disconnect-Cause").cast(pl.Int64, strict=False).fill_null(0).alias("q850"),
            pl.col("PostDialDelay").cast(pl.Float64, strict=False).fill_null(0.0).alias("pdd"),
            (
                pl.col("Calling-RTP-Packets-Lost").cast(pl.Float64, strict=False).fill_null(0.0)
                + pl.col("Called-RTP-Packets-Lost").cast(pl.Float64, strict=False).fill_null(0.0)
            ).alias("rtp_lost"),
            pl.min_horizontal(
                pl.when(pl.col("Calling-MOS").cast(pl.Float64, strict=False) > 0).then(pl.col("Calling-MOS").cast(pl.Float64, strict=False)).otherwise(None),
                pl.when(pl.col("Called-MOS").cast(pl.Float64, strict=False) > 0).then(pl.col("Called-MOS").cast(pl.Float64, strict=False)).otherwise(None),
            ).alias("mos_raw"),
        )
        .with_columns(
            pl.when(pl.col("mos_raw") > 10.0).then(pl.col("mos_raw") / 100.0).otherwise(pl.col("mos_raw")).alias("mos"),
            (
                pl.col("sip").is_in([404, 484, 487, 500, 503])
                | pl.col("q850").is_in([1, 3, 21, 28, 102, 127])
                | (pl.col("Session-Disposition") == "call-attempt")
            ).alias("is_failed"),
        )
        .with_columns(
            pl.when(pl.col("is_failed")).then(pl.lit("Failed"))
            .when((pl.col("Session-Disposition") == "answered") & (((pl.col("mos").is_not_null()) & (pl.col("mos") < 3.6)) | (pl.col("rtp_lost") >= 10.0)))
            .then(pl.lit("Poor Audio"))
            .when((pl.col("Session-Disposition") == "answered") & (~pl.col("is_failed")))
            .then(pl.lit("Healthy"))
            .otherwise(pl.lit("Unanswered"))
            .alias("bucket")
        )
    )

    if node_id:
        df = df.filter(pl.col("Ingress-SBC") == node_id)
    if outcome and outcome != "All":
        df = df.filter(pl.col("bucket") == outcome)
    if query:
        ql = query.strip().lower()
        df = df.filter(
            pl.col("Record_Id").cast(pl.Utf8).str.to_lowercase().str.contains(ql, literal=True)
            | pl.col("Ingress-SBC").cast(pl.Utf8).str.to_lowercase().str.contains(ql, literal=True)
            | pl.col("Egress-SBC").cast(pl.Utf8).str.to_lowercase().str.contains(ql, literal=True)
            | pl.col("orig_trunk").cast(pl.Utf8).str.to_lowercase().str.contains(ql, literal=True)
            | pl.col("term_trunk").cast(pl.Utf8).str.to_lowercase().str.contains(ql, literal=True)
            | pl.col("sip").cast(pl.Utf8).str.contains(ql, literal=True)
        )

    rows = df.sort(["rtp_lost", "pdd"], descending=[True, True]).head(limit).to_dicts()
    out = []
    for r in rows:
        reason = "Normal connected call"
        if r["bucket"] == "Failed":
            if r["sip"] in (404, 484) or r["q850"] in (1, 3, 28):
                reason = f"Number unreachable or missing route (SIP {r['sip'] or '-'}, Cause {r['q850'] or '-'})"
            elif r["sip"] == 487 or r["q850"] == 21:
                reason = f"Caller hung up before connect after {round(r['pdd'])} ms wait (SIP 487)"
            else:
                reason = f"Call setup did not complete (SIP {r['sip'] or '-'}, Cause {r['q850'] or '-'})"
        elif r["bucket"] == "Poor Audio":
            reason = f"Voice quality degraded: {int(r['rtp_lost'])} dropped audio packets, clarity {round(r['mos'], 2) if r['mos'] else '-'}"
        elif r["bucket"] == "Unanswered":
            reason = "Recipient busy or did not answer"
        out.append({
            "call_id": r["Record_Id"],
            "timestamp": f"{r['Date']} {r['Time'] or '00:00:00'}",
            "route": f"{r['Ingress-SBC']} → {r['Egress-SBC']}",
            "trunk": f"{r['orig_trunk']} → {r['term_trunk']}",
            "outcome": r["bucket"],
            "sip": r["sip"],
            "q850": r["q850"],
            "setup_ms": round(float(r["pdd"])),
            "clarity": round(float(r["mos"]), 2) if r["mos"] is not None else None,
            "lost_packets": int(r["rtp_lost"]),
            "diagnosis": reason,
        })
    return out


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
    vals = [float(r.kpi_value) for r in rows if float(r.kpi_value) > 0]
    baseline = round(float(np.median(vals)), 1) if vals else 0.0
    return {
        "node_id": node_id,
        "start_step": start_step,
        "end_step": end_step,
        "start_time": rows[0].timestamp.strftime("%b %d, %H:%M") if rows else "",
        "end_time": rows[-1].timestamp.strftime("%b %d, %H:%M") if rows else "",
        "baseline": baseline,
        "points": [
            {
                "step": r.step_index,
                "time": r.timestamp.strftime("%b %d %H:%M"),
                "value": round(float(r.kpi_value), 2),
                "kpi_name": r.kpi_name,
            }
            for r in rows
        ],
    }
