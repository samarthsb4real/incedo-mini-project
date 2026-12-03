from __future__ import annotations

import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import polars as pl
from sqlalchemy import select
from sqlalchemy.orm import Session

from .db import CallDetailRecord, IngestionBatch, NetworkCounterRecord
from .schemas import IngestionResult

CDR_REQUIRED_COLS = {
    "call_id",
    "timestamp",
    "source",
    "destination",
    "cell_tower_id",
    "call_duration",
    "call_status",
    "failure_code",
}

VALID_CALL_STATUSES = {"COMPLETED", "DROPPED", "FAILED", "BUSY", "NO_ANSWER"}

NET_REQUIRED_COLS = {
    "timestamp",
    "cell_tower_id",
    "cpu_utilization",
    "memory_utilization",
    "network_throughput",
    "latency",
    "packet_loss",
    "call_drop_rate",
    "network_availability",
}


def _read_bytes_to_polars(content: bytes, filename: str) -> tuple[pl.DataFrame, str]:
    ext = Path(filename).suffix.lower()
    if ext == ".json":
        text = content.decode("utf-8").strip()
        if text.startswith("["):
            records = json.loads(text)
            return pl.DataFrame(records), "json"
        records = [json.loads(line) for line in text.splitlines() if line.strip()]
        return pl.DataFrame(records), "jsonl"
    return pl.read_csv(io.BytesIO(content), ignore_errors=True), "csv"


def _parse_ts(val: Any) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _normalize_status(val: Any) -> str:
    s = str(val or "").strip().upper()
    aliases = {
        "ANSWERED": "COMPLETED",
        "SUCCESS": "COMPLETED",
        "DROP": "DROPPED",
        "FAIL": "FAILED",
        "ERROR": "FAILED",
        "NOANSWER": "NO_ANSWER",
    }
    s = aliases.get(s, s)
    return s if s in VALID_CALL_STATUSES else "FAILED"


def ingest_cdr_bytes(db: Session, content: bytes, filename: str) -> IngestionResult:
    df, fmt = _read_bytes_to_polars(content, filename)
    missing = CDR_REQUIRED_COLS - set(df.columns)
    if missing:
        raise ValueError(f"Missing required CDR columns: {sorted(missing)}")

    # Polars cleaning & normalization
    df_clean = (
        df.with_columns(
            pl.col("call_id").cast(pl.Utf8).str.strip_chars(),
            pl.col("cell_tower_id").cast(pl.Utf8).str.strip_chars().str.to_uppercase(),
            pl.col("source").cast(pl.Utf8).str.strip_chars(),
            pl.col("destination").cast(pl.Utf8).str.strip_chars(),
            pl.col("call_duration").cast(pl.Float64, strict=False).fill_null(0.0).clip(lower_bound=0.0),
            pl.col("call_status").cast(pl.Utf8).str.strip_chars().str.to_uppercase(),
            pl.col("failure_code").cast(pl.Utf8).str.strip_chars().fill_null("NONE"),
        )
        .filter(
            pl.col("call_id").is_not_null()
            & (pl.col("call_id") != "")
            & pl.col("cell_tower_id").is_not_null()
            & (pl.col("cell_tower_id") != "")
        )
        .unique(subset=["call_id"], keep="first")
    )

    rejected = max(0, df.height - df_clean.height)
    existing_ids = set(db.scalars(select(CallDetailRecord.call_id)).all())

    batch = IngestionBatch(
        dataset_type="cdr",
        filename=filename,
        source_format=fmt,
        row_count=0,
        rejected_count=rejected,
    )
    db.add(batch)
    db.flush()

    to_insert: list[CallDetailRecord] = []
    skipped_dups = 0
    for row in df_clean.to_dicts():
        cid = row["call_id"]
        if cid in existing_ids:
            skipped_dups += 1
            continue
        ts = _parse_ts(row["timestamp"])
        if ts is None:
            rejected += 1
            continue
        status = _normalize_status(row["call_status"])
        fcode = row["failure_code"] or ("NONE" if status == "COMPLETED" else "ERR_UNSPECIFIED")
        if status == "COMPLETED":
            fcode = "NONE"
        existing_ids.add(cid)
        to_insert.append(
            CallDetailRecord(
                batch_id=batch.id,
                call_id=cid,
                timestamp=ts,
                source=row["source"] or "UNKNOWN",
                destination=row["destination"] or "UNKNOWN",
                cell_tower_id=row["cell_tower_id"],
                call_duration=float(row["call_duration"]),
                call_status=status,
                failure_code=fcode.upper(),
            )
        )

    db.bulk_save_objects(to_insert)
    batch.row_count = len(to_insert)
    batch.rejected_count = rejected
    db.commit()

    return IngestionResult(
        batch_id=batch.id,
        dataset_type="cdr",
        filename=filename,
        source_format=fmt,
        ingested_rows=len(to_insert),
        rejected_rows=rejected,
        skipped_duplicates=skipped_dups,
    )


def ingest_network_bytes(db: Session, content: bytes, filename: str) -> IngestionResult:
    df, fmt = _read_bytes_to_polars(content, filename)
    missing = NET_REQUIRED_COLS - set(df.columns)
    if missing:
        raise ValueError(f"Missing required network counter columns: {sorted(missing)}")

    df_clean = (
        df.with_columns(
            pl.col("cell_tower_id").cast(pl.Utf8).str.strip_chars().str.to_uppercase(),
            pl.col("cpu_utilization").cast(pl.Float64, strict=False).clip(0.0, 100.0),
            pl.col("memory_utilization").cast(pl.Float64, strict=False).clip(0.0, 100.0),
            pl.col("network_throughput").cast(pl.Float64, strict=False).clip(lower_bound=0.0),
            pl.col("latency").cast(pl.Float64, strict=False).clip(lower_bound=0.0),
            pl.col("packet_loss").cast(pl.Float64, strict=False).clip(0.0, 100.0),
            pl.col("call_drop_rate").cast(pl.Float64, strict=False).clip(0.0, 100.0),
            pl.col("network_availability").cast(pl.Float64, strict=False).clip(0.0, 100.0),
        )
        .drop_nulls(subset=list(NET_REQUIRED_COLS))
        .unique(subset=["cell_tower_id", "timestamp"], keep="first")
    )

    rejected = max(0, df.height - df_clean.height)
    existing_keys = {
        (r[0], r[1].replace(tzinfo=timezone.utc) if r[1].tzinfo is None else r[1])
        for r in db.execute(
            select(NetworkCounterRecord.cell_tower_id, NetworkCounterRecord.timestamp)
        ).all()
    }

    batch = IngestionBatch(
        dataset_type="network_counters",
        filename=filename,
        source_format=fmt,
        row_count=0,
        rejected_count=rejected,
    )
    db.add(batch)
    db.flush()

    to_insert: list[NetworkCounterRecord] = []
    skipped_dups = 0
    for row in df_clean.to_dicts():
        ts = _parse_ts(row["timestamp"])
        if ts is None:
            rejected += 1
            continue
        key = (row["cell_tower_id"], ts)
        if key in existing_keys:
            skipped_dups += 1
            continue
        existing_keys.add(key)
        to_insert.append(
            NetworkCounterRecord(
                batch_id=batch.id,
                timestamp=ts,
                cell_tower_id=row["cell_tower_id"],
                cpu_utilization=float(row["cpu_utilization"]),
                memory_utilization=float(row["memory_utilization"]),
                network_throughput=float(row["network_throughput"]),
                latency=float(row["latency"]),
                packet_loss=float(row["packet_loss"]),
                call_drop_rate=float(row["call_drop_rate"]),
                network_availability=float(row["network_availability"]),
            )
        )

    db.bulk_save_objects(to_insert)
    batch.row_count = len(to_insert)
    batch.rejected_count = rejected
    db.commit()

    return IngestionResult(
        batch_id=batch.id,
        dataset_type="network_counters",
        filename=filename,
        source_format=fmt,
        ingested_rows=len(to_insert),
        rejected_rows=rejected,
        skipped_duplicates=skipped_dups,
    )
