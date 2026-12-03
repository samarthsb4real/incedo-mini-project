from __future__ import annotations

import ctypes
import json
import tempfile
import time
from pathlib import Path
from typing import Any

from .config import settings

CALLLOG_MAX_STR = 64
CALLLOG_MAX_TOWERS = 128
CALLLOG_MAX_CODES = 64
CALLLOG_MAX_HOURS = 72
CALLLOG_MAX_FINDINGS = 32
CALLLOG_JSON_CAP = 32768
CALLLOG_TEXT_CAP = 16384


class CCallRecord(ctypes.Structure):
    _fields_ = [
        ("call_id", ctypes.c_char * CALLLOG_MAX_STR),
        ("timestamp", ctypes.c_char * 32),
        ("epoch_sec", ctypes.c_int64),
        ("source", ctypes.c_char * CALLLOG_MAX_STR),
        ("destination", ctypes.c_char * CALLLOG_MAX_STR),
        ("cell_tower_id", ctypes.c_char * CALLLOG_MAX_STR),
        ("call_duration", ctypes.c_double),
        ("status", ctypes.c_int),
        ("failure_code", ctypes.c_char * CALLLOG_MAX_STR),
    ]


class CCallDataset(ctypes.Structure):
    _fields_ = [
        ("records", ctypes.POINTER(CCallRecord)),
        ("count", ctypes.c_size_t),
        ("capacity", ctypes.c_size_t),
        ("invalid_rows", ctypes.c_size_t),
    ]


class CTowerStats(ctypes.Structure):
    _fields_ = [
        ("cell_tower_id", ctypes.c_char * CALLLOG_MAX_STR),
        ("total_calls", ctypes.c_size_t),
        ("completed_calls", ctypes.c_size_t),
        ("dropped_calls", ctypes.c_size_t),
        ("failed_calls", ctypes.c_size_t),
        ("busy_calls", ctypes.c_size_t),
        ("no_answer_calls", ctypes.c_size_t),
        ("total_duration", ctypes.c_double),
        ("avg_duration", ctypes.c_double),
        ("success_rate", ctypes.c_double),
        ("drop_rate", ctypes.c_double),
        ("failure_rate", ctypes.c_double),
        ("problem_rate", ctypes.c_double),
        ("z_score_anomaly", ctypes.c_double),
        ("is_anomalous", ctypes.c_int),
    ]


class CFailureCodeStat(ctypes.Structure):
    _fields_ = [
        ("failure_code", ctypes.c_char * CALLLOG_MAX_STR),
        ("count", ctypes.c_size_t),
        ("pct_of_failures", ctypes.c_double),
    ]


class CHourlyBucket(ctypes.Structure):
    _fields_ = [
        ("hour_label", ctypes.c_char * 20),
        ("total_calls", ctypes.c_size_t),
        ("problem_calls", ctypes.c_size_t),
        ("problem_rate", ctypes.c_double),
    ]


class CCallSummary(ctypes.Structure):
    _fields_ = [
        ("total_calls", ctypes.c_size_t),
        ("completed_calls", ctypes.c_size_t),
        ("dropped_calls", ctypes.c_size_t),
        ("failed_calls", ctypes.c_size_t),
        ("busy_calls", ctypes.c_size_t),
        ("no_answer_calls", ctypes.c_size_t),
        ("success_rate", ctypes.c_double),
        ("drop_rate", ctypes.c_double),
        ("failure_rate", ctypes.c_double),
        ("avg_duration", ctypes.c_double),
        ("towers", CTowerStats * CALLLOG_MAX_TOWERS),
        ("tower_count", ctypes.c_size_t),
        ("failure_codes", CFailureCodeStat * CALLLOG_MAX_CODES),
        ("failure_code_count", ctypes.c_size_t),
        ("hourly", CHourlyBucket * CALLLOG_MAX_HOURS),
        ("hour_count", ctypes.c_size_t),
    ]


class CRcaFinding(ctypes.Structure):
    _fields_ = [
        ("cell_tower_id", ctypes.c_char * CALLLOG_MAX_STR),
        ("severity", ctypes.c_char * 16),
        ("primary_failure_code", ctypes.c_char * CALLLOG_MAX_STR),
        ("total_calls", ctypes.c_size_t),
        ("problem_calls", ctypes.c_size_t),
        ("failure_rate", ctypes.c_double),
        ("drop_rate", ctypes.c_double),
        ("z_score", ctypes.c_double),
        ("probable_cause", ctypes.c_char * 512),
        ("recommended_action", ctypes.c_char * 512),
    ]


class CRcaReport(ctypes.Structure):
    _fields_ = [
        ("findings", CRcaFinding * CALLLOG_MAX_FINDINGS),
        ("finding_count", ctypes.c_size_t),
        ("evidence_json", ctypes.c_char * CALLLOG_JSON_CAP),
        ("ai_narrative", ctypes.c_char * CALLLOG_TEXT_CAP),
        ("used_ai_backend", ctypes.c_int),
    ]


class CCallLogBridge:
    """Thin ctypes wrapper around the native C99 `libcalllog.so` library."""

    def __init__(self, lib_path: str | Path | None = None) -> None:
        self.lib_path = Path(lib_path or settings.c_lib_path)
        self._lib: ctypes.CDLL | None = None
        if self.lib_path.exists():
            lib = ctypes.CDLL(str(self.lib_path))
            lib.calllog_dataset_create.argtypes = [ctypes.c_size_t]
            lib.calllog_dataset_create.restype = ctypes.POINTER(CCallDataset)

            lib.calllog_dataset_free.argtypes = [ctypes.POINTER(CCallDataset)]
            lib.calllog_dataset_free.restype = None

            lib.calllog_dataset_append.argtypes = [
                ctypes.POINTER(CCallDataset),
                ctypes.POINTER(CCallRecord),
            ]
            lib.calllog_dataset_append.restype = ctypes.c_int

            lib.calllog_load_csv.argtypes = [
                ctypes.c_char_p,
                ctypes.POINTER(ctypes.POINTER(CCallDataset)),
            ]
            lib.calllog_load_csv.restype = ctypes.c_int

            lib.calllog_parse_status.argtypes = [ctypes.c_char_p]
            lib.calllog_parse_status.restype = ctypes.c_int

            lib.calllog_analyze.argtypes = [
                ctypes.POINTER(CCallDataset),
                ctypes.POINTER(CCallSummary),
            ]
            lib.calllog_analyze.restype = ctypes.c_int

            lib.calllog_investigate.argtypes = [
                ctypes.POINTER(CCallDataset),
                ctypes.POINTER(CCallSummary),
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.POINTER(CRcaReport),
            ]
            lib.calllog_investigate.restype = ctypes.c_int

            lib.calllog_export_summary_json.argtypes = [
                ctypes.POINTER(CCallSummary),
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.calllog_export_summary_json.restype = ctypes.c_int

            lib.calllog_export_rca_json.argtypes = [
                ctypes.POINTER(CRcaReport),
                ctypes.c_char_p,
                ctypes.c_size_t,
            ]
            lib.calllog_export_rca_json.restype = ctypes.c_int
            self._lib = lib

    @property
    def available(self) -> bool:
        return self._lib is not None

    def analyze_csv(self, csv_path: str | Path) -> dict[str, Any]:
        if not self._lib:
            return {"available": False, "error": f"C library not found at {self.lib_path}"}
        t0 = time.perf_counter()
        ds_ptr = ctypes.POINTER(CCallDataset)()
        rc = self._lib.calllog_load_csv(str(csv_path).encode("utf-8"), ctypes.byref(ds_ptr))
        if rc != 0 or not ds_ptr:
            return {"available": True, "error": f"calllog_load_csv failed with code {rc}"}
        try:
            return self._run_summary_and_rca(ds_ptr, t0)
        finally:
            self._lib.calllog_dataset_free(ds_ptr)

    def analyze_records(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        if not self._lib:
            return {"available": False, "error": f"C library not found at {self.lib_path}"}
        t0 = time.perf_counter()
        ds_ptr = self._lib.calllog_dataset_create(max(len(rows), 16))
        if not ds_ptr:
            return {"available": True, "error": "Failed to allocate CCallDataset"}
        try:
            for r in rows:
                rec = CCallRecord()
                rec.call_id = str(r.get("call_id", ""))[:63].encode("utf-8")
                ts_val = r.get("timestamp", "")
                ts_str = ts_val.isoformat() if hasattr(ts_val, "isoformat") else str(ts_val)
                rec.timestamp = ts_str[:31].encode("utf-8")
                rec.source = str(r.get("source", ""))[:63].encode("utf-8")
                rec.destination = str(r.get("destination", ""))[:63].encode("utf-8")
                rec.cell_tower_id = str(r.get("cell_tower_id", "UNKNOWN"))[:63].encode("utf-8")
                rec.call_duration = float(r.get("call_duration", 0.0) or 0.0)
                status_bytes = str(r.get("call_status", "UNKNOWN")).encode("utf-8")
                rec.status = self._lib.calllog_parse_status(status_bytes)
                rec.failure_code = str(r.get("failure_code", "NONE"))[:63].encode("utf-8")
                self._lib.calllog_dataset_append(ds_ptr, ctypes.byref(rec))
            return self._run_summary_and_rca(ds_ptr, t0)
        finally:
            self._lib.calllog_dataset_free(ds_ptr)

    def _run_summary_and_rca(self, ds_ptr: Any, t0: float) -> dict[str, Any]:
        assert self._lib is not None
        summary = CCallSummary()
        rca = CRcaReport()
        self._lib.calllog_analyze(ds_ptr, ctypes.byref(summary))
        self._lib.calllog_investigate(ds_ptr, ctypes.byref(summary), None, None, ctypes.byref(rca))

        sum_buf = ctypes.create_string_buffer(CALLLOG_JSON_CAP)
        rca_buf = ctypes.create_string_buffer(CALLLOG_JSON_CAP)
        self._lib.calllog_export_summary_json(ctypes.byref(summary), sum_buf, CALLLOG_JSON_CAP)
        self._lib.calllog_export_rca_json(ctypes.byref(rca), rca_buf, CALLLOG_JSON_CAP)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "available": True,
            "lib_path": str(self.lib_path),
            "elapsed_ms": elapsed_ms,
            "summary": json.loads(sum_buf.value.decode("utf-8")),
            "c_rca": json.loads(rca_buf.value.decode("utf-8")),
        }


c_bridge = CCallLogBridge()
