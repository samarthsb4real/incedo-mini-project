from __future__ import annotations

import json
from contextlib import asynccontextmanager
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .ai_orchestrator import _resolve_ollama_model, run_call_rca_workflow, run_network_report_workflow
from .analytics_calls import compute_call_analytics
from .analytics_network import compute_network_analytics
from .c_bridge import c_bridge
from .config import SAMPLES_DIR, settings
from .db import (
    CallDetailRecord,
    IncidentReport,
    IngestionBatch,
    NetworkCounterRecord,
    SessionLocal,
    get_db,
    init_db,
)
from .extensions import extension_registry
from .ingestion import ingest_cdr_bytes, ingest_network_bytes
from .reporting import render_report_html, save_incident_report
from .schemas import (
    IngestionResult,
    InvestigateRequest,
    NetworkReportRequest,
    ReportDetailOut,
    ReportSummaryOut,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if settings.auto_seed_samples:
        with SessionLocal() as db:
            if (db.scalar(select(func.count(CallDetailRecord.id))) or 0) == 0:
                cdr_path = SAMPLES_DIR / "cdr_sample.csv"
                if cdr_path.exists():
                    ingest_cdr_bytes(db, cdr_path.read_bytes(), cdr_path.name)
            if (db.scalar(select(func.count(NetworkCounterRecord.id))) or 0) == 0:
                net_path = SAMPLES_DIR / "network_counters_sample.csv"
                if net_path.exists():
                    ingest_network_bytes(db, net_path.read_bytes(), net_path.name)
    yield


app = FastAPI(title=settings.app_name, version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
def health() -> dict[str, Any]:
    ollama_ok, ollama_model = _resolve_ollama_model()
    return {
        "status": "ok",
        "app": settings.app_name,
        "c_library_available": c_bridge.available,
        "ollama_available": ollama_ok,
        "ollama_model": ollama_model,
    }


@app.post("/api/v1/ingest/cdrs", response_model=IngestionResult)
async def upload_cdrs(file: UploadFile = File(...), db: Session = Depends(get_db)) -> IngestionResult:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded CDR file is empty.")
    try:
        return ingest_cdr_bytes(db, content, file.filename or "cdrs.csv")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/ingest/network", response_model=IngestionResult)
async def upload_network_counters(
    file: UploadFile = File(...), db: Session = Depends(get_db)
) -> IngestionResult:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Uploaded network counter file is empty.")
    try:
        return ingest_network_bytes(db, content, file.filename or "network_counters.csv")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/ingest/load-samples")
def load_sample_datasets(db: Session = Depends(get_db)) -> dict[str, Any]:
    cdr_path = SAMPLES_DIR / "cdr_sample.csv"
    net_path = SAMPLES_DIR / "network_counters_sample.csv"
    if not cdr_path.exists() or not net_path.exists():
        raise HTTPException(status_code=404, detail="Sample datasets not found in data/samples/.")
    cdr_res = ingest_cdr_bytes(db, cdr_path.read_bytes(), cdr_path.name)
    net_res = ingest_network_bytes(db, net_path.read_bytes(), net_path.name)
    return {"cdr_ingestion": cdr_res.model_dump(), "network_ingestion": net_res.model_dump()}


@app.get("/api/v1/overview")
def get_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    cdr_count = db.scalar(select(func.count(CallDetailRecord.id))) or 0
    net_count = db.scalar(select(func.count(NetworkCounterRecord.id))) or 0
    batch_count = db.scalar(select(func.count(IngestionBatch.id))) or 0
    report_count = db.scalar(select(func.count(IncidentReport.id))) or 0

    calls_data = compute_call_analytics(db)
    net_data = compute_network_analytics(db)
    ollama_ok, ollama_model = _resolve_ollama_model()

    recent_reports = db.scalars(
        select(IncidentReport).order_by(desc(IncidentReport.created_at)).limit(5)
    ).all()

    return {
        "counts": {
            "cdr_records": cdr_count,
            "network_records": net_count,
            "ingestion_batches": batch_count,
            "reports_generated": report_count,
        },
        "infrastructure": {
            "c_library_available": c_bridge.available,
            "c_engine_elapsed_ms": calls_data.get("c_engine", {}).get("elapsed_ms"),
            "ollama_available": ollama_ok,
            "ollama_model": ollama_model,
        },
        "call_kpis": calls_data.get("kpis", {}),
        "network_kpis": net_data.get("kpis", {}),
        "top_call_anomalies": calls_data.get("burst_anomalies", [])[:5],
        "top_network_anomalies": net_data.get("ml_anomalies", [])[:5],
        "congestion_events": net_data.get("congestion_events", []),
        "recent_reports": [
            {
                "id": r.id,
                "module": r.module,
                "title": r.title,
                "severity": r.severity,
                "ai_provider": r.ai_provider,
                "ai_model": r.ai_model,
                "created_at": r.created_at.isoformat(),
            }
            for r in recent_reports
        ],
    }


@app.get("/api/v1/calls/analytics")
def get_call_analytics(
    cell_tower_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return compute_call_analytics(db, cell_tower_id)


@app.post("/api/v1/calls/investigate")
def investigate_call_failures(
    req: InvestigateRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = run_call_rca_workflow(db, cell_tower_id=req.cell_tower_id, use_ollama=req.use_ollama)
    out = result["rca_output"]
    title = (
        f"Call Failure RCA — {req.cell_tower_id.upper()}"
        if req.cell_tower_id
        else "Fleet-Wide Call Failure Root Cause Analysis"
    )
    saved = save_incident_report(
        db,
        module="call_rca",
        title=title,
        severity=out.get("severity", "INFO"),
        ai_provider=result["ai_provider"],
        ai_model=result["ai_model"],
        summary=out.get("executive_summary", ""),
        payload=out,
        markdown_report=result["markdown_report"],
    )
    return {
        "report_id": saved.id,
        "module": saved.module,
        "title": saved.title,
        "severity": saved.severity,
        "ai_provider": saved.ai_provider,
        "ai_model": saved.ai_model,
        "rca": out,
        "markdown_report": result["markdown_report"],
    }


@app.get("/api/v1/network/analytics")
def get_network_analytics(
    cell_tower_id: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return compute_network_analytics(db, cell_tower_id)


@app.post("/api/v1/network/report")
def generate_network_report(
    req: NetworkReportRequest,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = run_network_report_workflow(db, cell_tower_id=req.cell_tower_id, use_ollama=req.use_ollama)
    payload = result["report_payload"]
    title = (
        f"Network Analytics & Anomaly Report — {req.cell_tower_id.upper()}"
        if req.cell_tower_id
        else "Fleet Network Performance & Anomaly Report"
    )
    saved = save_incident_report(
        db,
        module="network_report",
        title=title,
        severity=payload.get("severity", "INFO"),
        ai_provider=result["ai_provider"],
        ai_model=result["ai_model"],
        summary=payload.get("performance_summary", ""),
        payload=payload,
        markdown_report=result["markdown_report"],
    )
    return {
        "report_id": saved.id,
        "module": saved.module,
        "title": saved.title,
        "severity": saved.severity,
        "ai_provider": saved.ai_provider,
        "ai_model": saved.ai_model,
        "report": payload,
        "markdown_report": result["markdown_report"],
    }


@app.get("/api/v1/reports", response_model=list[ReportSummaryOut])
def list_reports(
    module: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[ReportSummaryOut]:
    stmt = select(IncidentReport).order_by(desc(IncidentReport.created_at))
    if module:
        stmt = stmt.where(IncidentReport.module == module)
    rows = db.scalars(stmt).all()
    return [
        ReportSummaryOut(
            id=r.id,
            module=r.module,
            title=r.title,
            severity=r.severity,
            ai_provider=r.ai_provider,
            ai_model=r.ai_model,
            summary=r.summary,
            created_at=r.created_at,
        )
        for r in rows
    ]


@app.get("/api/v1/reports/{report_id}", response_model=ReportDetailOut)
def get_report(report_id: int, db: Session = Depends(get_db)) -> ReportDetailOut:
    r = db.get(IncidentReport, report_id)
    if not r:
        raise HTTPException(status_code=404, detail="Report not found.")
    return ReportDetailOut(
        id=r.id,
        module=r.module,
        title=r.title,
        severity=r.severity,
        ai_provider=r.ai_provider,
        ai_model=r.ai_model,
        summary=r.summary,
        created_at=r.created_at,
        payload=json.loads(r.payload_json),
        markdown_report=r.markdown_report,
    )


@app.get("/api/v1/reports/{report_id}/download")
def download_report(
    report_id: int,
    format: str = Query(default="md", pattern="^(md|html|json)$"),
    db: Session = Depends(get_db),
) -> Response:
    r = db.get(IncidentReport, report_id)
    if not r:
        raise HTTPException(status_code=404, detail="Report not found.")
    if format == "md":
        return PlainTextResponse(
            r.markdown_report,
            media_type="text/markdown",
            headers={"Content-Disposition": f'attachment; filename="report-{r.id}.md"'},
        )
    if format == "html":
        return HTMLResponse(
            render_report_html(r),
            headers={"Content-Disposition": f'attachment; filename="report-{r.id}.html"'},
        )
    return Response(
        content=json.dumps(
            {
                "id": r.id,
                "module": r.module,
                "title": r.title,
                "severity": r.severity,
                "ai_provider": r.ai_provider,
                "ai_model": r.ai_model,
                "created_at": r.created_at.isoformat(),
                "payload": json.loads(r.payload_json),
            },
            indent=2,
        ),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="report-{r.id}.json"'},
    )


@app.get("/api/v1/extensions")
def list_extensions() -> dict[str, Any]:
    return {"extensions": extension_registry.list_extensions()}
