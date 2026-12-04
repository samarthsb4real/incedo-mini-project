from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse, Response
from pydantic import BaseModel
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from .ai import ollama_status, run_call_rca, run_network_report
from .db import PUBLIC_DIR, CallSourceFile, NetworkKpi, Report, SessionLocal, get_db, init_db
from .engine import (
    c_engine_available,
    get_call_analytics,
    get_network_analytics,
    get_network_window,
    ingest_network_csv,
    register_cdr_file,
)

UPLOAD_DIR = PUBLIC_DIR.parent / "uploads"
STATIC_INDEX = Path(__file__).resolve().parents[1] / "static" / "index.html"


def _seed_public_if_empty(db: Session) -> dict[str, Any]:
    out: dict[str, Any] = {}
    cdr_path = PUBLIC_DIR / "voip_cdr_public.csv"
    net_path = PUBLIC_DIR / "network_operator_kpis.csv"
    if (db.scalar(select(func.count(CallSourceFile.id))) or 0) == 0 and cdr_path.exists():
        src = register_cdr_file(db, cdr_path)
        out["cdr_rows"] = src.row_count
    if (db.scalar(select(func.count(NetworkKpi.id))) or 0) == 0 and net_path.exists():
        out["network"] = ingest_network_csv(db, net_path.read_bytes())
    return out


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if os.getenv("AUTO_LOAD_PUBLIC", "true").lower() == "true":
        with SessionLocal() as db:
            _seed_public_if_empty(db)
    yield


app = FastAPI(title="TelecomOps AI", version="2.0.0", lifespan=lifespan)


class ActionReq(BaseModel):
    node_id: str | None = None
    use_ollama: bool = True


@app.get("/")
def index():
    return FileResponse(STATIC_INDEX)


@app.get("/api/v1/status")
def status(db: Session = Depends(get_db)) -> dict[str, Any]:
    ollama_ok, ollama_model = ollama_status()
    cdr_rows = db.scalar(select(func.sum(CallSourceFile.row_count))) or 0
    net_rows = db.scalar(select(func.count(NetworkKpi.id))) or 0
    rep_count = db.scalar(select(func.count(Report.id))) or 0
    return {
        "c_library_available": c_engine_available(),
        "ollama_available": ollama_ok,
        "ollama_model": ollama_model,
        "cdr_rows": int(cdr_rows),
        "network_rows": int(net_rows),
        "report_count": int(rep_count),
    }


@app.post("/api/v1/load-public")
def load_public(db: Session = Depends(get_db)) -> dict[str, Any]:
    return {"loaded": _seed_public_if_empty(db)}


@app.post("/api/v1/upload/cdrs")
async def upload_cdrs(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    dest = UPLOAD_DIR / Path(file.filename or "cdrs.csv").name
    dest.write_bytes(content)
    src = register_cdr_file(db, dest, dest.name)
    return {"filename": src.filename, "rows": src.row_count}


@app.post("/api/v1/upload/network")
async def upload_network(file: UploadFile = File(...), db: Session = Depends(get_db)) -> dict[str, Any]:
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="Empty file")
    try:
        return ingest_network_csv(db, content)
    except ValueError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


@app.get("/api/v1/calls")
def calls(node_id: str | None = Query(default=None), db: Session = Depends(get_db)) -> dict[str, Any]:
    return get_call_analytics(db, node_id)


@app.post("/api/v1/calls/investigate")
def investigate(req: ActionReq, db: Session = Depends(get_db)) -> dict[str, Any]:
    rep = run_call_rca(db, req.node_id, req.use_ollama)
    return {"id": rep.id, "title": rep.title, "severity": rep.severity, "ai_provider": rep.ai_provider, "markdown": rep.markdown, "payload": json.loads(rep.payload_json)}


@app.get("/api/v1/network")
def network(node_id: str | None = Query(default=None), db: Session = Depends(get_db)) -> dict[str, Any]:
    return get_network_analytics(db, node_id)


@app.get("/api/v1/network/window")
def network_window(
    node_id: str = Query(...),
    start_step: int = Query(...),
    end_step: int = Query(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return get_network_window(db, node_id, start_step, end_step)


@app.post("/api/v1/network/report")
def network_report(req: ActionReq, db: Session = Depends(get_db)) -> dict[str, Any]:
    rep = run_network_report(db, req.node_id, req.use_ollama)
    return {"id": rep.id, "title": rep.title, "severity": rep.severity, "ai_provider": rep.ai_provider, "markdown": rep.markdown, "payload": json.loads(rep.payload_json)}


@app.get("/api/v1/calls/export-problems")
def export_problem_cdrs(node_id: str | None = Query(default=None), db: Session = Depends(get_db)) -> Response:
    src = db.scalars(select(CallSourceFile).order_by(CallSourceFile.id.desc())).first()
    if not src or not Path(src.file_path).exists():
        raise HTTPException(status_code=404, detail="No CDR file loaded")
    import polars as pl
    df = pl.read_csv(src.file_path, ignore_errors=True)
    if node_id and "Ingress-SBC" in df.columns:
        df = df.filter(pl.col("Ingress-SBC") == node_id)
    if "Sip-Status" in df.columns:
        df = df.filter(
            pl.col("Sip-Status").cast(pl.Int64, strict=False).fill_null(0).is_in([404, 484, 487, 500, 503])
            | (pl.col("Calling-RTP-Packets-Lost").cast(pl.Float64, strict=False).fill_null(0) >= 10)
            | (pl.col("PostDialDelay").cast(pl.Float64, strict=False).fill_null(0) >= 800)
        )
    return PlainTextResponse(
        df.head(1000).write_csv(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="problem_cdrs.csv"'},
    )


@app.get("/api/v1/reports")
def list_reports(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(Report).order_by(desc(Report.created_at))).all()
    return [
        {
            "id": r.id,
            "module": r.module,
            "title": r.title,
            "severity": r.severity,
            "ai_provider": r.ai_provider,
            "summary": r.summary,
            "markdown": r.markdown,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@app.get("/api/v1/reports/{report_id}/download")
def download_report(report_id: int, format: str = Query(default="md", pattern="^(md|json)$"), db: Session = Depends(get_db)) -> Response:
    r = db.get(Report, report_id)
    if not r:
        raise HTTPException(status_code=404, detail="Report not found")
    if format == "md":
        return PlainTextResponse(r.markdown, media_type="text/markdown", headers={"Content-Disposition": f'attachment; filename="report-{r.id}.md"'})
    return Response(content=r.payload_json, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="report-{r.id}.json"'})
