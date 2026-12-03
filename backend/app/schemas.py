from __future__ import annotations

from datetime import datetime
from typing import Any
from pydantic import BaseModel, Field


class IngestionResult(BaseModel):
    batch_id: int
    dataset_type: str
    filename: str
    source_format: str
    ingested_rows: int
    rejected_rows: int
    skipped_duplicates: int = 0


class InvestigateRequest(BaseModel):
    cell_tower_id: str | None = Field(default=None, description="Optional tower filter")
    use_ollama: bool = Field(default=True, description="Use local Ollama if available")


class NetworkReportRequest(BaseModel):
    cell_tower_id: str | None = Field(default=None, description="Optional tower filter")
    use_ollama: bool = Field(default=True, description="Use local Ollama if available")


class ReportSummaryOut(BaseModel):
    id: int
    module: str
    title: str
    severity: str
    ai_provider: str
    ai_model: str
    summary: str
    created_at: datetime


class ReportDetailOut(ReportSummaryOut):
    payload: dict[str, Any]
    markdown_report: str
