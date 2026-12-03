from __future__ import annotations

import html
import json
from typing import Any

from sqlalchemy.orm import Session

from .db import IncidentReport
from .extensions import extension_registry


def save_incident_report(
    db: Session,
    *,
    module: str,
    title: str,
    severity: str,
    ai_provider: str,
    ai_model: str,
    summary: str,
    payload: dict[str, Any],
    markdown_report: str,
) -> IncidentReport:
    record = IncidentReport(
        module=module,
        title=title,
        severity=severity,
        ai_provider=ai_provider,
        ai_model=ai_model,
        summary=summary,
        payload_json=json.dumps(payload),
        markdown_report=markdown_report,
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    event_payload = {"report_id": record.id, "module": module, "severity": severity, "summary": summary, **payload}
    if module == "call_rca":
        extension_registry.emit_rca_completed(event_payload)
    else:
        extension_registry.emit_network_report_completed(event_payload)
    return record


def render_report_html(report: IncidentReport) -> str:
    escaped_md = html.escape(report.markdown_report)
    escaped_title = html.escape(report.title)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>{escaped_title}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1.25rem; color: #0f172a; line-height: 1.6; }}
    header {{ border-bottom: 2px solid #e2e8f0; padding-bottom: 1rem; margin-bottom: 1.5rem; }}
    .meta {{ color: #475569; font-size: 0.9rem; }}
    pre {{ white-space: pre-wrap; background: #f8fafc; border: 1px solid #e2e8f0; padding: 1.25rem; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 0.92rem; }}
  </style>
</head>
<body>
  <header>
    <h1>{escaped_title}</h1>
    <div class="meta">Module: {html.escape(report.module)} | Severity: {html.escape(report.severity)} | AI: {html.escape(report.ai_provider)} ({html.escape(report.ai_model)}) | Generated: {report.created_at.isoformat()}</div>
  </header>
  <pre>{escaped_md}</pre>
</body>
</html>
"""
