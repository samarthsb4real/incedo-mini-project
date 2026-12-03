# TelecomOps AI

100% free, local-first platform for **Call Log Root Cause Analysis (C99 + LangGraph)** and **Network Counter Analytics & AI Anomaly Reporting**.

## Modules Implemented
1. **Module A — Call Intelligence & Root Cause Analysis**
   - Native C99 shared library (`c_lib/libcalllog.so`) + CLI (`calllog_cli`) for high-speed CDR parsing, KPI calculation, z-score tower anomaly detection, and C-level AI/Ollama investigation hooks.
   - Python/Polars + Scikit-learn `IsolationForest` time-window burst detection & cross-correlation with network counters.
   - LangGraph + local Ollama (`qwen2.5:7b` or installed local model such as `llama3.2`, with deterministic analytical fallback).
2. **Module B — Network Performance Analytics & Reporting**
   - Polars + Pandas + Scikit-learn analytics for trends, KPI threshold violations, sudden metric fluctuations, congestion events, and multivariate anomaly clusters.
   - Automated Markdown, HTML, and JSON report generation.
3. **Extended Layer Hook (Point #3)**
   - `backend/app/extensions/base.py` exposes `AutonomousExtension` & `extension_registry` (`GET /api/v1/extensions`) for attaching an autonomous DevSecOps AI agent later.

## Quick Start (Local, Zero Paid Dependencies)

### 1. Build & test the C99 library
```bash
make -C c_lib all test
./c_lib/calllog_cli data/samples/cdr_sample.csv
```

### 2. Run Backend Tests & API
```bash
.venv/bin/pytest backend/tests -v
PYTHONPATH=backend .venv/bin/uvicorn app.main:app --reload --port 8000
```

### 3. Run Frontend Dashboard
```bash
cd frontend && npm run dev
```
Open `http://localhost:3000`, click **Load Sample Data**, and explore **Overview**, **Call Log Analysis**, **Network Analytics**, and **AI Reports**.

### 4. Docker Compose (PostgreSQL + Backend + Frontend)
```bash
docker compose up --build
```

## Documentation
- [Data Schemas & KPIs](docs/schemas.md)
- [Architecture & Layer 3 Extension Guide](docs/architecture.md)
