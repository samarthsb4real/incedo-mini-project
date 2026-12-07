# TelecomOps AI

Local-first telecom operations platform combining a **C99 Call Log Root Cause Analyzer**, **AI Network KPI Anomaly Reporting**, and an **Autonomous DevSecOps Agent** powered by **Google Gemini Free Tier** (`gemini-2.5-flash` with deterministic offline fallback).

## Public Datasets (`data/public/`)
- **Call Logs:** 5,000 real VoIP SBC CDRs ([mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement))
- **Network Counters:** 150,332 operator KPI rows across 14 nodes ([Zenodo 8147768](https://zenodo.org/records/8147768))

Re-fetch datasets anytime:
```bash
.venv/bin/python data/fetch_public_datasets.py
```

## Run (One Command)
```bash
GEMINI_API_KEY="your-free-tier-key" PYTHONPATH=backend .venv/bin/uvicorn app.main:app --port 8010
```
Open **`http://127.0.0.1:8010`** (auto-loads the public datasets on first startup).
If `GEMINI_API_KEY` is omitted, you can also paste a session-only key inside **Data Sources**, or run offline using the built-in deterministic engine.

## Standalone C99 CLI
```bash
./c_lib/calllog_cli data/public/voip_cdr_public.csv
```
Pass `--ai` with `GEMINI_API_KEY` exported to enrich C99 CLI triage with `gemini-2.5-flash`.

## Tests
```bash
make -C c_lib test
.venv/bin/pytest backend/tests -v
```
