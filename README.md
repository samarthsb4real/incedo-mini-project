# TelecomOps AI

Simple, local-first platform for **C99 Call Log Root Cause Analysis** and **AI Network KPI Anomaly Reporting**, using real public telecom datasets (`data/public/`).

## Public Datasets (`data/public/`)
- **Call Logs:** 5,000 real VoIP SBC CDRs ([mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement))
- **Network Counters:** 150,332 operator KPI rows across 14 nodes ([Zenodo 8147768](https://zenodo.org/records/8147768))

Re-fetch datasets anytime:
```bash
.venv/bin/python data/fetch_public_datasets.py
```

## Run (One Command)
```bash
PYTHONPATH=backend .venv/bin/uvicorn app.main:app --port 8000
```
Open **`http://127.0.0.1:8000`** (auto-loads the public datasets on first startup).

Optional live local LLM (uses `llama3.2` already installed or `qwen2.5:7b`; falls back deterministically if stopped):
```bash
ollama serve
```

## Standalone C99 CLI
```bash
./c_lib/calllog_cli data/public/voip_cdr_public.csv
```

## Tests
```bash
make -C c_lib test
.venv/bin/pytest backend/tests -v
```
