# Operations AI Suite — TelecomOps AI & Autonomous DevSecOps Agent

Dual-workbench operations console with a dedicated product launcher isolating:
- **Track A · TelecomOps AI (Statements 1 & 2):** Native **C99 Call Log Analyzer** (`libcalllog.so`) for SIP/Q.850 failure & voice-clarity root cause analysis, **150k-row Network KPI Anomaly Explorer** (Polars + MAD Z-score + IsolationForest), multi-turn XAI Q&A, and executive reporting stored in `data/telecomops.db`.
- **Track B · Autonomous DevSecOps Agent (Statement 3):** Independent ReAct tool-calling DevSecOps agent (`agent_actions` isolated in `data/devsecops.db`) for secret scanning, C/C++ & container posture audits, CI checks (`c_lib_test`, `pytest_suite`, `pip_check`), and human-in-the-loop unified-diff patching.

Powered strictly by **Google Gemini** (`gemini-2.5-flash` default or `gemini-3-flash-preview` selectable in Data Sources) with explicit error reporting when unconfigured or unreachable.

## Public Datasets (`data/public/`)
- **Call Logs:** 5,000 VoIP SBC CDRs ([mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement))
- **Network Counters:** 150,332 operator KPI rows across 14 nodes ([Zenodo 8147768](https://zenodo.org/records/8147768)) + labeled ground-truth outages (`network_operator_incidents.json`)

Re-fetch datasets anytime:
```bash
.venv/bin/python data/fetch_public_datasets.py
```

## Run
```bash
GEMINI_API_KEY="your-gemini-key" PYTHONPATH=backend .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8010
```
Open **`http://127.0.0.1:8010`** (auto-loads public datasets on first startup). Optionally set `TELECOMOPS_API_TOKEN` to enforce `X-API-Token` / `Bearer` authentication on mutating, AI, and agent endpoints, and `DEVSECOPS_ALLOWED_REPOS` to whitelist additional local repositories beyond the workspace root.

## Standalone C99 CLI
```bash
./c_lib/calllog_cli data/public/voip_cdr_public.csv
```
Pass `--ai` with `GEMINI_API_KEY` exported to invoke `gemini-2.5-flash` via `curl`.

## Tests
```bash
make -C c_lib clean all test
.venv/bin/pytest backend/tests -v
```
