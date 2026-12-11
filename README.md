# Operations AI Suite — TelecomOps AI & Autonomous DevSecOps Agent

Dual-workbench operations console with a launcher isolating:
- **Track A · TelecomOps AI (Statements 1 & 2):** C99 Call Log Analyzer (`libcalllog.so`) for SIP/Q.850 & voice-clarity root cause analysis, 150k-row Network KPI Anomaly Explorer (Polars + MAD Z-score + IsolationForest), multi-turn XAI Q&A, and executive reports (`data/telecomops.db`).
- **Track B · Autonomous DevSecOps Agent (Statement 3):** Independent ReAct tool-calling DevSecOps agent (`data/devsecops.db`) for secret scanning, C/C++ & container posture audits, CI checks, and gated unified-diff patching.

Powered by **Google Gemini** (`gemini-3.1-flash-lite` default with automatic failover and dataset-fingerprint report caching).

## Public Datasets (`data/public/`)
- **Call Logs:** 5,000 VoIP SBC CDRs ([mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement))
- **Network Counters:** 150,332 operator KPI rows across 14 nodes ([Zenodo 8147768](https://zenodo.org/records/8147768)) + documented outage windows (`network_operator_incidents.json`)

## Run & Test
```bash
GEMINI_API_KEY="your-gemini-key" PYTHONPATH=backend .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8010
```
Open `http://127.0.0.1:8010` (see [demo_walkthrough.mp4](demo_walkthrough.mp4)).

```bash
make -C c_lib clean all test && .venv/bin/pytest backend/tests -v
```
