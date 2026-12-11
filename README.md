# Operations AI Suite — TelecomOps AI & Autonomous DevSecOps Agent

Dual-workbench operations platform isolating two independent products behind an A/B launcher:
- **Track A · TelecomOps AI (Problem Statements 1 & 2):** Native **C99 Call Log Analyzer** (`libcalllog.so`) for VoIP SIP/Q.850 & voice-clarity root cause analysis, **Network KPI Anomaly Explorer** (150,332 operator metrics via Polars + rolling MAD Z-score + `IsolationForest`), multi-turn XAI Q&A, and Report Studio (`data/telecomops.db`).
- **Track B · Autonomous DevSecOps Agent (Problem Statement 3):** Decoupled ReAct tool-calling security & CI agent (`data/devsecops.db`) for secret scanning, C99/container posture audits, CI checks (`c_lib_test`, `pytest_suite`, `pip_check`), and gated unified-diff patching.

Powered by **Google Gemini** (`gemini-3.1-flash-lite` default with automatic failover across `gemini-flash-lite-latest`, `gemini-2.5-flash`, `gemini-3-flash-preview`, plus dataset-fingerprint report caching).

- **Demo Video:** [demo_walkthrough.mp4](demo_walkthrough.mp4)
- **Project Documentation (PDF):** [docs/TelecomOps_AI_Project_Documentation.pdf](docs/TelecomOps_AI_Project_Documentation.pdf)

---

## Public Datasets (`data/public/`)
- **Call Logs:** 5,000 VoIP SBC CDRs ([mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement))
- **Network Counters:** 150,332 operator KPI rows across 14 nodes ([Zenodo 8147768](https://zenodo.org/records/8147768)) + documented outage windows (`network_operator_incidents.json`)

Re-fetch datasets anytime:
```bash
.venv/bin/python data/fetch_public_datasets.py
```

---

## Run Locally with Docker (Recommended)
The multi-stage [Dockerfile](Dockerfile) compiles & tests the C99 library, installs pinned Python dependencies, embeds `data/public/`, and runs as non-root `appuser`.

1. Create `.env` (or pass `-e GEMINI_API_KEY=...` directly):
   ```env
   GEMINI_API_KEY=your-google-gemini-api-key
   GEMINI_MODEL=gemini-3.1-flash-lite
   ```
2. Build and run the container on `http://127.0.0.1:8010`:
   ```bash
   docker build -t telecomops-ai:latest .
   docker run -d --name telecomops-ai -p 8010:8000 --env-file .env telecomops-ai:latest
   ```
   *(Optional persistence across container restarts: add `-v $(pwd)/data:/app/data`, or set `-e TELECOMOPS_API_TOKEN=your-secret` to enforce API token auth on mutating/agent endpoints.)*
3. Verify container health:
   ```bash
   curl -s http://127.0.0.1:8010/api/v1/status
   ```
4. Stop / remove container:
   ```bash
   docker rm -f telecomops-ai
   ```

---

## Live Cloud Deployment Walkthrough (Docker Hosts)
Because this application bundles compiled native C99 (`libcalllog.so`), `675 MB` of Python data/ML libraries (`polars`, `pandas`, `scikit-learn`), SQLite storage, and SSE streaming, deploy via **Docker** on any container platform (Render, Hugging Face Spaces Docker, Railway, or Google Cloud Run — not Vercel Python Serverless).

### Option A — Render (Docker Web Service)
1. Push your repository to GitHub (`origin`: `https://github.com/<user>/incedo-mini-project`).
2. In **Render Dashboard → New → Web Service**, connect the GitHub repository and select **Docker** as the Runtime.
3. Under **Environment Variables**, add:
   - `GEMINI_API_KEY` = your Google Gemini API key
   - `GEMINI_MODEL` = `gemini-3.1-flash-lite`
   - *(Optional)* `TELECOMOPS_API_TOKEN` = secret admin token for public deployments
4. Click **Create Web Service**. Render builds [Dockerfile](Dockerfile), injects `$PORT`, and starts `uvicorn` automatically.

### Option B — Hugging Face Spaces (Free `CPU basic`: 2 vCPU, 16 GB RAM)
1. Create a new Space on **huggingface.co/spaces** choosing **Docker** SDK (`Blank`).
2. Add a YAML header at the top of the Space’s `README.md`:
   ```yaml
   ---
   title: TelecomOps AI
   sdk: docker
   app_port: 8000
   ---
   ```
3. Under **Space Settings → Variables and secrets**, add Secret `GEMINI_API_KEY` (and optional `GEMINI_MODEL=gemini-3.1-flash-lite`, `TELECOMOPS_API_TOKEN`).
4. Push this repository (`Dockerfile`, `.dockerignore`, `backend/`, `c_lib/`, `data/public/`) to the Space remote. On startup, `init_db()` and `_seed_public_if_empty()` populate the public datasets automatically.

### Option C — Google Cloud Run
```bash
gcloud run deploy telecomops-ai \
  --source . \
  --region us-central1 \
  --allow-unauthenticated \
  --memory 2Gi \
  --set-env-vars GEMINI_MODEL=gemini-3.1-flash-lite,GEMINI_API_KEY=your-gemini-key
```

---

## Run Without Docker & Tests
```bash
make -C c_lib clean all test
GEMINI_API_KEY="your-gemini-key" PYTHONPATH=backend .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8010
.venv/bin/pytest backend/tests -v
```
