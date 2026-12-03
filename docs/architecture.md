# TelecomOps AI — System Architecture

## Overview

TelecomOps AI delivers two core modules built on shared ingestion, Polars/Pandas processing, statistical + Scikit-learn anomaly detection, SQLAlchemy storage (SQLite local / PostgreSQL Docker), and LangGraph + local Ollama AI orchestration, plus a clean extension boundary for Layer 3 (Autonomous DevSecOps AI Agent).

```
                 +----------------------------------+
                 |     Next.js + TypeScript UI      |
                 | Overview | Calls | Network | Rep |
                 +----------------+-----------------+
                                  | REST / JSON
                 +----------------v-----------------+
                 |         FastAPI Backend          |
                 |  Ingestion (Polars CSV / JSON)   |
                 +-------+------------------+-------+
                         |                  |
          +--------------v----+       +-----v----------------+
          | Module A: Call    |       | Module B: Network    |
          | Intelligence      |       | Counter Analytics    |
          | - C99 libcalllog  |       | - Polars + Pandas    |
          | - Burst detection |       | - Thresholds/Z-score |
          | - Counter join    |       | - IsolationForest    |
          +--------------+----+       +-----+----------------+
                         |                  |
                 +-------v------------------v-------+
                 |   LangGraph AI Orchestrator      |
                 |  Local Ollama (Qwen / Llama3.2)  |
                 |  + Deterministic Fallback Engine |
                 +----------------+-----------------+
                                  |
                 +----------------v-----------------+
                 | Extension Registry (Layer 3 Hook)|
                 |  devsecops-autonomous-agent      |
                 +----------------------------------+
```

## Module 1 / Priority #1: C99 Call Log Library (`c_lib/`)
- Compiled into `libcalllog.so` (loaded by Python via `ctypes`), `libcalllog.a`, and standalone `calllog_cli`.
- Parses CSV CDRs, computes ASR / Drop Rate / Failure Rate / ACD, performs per-tower z-score anomaly detection, and exports structured RCA JSON.
- Includes both a pluggable `CallLogAiCallback` C callback and `calllog_investigate_ollama()` over POSIX TCP sockets.

## Layer 3 Extension Point (`backend/app/extensions/base.py`)
Future DevSecOps autonomous agents implement `AutonomousExtension` (`on_rca_completed`, `on_network_report_completed`) and register into `extension_registry`, receiving full structured incident payloads without modifying core analytics pipelines.
