# TelecomOps AI — Data Schemas & KPI Definitions

## 1. Module A: Call Detail Records (CDR) Schema

File formats supported: **CSV** and **JSON** (array of objects or JSON Lines).

| Column | Type | Required | Constraints / Allowed Values | Description |
|---|---|---|---|---|
| `call_id` | string | Yes | Unique non-empty identifier (e.g., `CDR-20261203-000001`) | Unique call session identifier |
| `timestamp` | ISO-8601 datetime | Yes | UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) | Call initiation timestamp |
| `source` | string | Yes | E.164 / MSISDN or SIP URI (e.g., `+919820100123`) | Originating subscriber/trunk |
| `destination` | string | Yes | E.164 / MSISDN or SIP URI | Terminating subscriber/trunk |
| `cell_tower_id` | string | Yes | Non-empty tower ID (e.g., `TOWER-MUM-04`) | Serving RAN cell tower / eNodeB / gNodeB |
| `call_duration` | float (seconds) | Yes | `>= 0.0` (0 for failed setup) | Active media duration in seconds |
| `call_status` | string (enum) | Yes | `COMPLETED`, `DROPPED`, `FAILED`, `BUSY`, `NO_ANSWER` | Final disposition of the call |
| `failure_code` | string | Conditional | `NONE` (if `COMPLETED`), else e.g. `SIP_503`, `SIP_408`, `ERR_RTP_TIMEOUT`, `ERR_HANDOVER_FAIL`, `ERR_CONGESTION`, `ERR_AUTH_FAIL` | Normalized protocol/RAN failure code |

### Module A Core KPIs
- **Total Calls**: Count of valid normalized CDR records.
- **Call Success Rate (ASR - Answer-Seizure Ratio)**: `COMPLETED / Total Calls * 100%`.
- **Call Drop Rate (CDR Drop %)**: `DROPPED / (COMPLETED + DROPPED) * 100%`.
- **Call Setup Failure Rate**: `FAILED / Total Calls * 100%`.
- **Average Call Duration (ACD)**: Mean `call_duration` across `COMPLETED` (and optionally `DROPPED`) calls.
- **Error Correlation Score**: Pearson/co-occurrence correlation between CDR failure bursts and co-temporal cell tower metric degradations.

---

## 2. Module B: Network Counters & Metrics Schema

File formats supported: **CSV** and **JSON** (array of objects or JSON Lines).

| Column | Type | Required | Constraints / Unit | Description |
|---|---|---|---|---|
| `timestamp` | ISO-8601 datetime | Yes | UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) | Counter sampling interval timestamp (e.g., 5-min bucket) |
| `cell_tower_id` | string | Yes | Non-empty tower ID (e.g., `TOWER-MUM-04`) | Cell tower / RAN node identifier |
| `cpu_utilization` | float | Yes | `0.0 - 100.0` (%) | Baseband/DU CPU load percentage |
| `memory_utilization` | float | Yes | `0.0 - 100.0` (%) | Node memory utilization percentage |
| `network_throughput` | float | Yes | `>= 0.0` (Mbps) | Aggregate backhaul/radio throughput |
| `latency` | float | Yes | `>= 0.0` (ms) | Mean user-plane / S1-U round-trip latency |
| `packet_loss` | float | Yes | `0.0 - 100.0` (%) | Backhaul / RAN packet loss percentage |
| `call_drop_rate` | float | Yes | `0.0 - 100.0` (%) | Counter-reported radio link failure / drop rate |
| `network_availability` | float | Yes | `0.0 - 100.0` (%) | Cell operational availability in interval |

### Module B Thresholds & Anomaly Criteria
| Metric | Warning Threshold | Critical Threshold | Anomaly Methods |
|---|---|---|---|
| `cpu_utilization` | `> 80%` | `> 92%` | Threshold + Z-score (`|z| >= 2.8`) + IsolationForest |
| `memory_utilization` | `> 82%` | `> 92%` | Threshold + Rolling trend slope |
| `latency` | `> 45 ms` | `> 85 ms` | Threshold + MAD/Z-score spike |
| `packet_loss` | `> 1.5%` | `> 4.0%` | Threshold + Sudden delta |
| `call_drop_rate` | `> 2.5%` | `> 6.0%` | Threshold + Cross-correlation with CDRs |
| `network_availability` | `< 99.0%` | `< 96.5%` | Threshold drop detection |
| `network_throughput` | `< 80 Mbps` (under load) | `< 35 Mbps` | Sudden drop / congestion correlation |
