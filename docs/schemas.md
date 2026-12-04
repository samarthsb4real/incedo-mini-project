# TelecomOps AI — Public Dataset Schemas & KPI Definitions

## 1. Module A: VoIP SBC Call Detail Records (CDR)

**Public Dataset:** [mpruna/CDR-Based-Telecom-Service-Assement](https://github.com/mpruna/CDR-Based-Telecom-Service-Assement) (`data/public/voip_cdr_public.csv`, 5,000 real VoIP SBC rows).

Both **raw VoIP SBC CDR CSVs** and **normalized CDR CSV/JSON** files are supported.

| Raw VoIP SBC Column | Normalized Field | Description |
|---|---|---|
| `Record_Id` | `call_id` | Unique call session record identifier |
| `Date` + `Time` | `timestamp` | UTC ISO-8601 session timestamp |
| `Ingress-SBC` | `cell_tower_id` | Ingress Session Border Controller site (`Lon-Site`, `Fran-Site`, `Mia-Site`, `WaDC-Site`) |
| `Egress-SBC` | `egress_node` | Egress SBC site |
| `Originating-Trunk-Group` | `source` | Originating SIP trunk (`eu-trunk`, `es-trunk`, `TG0`..`TG6`) |
| `Terminating-Trunk-Group` | `destination` | Terminating SIP trunk |
| `PostDialDelay` | `post_dial_delay_ms` | Call setup post-dial delay in milliseconds |
| `Sip-Status` | `sip_status` | SIP response code (`200`, `404`, `480`, `484`, `486`, `487`, `500`, `0`) |
| `Disconnect-Cause` | `disconnect_cause` | ITU-T Q.850 disconnect cause (`1`, `3`, `16`, `17`, `18`, `19`, `20`, `21`, `28`, `31`, `102`, `127`) |
| `Session-Disposition` | `call_status` | Mapped disposition (`COMPLETED`, `DROPPED`, `FAILED`, `BUSY`, `NO_ANSWER`) |
| `Calling/Called-RTP-Packets-Lost` | `rtp_packets_lost` | Sum of lost RTP media packets |
| `Calling/Called-RTP-Avg-Jitter` | `rtp_jitter_ms` | Peak average RTP jitter (ms) |
| `Calling/Called-MOS` | `mos_score` | Mean Opinion Score scaled 0.0–4.4 |
| `Calling/Called-R-Factor` | `r_factor` | Voice quality R-Factor |

### Module A Core KPIs
- **Answered / Success Rate (ASR)**, **Setup Failure Rate**, **Drop Rate**, **Mean & P95 Post-Dial Delay (ms)**
- **Media Degraded Rate**: % of calls with `MOS < 3.6`, `RTP Packets Lost >= 10`, or `Jitter >= 8 ms`
- **SIP & Q.850 Cause Breakdown** and **Trunk-Pair Failure Rates**

---

## 2. Module B: Network Operator KPIs Time Series

**Public Dataset:** [Network Operator KPIs Time Series Dataset (Zenodo 8147768)](https://zenodo.org/records/8147768) (`data/public/network_operator_kpis.csv`, 150,332 rows across 14 operator nodes `r1`–`r14` at 5-minute intervals, with documented ground-truth incidents in `data/public/network_operator_incidents.json`).

| Column | Type | Description |
|---|---|---|
| `timestamp` | ISO-8601 UTC datetime | 5-minute measurement timestamp |
| `step_index` | integer | Sequential 5-minute interval index (`0..10737`) |
| `node_id` | string | Operator measurement node (`r1`–`r14`) |
| `kpi_name` | string | KPI category (`internet`, `sessions`, `vpn`, `downstream`) |
| `kpi_value` | float | Scaled operator counter value (`0–1000`) |

*(Wide CSVs containing `timestamp`, `node_id`/`cell_tower_id`, and multiple numeric metric columns are also automatically unpivoted via Polars on ingestion.)*

### Module B Anomaly Methods
- **Rolling MAD Z-Score & Interval-Delta Spike Detection** (contiguous incident windows)
- **Sustained Level-Shift Detector** (rolling mean shift vs global baseline)
- **Scikit-learn `IsolationForest`** on `[kpi_value, residual_from_median, delta, rolling_std]`
- **Cross-Node Pearson Correlation Matrix** across `r1`–`r14`
