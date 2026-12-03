#!/usr/bin/env python3
"""Generate realistic sample CDR and Network Counter datasets for TelecomOps AI.

Creates:
  - data/samples/cdr_sample.csv
  - data/samples/cdr_sample.json
  - data/samples/network_counters_sample.csv
  - data/samples/network_counters_sample.json

Injects three realistic, correlated telecom incidents over a 24-hour window
across 12 cell towers so both statistical anomaly detectors and AI RCA
workflows have concrete, verifiable root causes to uncover.
"""

from __future__ import annotations

import csv
import json
import math
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

TOWERS = [
    "TOWER-MUM-01",
    "TOWER-MUM-02",
    "TOWER-MUM-04",  # Incident 1: Backhaul congestion + packet loss (14:00 - 16:30)
    "TOWER-DEL-01",
    "TOWER-DEL-02",  # Incident 2: Signaling / SIP gateway timeout (09:15 - 10:30)
    "TOWER-DEL-05",
    "TOWER-BLR-03",
    "TOWER-BLR-07",  # Incident 3: Memory leak + CPU saturation + availability dip (18:00 - 21:00)
    "TOWER-HYD-01",
    "TOWER-HYD-02",
    "TOWER-CHN-01",
    "TOWER-PUN-03",
]

START_TIME = datetime(2026, 12, 2, 0, 0, 0, tzinfo=timezone.utc)


def _incident_state(tower: str, ts: datetime) -> str | None:
    hour = ts.hour + ts.minute / 60.0
    if tower == "TOWER-MUM-04" and 14.0 <= hour < 16.5:
        return "backhaul_congestion"
    if tower == "TOWER-DEL-02" and 9.25 <= hour < 10.5:
        return "signaling_timeout"
    if tower == "TOWER-BLR-07" and 18.0 <= hour < 21.0:
        return "memory_exhaustion"
    return None


def generate_network_counters(rng: random.Random) -> list[dict]:
    rows: list[dict] = []
    # 24 hours at 5-minute intervals = 288 intervals per tower (3,456 rows total)
    for step in range(288):
        ts = START_TIME + timedelta(minutes=5 * step)
        diurnal = 0.5 + 0.5 * math.sin(((ts.hour - 6) / 24.0) * 2 * math.pi)
        for tower in TOWERS:
            incident = _incident_state(tower, ts)
            cpu = 28.0 + 26.0 * diurnal + rng.gauss(0, 3.2)
            mem = 44.0 + 10.0 * diurnal + rng.gauss(0, 2.0)
            throughput = 220.0 + 180.0 * diurnal + rng.gauss(0, 18.0)
            latency = 16.0 + 8.0 * diurnal + rng.gauss(0, 2.1)
            pkt_loss = max(0.02, 0.18 + 0.12 * diurnal + rng.gauss(0, 0.07))
            drop_rate = max(0.1, 0.55 + 0.35 * diurnal + rng.gauss(0, 0.18))
            avail = min(100.0, 99.95 + rng.gauss(0, 0.04))

            if incident == "backhaul_congestion":
                cpu += 32.0 + rng.uniform(4.0, 11.0)
                throughput = max(18.0, throughput * 0.19 + rng.gauss(0, 5.0))
                latency += 95.0 + rng.uniform(15.0, 45.0)
                pkt_loss += 6.2 + rng.uniform(1.0, 3.5)
                drop_rate += 11.5 + rng.uniform(1.5, 4.8)
                avail = 97.4 + rng.uniform(-0.8, 0.6)
            elif incident == "signaling_timeout":
                cpu += 24.0 + rng.uniform(3.0, 9.0)
                latency += 68.0 + rng.uniform(10.0, 30.0)
                pkt_loss += 2.6 + rng.uniform(0.5, 1.4)
                drop_rate += 5.4 + rng.uniform(0.8, 2.5)
                avail = 98.2 + rng.uniform(-0.5, 0.5)
            elif incident == "memory_exhaustion":
                progress = ((ts.hour + ts.minute / 60.0) - 18.0) / 3.0
                mem = min(98.5, 76.0 + 21.0 * progress + rng.gauss(0, 1.2))
                cpu = min(99.0, 68.0 + 26.0 * progress + rng.gauss(0, 2.2))
                throughput = max(32.0, throughput * (0.55 - 0.35 * progress))
                latency += 42.0 + 35.0 * progress
                pkt_loss += 2.1 + 2.8 * progress
                drop_rate += 4.5 + 6.5 * progress
                avail = max(92.0, 97.5 - 4.2 * progress)

            rows.append(
                {
                    "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "cell_tower_id": tower,
                    "cpu_utilization": round(max(1.0, min(100.0, cpu)), 2),
                    "memory_utilization": round(max(5.0, min(100.0, mem)), 2),
                    "network_throughput": round(max(5.0, throughput), 2),
                    "latency": round(max(3.0, latency), 2),
                    "packet_loss": round(max(0.0, min(100.0, pkt_loss)), 3),
                    "call_drop_rate": round(max(0.0, min(100.0, drop_rate)), 3),
                    "network_availability": round(max(0.0, min(100.0, avail)), 3),
                }
            )
    return rows


def generate_cdrs(rng: random.Random, total_calls: int = 3600) -> list[dict]:
    rows: list[dict] = []
    for idx in range(1, total_calls + 1):
        # Slightly higher call volume during daytime hours
        offset_sec = int(rng.triangular(0, 86399, 50400))
        ts = START_TIME + timedelta(seconds=offset_sec)
        tower = rng.choice(TOWERS)
        incident = _incident_state(tower, ts)

        src = f"+9198{rng.randint(10000000, 99999999)}"
        dst = f"+9197{rng.randint(10000000, 99999999)}"

        p = rng.random()
        if incident == "backhaul_congestion":
            if p < 0.36:
                status, code = "DROPPED", rng.choice(["ERR_RTP_TIMEOUT", "ERR_CONGESTION"])
                duration = round(rng.uniform(8.0, 65.0), 1)
            elif p < 0.64:
                status, code = "FAILED", rng.choice(["SIP_503", "ERR_CONGESTION"])
                duration = 0.0
            else:
                status, code = "COMPLETED", "NONE"
                duration = round(rng.uniform(25.0, 240.0), 1)
        elif incident == "signaling_timeout":
            if p < 0.45:
                status, code = "FAILED", rng.choice(["SIP_408", "ERR_SIGNALING_TIMEOUT"])
                duration = 0.0
            elif p < 0.62:
                status, code = "DROPPED", "ERR_HANDOVER_FAIL"
                duration = round(rng.uniform(5.0, 45.0), 1)
            else:
                status, code = "COMPLETED", "NONE"
                duration = round(rng.uniform(30.0, 260.0), 1)
        elif incident == "memory_exhaustion":
            if p < 0.32:
                status, code = "DROPPED", rng.choice(["ERR_NODE_OVERLOAD", "ERR_HANDOVER_FAIL"])
                duration = round(rng.uniform(10.0, 90.0), 1)
            elif p < 0.54:
                status, code = "FAILED", rng.choice(["SIP_503", "ERR_RESOURCE_EXHAUSTED"])
                duration = 0.0
            else:
                status, code = "COMPLETED", "NONE"
                duration = round(rng.uniform(20.0, 220.0), 1)
        else:
            if p < 0.89:
                status, code = "COMPLETED", "NONE"
                duration = round(rng.uniform(22.0, 420.0), 1)
            elif p < 0.93:
                status, code = "BUSY", "SIP_486"
                duration = 0.0
            elif p < 0.965:
                status, code = "NO_ANSWER", "SIP_480"
                duration = 0.0
            elif p < 0.985:
                status, code = "DROPPED", rng.choice(["ERR_RTP_TIMEOUT", "ERR_HANDOVER_FAIL"])
                duration = round(rng.uniform(12.0, 95.0), 1)
            else:
                status, code = "FAILED", rng.choice(["SIP_503", "SIP_408"])
                duration = 0.0

        rows.append(
            {
                "call_id": f"CDR-20261202-{idx:06d}",
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": src,
                "destination": dst,
                "cell_tower_id": tower,
                "call_duration": duration,
                "call_status": status,
                "failure_code": code,
            }
        )
    rows.sort(key=lambda r: r["timestamp"])
    return rows


def write_csv(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    out_dir = Path(__file__).resolve().parent / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)

    cdrs = generate_cdrs(rng, total_calls=3600)
    counters = generate_network_counters(rng)

    write_csv(out_dir / "cdr_sample.csv", cdrs)
    (out_dir / "cdr_sample.json").write_text(json.dumps(cdrs[:500], indent=2), encoding="utf-8")
    write_csv(out_dir / "network_counters_sample.csv", counters)
    (out_dir / "network_counters_sample.json").write_text(
        json.dumps(counters[:500], indent=2), encoding="utf-8"
    )
    print(f"Generated {len(cdrs)} CDR rows and {len(counters)} network counter rows in {out_dir}")


if __name__ == "__main__":
    main()
