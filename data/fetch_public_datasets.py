#!/usr/bin/env python3
"""Fetch real, small-to-medium public telecom datasets into data/public/.

Datasets downloaded:
  1. VoIP SBC Call Detail Records (Module A - Call Log Analysis & RCA)
     Source: https://github.com/mpruna/CDR-Based-Telecom-Service-Assement
     Files: Infrastructure/sample_data/voip/voip_cdr_0..49.csv (5,000 real VoIP CDR rows)

  2. Network Operator KPIs Time Series Dataset (Module B - Network Analytics & Anomaly Reporting)
     Source: https://zenodo.org/records/8147768 (DOI: 10.5281/zenodo.8147768)
     Files: data_real/r1..r14.txt, data_real_info.txt, data_real_incidents.txt
"""

from __future__ import annotations

import csv
import io
import json
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

PUBLIC_DIR = Path(__file__).resolve().parent / "public"

VOIP_BASE_URL = (
    "https://raw.githubusercontent.com/mpruna/CDR-Based-Telecom-Service-Assement/"
    "master/Infrastructure/sample_data/voip/voip_cdr_{idx}.csv"
)
ZENODO_ZIP_URL = (
    "https://zenodo.org/api/records/8147768/files/"
    "network_operator_KPIs_time_series_dataset.zip/content"
)


def fetch_voip_cdrs(num_files: int = 50) -> Path:
    out_csv = PUBLIC_DIR / "voip_cdr_public.csv"
    header: list[str] | None = None
    rows: list[list[str]] = []

    for idx in range(num_files):
        url = VOIP_BASE_URL.format(idx=idx)
        text = urllib.request.urlopen(url, timeout=15).read().decode("utf-8", "ignore")
        reader = csv.reader(io.StringIO(text))
        file_hdr = next(reader, None)
        if not file_hdr:
            continue
        if header is None:
            # Replace leading empty index column name with Record_Id
            header = ["Record_Id" if (i == 0 and col.strip() == "") else col.strip() for i, col in enumerate(file_hdr)]
        for row_num, row in enumerate(reader):
            if not row or len(row) < 6:
                continue
            row[0] = f"VOIP-{idx:02d}-{row_num:04d}"
            rows.append(row)

    if not header:
        raise RuntimeError("Failed to fetch any VoIP CDR CSV files.")

    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)

    print(f"Saved {len(rows)} real VoIP SBC CDR rows to {out_csv} ({out_csv.stat().st_size // 1024} KB)")
    return out_csv


def fetch_network_operator_kpis() -> tuple[Path, Path]:
    out_csv = PUBLIC_DIR / "network_operator_kpis.csv"
    out_incidents = PUBLIC_DIR / "network_operator_incidents.json"

    raw_zip = urllib.request.urlopen(ZENODO_ZIP_URL, timeout=60).read()
    zf = zipfile.ZipFile(io.BytesIO(raw_zip))
    prefix = "network_operator_KPIs_time_series_dataset/"

    info_lines = zf.read(prefix + "data_real_info.txt").decode("utf-8").strip().splitlines()
    node_meta: dict[str, str] = {}
    for line in info_lines:
        parts = line.strip().split()
        if len(parts) >= 2:
            node_meta[parts[0]] = parts[1]

    # Parse documented ground-truth incidents (series_id start_step end_step)
    inc_lines = zf.read(prefix + "data_real_incidents.txt").decode("utf-8").strip().splitlines()
    incidents = []
    for line in inc_lines:
        parts = line.strip().split()
        if len(parts) >= 3:
            incidents.append(
                {
                    "node_id": parts[0],
                    "kpi_name": node_meta.get(parts[0], "unknown"),
                    "start_step": int(parts[1]),
                    "end_step": int(parts[2]),
                }
            )
    out_incidents.write_text(json.dumps(incidents, indent=2), encoding="utf-8")

    # Anchor relative seconds (0, 300, 600...) to an explicit UTC reference start
    base_dt = datetime(2023, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
    total_rows = 0
    with out_csv.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "step_index", "node_id", "kpi_name", "kpi_value"])
        for node_id, kpi_name in node_meta.items():
            series_lines = zf.read(f"{prefix}data_real/{node_id}.txt").decode("utf-8").strip().splitlines()
            for step_idx, sline in enumerate(series_lines):
                parts = sline.strip().split()
                if len(parts) < 2:
                    continue
                sec_offset = int(float(parts[0]))
                val = float(parts[1])
                ts = (base_dt + timedelta(seconds=sec_offset)).strftime("%Y-%m-%dT%H:%M:%SZ")
                writer.writerow([ts, step_idx, node_id, kpi_name, round(val, 4)])
                total_rows += 1

    print(
        f"Saved {total_rows} real network operator KPI rows to {out_csv} ({out_csv.stat().st_size // 1024} KB)"
    )
    print(f"Saved {len(incidents)} documented ground-truth incidents to {out_incidents}")
    return out_csv, out_incidents


def main() -> None:
    PUBLIC_DIR.mkdir(parents=True, exist_ok=True)
    fetch_voip_cdrs(num_files=50)
    fetch_network_operator_kpis()


if __name__ == "__main__":
    main()
