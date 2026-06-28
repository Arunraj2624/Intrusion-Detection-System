"""
detector.py
Detects suspicious activity from parsed log entries.
Rules:
  1. Brute Force     - login_attempts >= BRUTE_FORCE_THRESHOLD
  2. Port Scan       - same source IP hitting >= PORT_SCAN_THRESHOLD distinct ports
  3. Data Exfiltration - bytes_sent >= DATA_EXFIL_THRESHOLD
  4. Repeated Failures - same source IP has >= REPEAT_FAIL_THRESHOLD FAILED entries
"""

import pandas as pd
from dataclasses import dataclass, field
from typing import List

# ── Thresholds ────────────────────────────────────────────────────────────────
BRUTE_FORCE_THRESHOLD  = 10        # login attempts per single log entry
PORT_SCAN_THRESHOLD    = 3         # distinct ports from same IP
DATA_EXFIL_THRESHOLD   = 50_000    # bytes in a single session
REPEAT_FAIL_THRESHOLD  = 2         # number of FAILED rows from same IP


@dataclass
class Incident:
    rule:        str
    source_ip:   str
    detail:      str
    severity:    str          # LOW / MEDIUM / HIGH / CRITICAL
    timestamp:   str = ""


def detect(df: pd.DataFrame) -> List[Incident]:
    """
    Runs all detection rules against the log DataFrame.

    Args:
        df: Cleaned DataFrame from log_reader.read_logs()

    Returns:
        List of Incident objects describing each finding.
    """
    incidents: List[Incident] = []

    incidents.extend(_brute_force(df))
    incidents.extend(_port_scan(df))
    incidents.extend(_data_exfiltration(df))
    incidents.extend(_repeated_failures(df))

    print(f"[DETECTOR] {len(incidents)} incident(s) detected.")
    return incidents


# ── Individual rules ──────────────────────────────────────────────────────────

def _brute_force(df: pd.DataFrame) -> List[Incident]:
    hits = df[df["login_attempts"] >= BRUTE_FORCE_THRESHOLD]
    result = []
    for _, row in hits.iterrows():
        result.append(Incident(
            rule="Brute Force Attack",
            source_ip=row["source_ip"],
            detail=(f"login_attempts={row['login_attempts']} on port {row['port']} "
                    f"→ {row['destination_ip']}"),
            severity="CRITICAL" if row["login_attempts"] >= 30 else "HIGH",
            timestamp=str(row["timestamp"]),
        ))
    return result


def _port_scan(df: pd.DataFrame) -> List[Incident]:
    grouped = df.groupby("source_ip")["port"].nunique()
    scanners = grouped[grouped >= PORT_SCAN_THRESHOLD]
    result = []
    for ip, port_count in scanners.items():
        ports = sorted(df[df["source_ip"] == ip]["port"].unique().tolist())
        result.append(Incident(
            rule="Port Scan",
            source_ip=ip,
            detail=f"Accessed {port_count} distinct port(s): {ports}",
            severity="HIGH" if port_count >= 5 else "MEDIUM",
        ))
    return result


def _data_exfiltration(df: pd.DataFrame) -> List[Incident]:
    hits = df[df["bytes_sent"] >= DATA_EXFIL_THRESHOLD]
    result = []
    for _, row in hits.iterrows():
        result.append(Incident(
            rule="Possible Data Exfiltration",
            source_ip=row["source_ip"],
            detail=(f"bytes_sent={row['bytes_sent']:,} on port {row['port']} "
                    f"→ {row['destination_ip']}"),
            severity="CRITICAL" if row["bytes_sent"] >= 100_000 else "HIGH",
            timestamp=str(row["timestamp"]),
        ))
    return result


def _repeated_failures(df: pd.DataFrame) -> List[Incident]:
    failed = df[df["status"] == "FAILED"]
    grouped = failed.groupby("source_ip").size()
    repeat = grouped[grouped >= REPEAT_FAIL_THRESHOLD]
    result = []
    for ip, count in repeat.items():
        result.append(Incident(
            rule="Repeated Authentication Failures",
            source_ip=ip,
            detail=f"{count} failed login attempt(s) recorded",
            severity="MEDIUM" if count < 5 else "HIGH",
        ))
    return result