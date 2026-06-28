"""
report.py
Generates a plain-text security report summarising the analysis.
"""

import os
import pandas as pd
from datetime import datetime
from typing import List
from tabulate import tabulate
from modules.detector import Incident

REPORT_FILE = os.path.join("output", "security_report.txt")


def create_report(df: pd.DataFrame, incidents: List[Incident], blocked: List[str], log_path: str) -> None:
    """
    Writes a structured security report to output/security_report.txt.

    Args:
        df:        The full log DataFrame.
        incidents: Detected incidents.
        blocked:   List of blocked IP addresses.
        log_path:  Path to the log CSV used for analysis.
    """
    os.makedirs("output", exist_ok=True)
    lines = []

    def h(text: str) -> None:
        lines.append(f"\n{'═' * 60}\n  {text}\n{'═' * 60}\n")

    def p(text: str = "") -> None:
        lines.append(text + "\n")

    # ── Header ────────────────────────────────────────────────────────────────
    h("INTRUSION DETECTION SYSTEM — SECURITY REPORT")
    p(f"Generated : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    p(f"Log file  : {log_path}")
    p(f"Entries   : {len(df)}")

    # ── Log Summary ───────────────────────────────────────────────────────────
    h("1. LOG SUMMARY")
    p(f"  Date range  : {df['timestamp'].min()}  →  {df['timestamp'].max()}")
    p(f"  Unique IPs  : {df['source_ip'].nunique()}")
    p(f"  Success     : {(df['status'] == 'SUCCESS').sum()}")
    p(f"  Failed      : {(df['status'] == 'FAILED').sum()}")
    p(f"  Total bytes : {df['bytes_sent'].sum():,}")

    # ── Protocol / Port breakdown ─────────────────────────────────────────────
    h("2. TOP DESTINATION PORTS")
    port_counts = df["port"].value_counts().head(10).reset_index()
    port_counts.columns = ["Port", "Hits"]
    p(tabulate(port_counts, headers="keys", tablefmt="simple", showindex=False))

    # ── Incidents ─────────────────────────────────────────────────────────────
    h("3. DETECTED INCIDENTS")
    if not incidents:
        p("  No incidents detected.")
    else:
        rows = [
            [i + 1, inc.severity, inc.rule, inc.source_ip, inc.detail[:55]]
            for i, inc in enumerate(incidents)
        ]
        p(tabulate(rows,
                   headers=["#", "Severity", "Rule", "Source IP", "Detail"],
                   tablefmt="simple"))

    # ── Severity breakdown ────────────────────────────────────────────────────
    h("4. SEVERITY BREAKDOWN")
    from collections import Counter
    counts = Counter(inc.severity for inc in incidents)
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        bar = "█" * counts.get(level, 0)
        p(f"  {level:<10} {counts.get(level, 0):>3}  {bar}")

    # ── Blocked IPs ───────────────────────────────────────────────────────────
    h("5. BLOCKED IP ADDRESSES")
    if not blocked:
        p("  No IPs were blocked.")
    else:
        for ip in blocked:
            p(f"  ✖  {ip}")

    # ── Recommendations ───────────────────────────────────────────────────────
    h("6. RECOMMENDATIONS")
    if any(inc.rule == "Brute Force Attack" for inc in incidents):
        p("  • Enforce account lockout after 5 failed attempts.")
        p("  • Deploy multi-factor authentication on SSH/admin portals.")
    if any(inc.rule == "Port Scan" for inc in incidents):
        p("  • Enable port-scan detection in your firewall (e.g., iptables).")
        p("  • Close unused ports and enforce allowlists.")
    if any("Exfiltration" in inc.rule for inc in incidents):
        p("  • Audit outbound traffic limits and apply DLP policies.")
        p("  • Review database access controls for internal IPs.")
    if any(inc.rule == "Repeated Authentication Failures" for inc in incidents):
        p("  • Investigate the offending IPs for credential stuffing.")
        p("  • Consider geo-blocking if IPs are foreign.")
    if not incidents:
        p("  • No action required at this time. Continue monitoring.")

    # ── Footer ────────────────────────────────────────────────────────────────
    p()
    p("End of report.")
    p("─" * 60)

    with open(REPORT_FILE, "w") as f:
        f.writelines(lines)

    print(f"[REPORT] Security report saved → {REPORT_FILE}")