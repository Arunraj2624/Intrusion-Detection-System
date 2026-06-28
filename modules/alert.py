"""
alert.py
Prints colour-coded alerts to the terminal and writes them to alerts.txt.
"""

import os
from datetime import datetime
from typing import List
from colorama import Fore, Style, init
from modules.detector import Incident

init(autoreset=True)

# Severity → terminal colour
SEVERITY_COLOR = {
    "LOW":      Fore.CYAN,
    "MEDIUM":   Fore.YELLOW,
    "HIGH":     Fore.RED,
    "CRITICAL": Fore.MAGENTA,
}

ALERTS_FILE = os.path.join("output", "alerts.txt")


def generate_alerts(incidents: List[Incident]) -> None:
    """
    Prints each incident as a formatted terminal alert and writes to file.

    Args:
        incidents: List of Incident objects from detector.detect()
    """
    os.makedirs("output", exist_ok=True)

    if not incidents:
        print(Fore.GREEN + "[ALERT] No suspicious activity detected. System clean.")
        _write_file([f"[{_now()}] No incidents detected.\n"])
        return

    lines = []
    header = f"{'─' * 60}\n  INTRUSION DETECTION ALERTS  —  {_now()}\n{'─' * 60}"
    print(Fore.WHITE + Style.BRIGHT + header)
    lines.append(header + "\n")

    for i, inc in enumerate(incidents, 1):
        color = SEVERITY_COLOR.get(inc.severity, Fore.WHITE)
        block = (
            f"\n[{i}] [{inc.severity}] {inc.rule}\n"
            f"    Source IP : {inc.source_ip}\n"
            f"    Detail    : {inc.detail}\n"
            f"    Time      : {inc.timestamp or 'N/A'}\n"
        )
        print(color + block)
        lines.append(block)

    footer = f"{'─' * 60}\nTotal alerts: {len(incidents)}\n{'─' * 60}"
    print(Fore.WHITE + footer)
    lines.append(footer)

    _write_file(lines)
    print(f"\n[ALERT] Alerts saved → {ALERTS_FILE}")


def _write_file(lines: List[str]) -> None:
    with open(ALERTS_FILE, "w") as f:
        f.writelines(lines)


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")