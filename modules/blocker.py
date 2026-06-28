"""
blocker.py
Simulates IP blocking by collecting malicious IPs and writing them to
output/blocked_ips.txt. In a real deployment this would interface with
iptables / firewall rules.
"""

import os
from datetime import datetime
from typing import List
from colorama import Fore, Style
from modules.detector import Incident

BLOCKED_FILE = os.path.join("output", "blocked_ips.txt")

# Severities that trigger an automatic block
BLOCK_SEVERITIES = {"HIGH", "CRITICAL"}


def block_ips(incidents: List[Incident]) -> List[str]:
    """
    Determines which IPs to block based on incident severity, writes the
    block list to disk, and prints status to the terminal.

    Args:
        incidents: List of Incident objects.

    Returns:
        List of unique IPs that were blocked.
    """
    os.makedirs("output", exist_ok=True)

    to_block = sorted({
        inc.source_ip
        for inc in incidents
        if inc.severity in BLOCK_SEVERITIES
    })

    if not to_block:
        print(Fore.GREEN + "[BLOCKER] No IPs meet the block threshold.")
        _write_file(to_block)
        return []

    print(Fore.RED + Style.BRIGHT + "\n[BLOCKER] Blocking the following IPs:")
    for ip in to_block:
        print(Fore.RED + f"  ✖  {ip}  →  BLOCKED")
        _simulate_firewall_rule(ip)

    _write_file(to_block)
    print(f"[BLOCKER] Block list saved → {BLOCKED_FILE}\n")
    return to_block


def _simulate_firewall_rule(ip: str) -> None:
    """Stub that would call iptables or similar in a real system."""
    # Example: os.system(f"iptables -A INPUT -s {ip} -j DROP")
    pass


def _write_file(ips: List[str]) -> None:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(BLOCKED_FILE, "w") as f:
        f.write(f"# Blocked IPs — generated {timestamp}\n")
        f.write(f"# Total: {len(ips)}\n\n")
        for ip in ips:
            f.write(ip + "\n")