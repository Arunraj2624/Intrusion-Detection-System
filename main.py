"""
main.py
Entry point for the Intrusion Detection System.

Usage:
    python main.py
    python main.py --log data/custom_logs.csv
"""

import sys
import argparse
from colorama import Fore, Style, init

from modules.log_reader import read_logs
from modules.detector   import detect
from modules.alert      import generate_alerts
from modules.blocker    import block_ips
from modules.report     import create_report

BANNER = """

===============================
NETWORK INTRUSION DETECTION SYSTEM
===============================
"""

init(autoreset=True)



def parse_args():
    parser = argparse.ArgumentParser(description="Network Intrusion Detection System")
    parser.add_argument(
        "--log",
        default="data/log.csv",
        help="Path to the network log CSV file (default: data/log.csv)"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print(Fore.CYAN + Style.BRIGHT + BANNER)
    print(Fore.WHITE + f"[*] Log file  : {args.log}")
    print(Fore.WHITE + f"[*] Starting analysis...\n")

    try:
        # Step 1 — Read logs
        df = read_logs(args.log)

        # Step 2 — Detect threats
        incidents = detect(df)

        # Step 3 — Generate alerts
        generate_alerts(incidents)

        # Step 4 — Block malicious IPs
        blocked = block_ips(incidents)

        # Step 5 — Create report
        create_report(df, incidents, blocked, args.log)

        print(Fore.GREEN + Style.BRIGHT + "\n[✔] Analysis complete.")
        print(Fore.WHITE + "    output/alerts.txt")
        print(Fore.WHITE + "    output/blocked_ips.txt")
        print(Fore.WHITE + "    output/security_report.txt\n")

    except FileNotFoundError as e:
        print(Fore.RED + f"\n[ERROR] {e}")
        sys.exit(1)
    except ValueError as e:
        print(Fore.RED + f"\n[ERROR] {e}")
        sys.exit(1)
    except Exception as e:
        print(Fore.RED + f"\n[UNEXPECTED ERROR] {e}")
        raise


if __name__ == "__main__":
    main()