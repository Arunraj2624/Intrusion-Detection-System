"""
log_reader.py
Reads and validates the network log CSV file.
"""

import pandas as pd
import os


REQUIRED_COLUMNS = [
    "timestamp", "source_ip", "destination_ip",
    "port", "protocol", "status", "login_attempts", "bytes_sent"
]


def read_logs(filepath: str) -> pd.DataFrame:
    """
    Reads the CSV log file and returns a cleaned DataFrame.

    Args:
        filepath: Path to the logs.csv file.

    Returns:
        pandas DataFrame with parsed log entries.

    Raises:
        FileNotFoundError: If the log file does not exist.
        ValueError: If required columns are missing.
    """
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"[LOG READER] Log file not found: {filepath}")

    df = pd.read_csv(filepath, parse_dates=["timestamp"])

    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"[LOG READER] Missing columns in log file: {missing}")

    # Strip whitespace from string columns
    str_cols = df.select_dtypes(include="object").columns
    df[str_cols] = df[str_cols].apply(lambda col: col.str.strip())

    print(f"[LOG READER] Loaded {len(df)} log entries from '{filepath}'")
    return df