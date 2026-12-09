# Loads a log file, validates it, and separates good rows from bad ones.
import pandas as pd
from config import REQUIRED_COLUMNS, ALLOWED_OUTCOMES


def load_logs(file_path):
    """Read a CSV log file and return (clean_df, rejected_df)."""
    df = pd.read_csv(file_path, dtype=str)

    # Check that all required columns are present.
    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # Keep only the columns we need, in a fixed order.
    df = df[REQUIRED_COLUMNS].copy()

    # Clean whitespace and lowercase the outcome so "Failure " still works.
    df["outcome"] = df["outcome"].str.strip().str.lower()

    # Convert timestamp text into real datetime values.
    # Anything that can't be converted becomes NaT (Not a Time).
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")

    # A row is valid only if the timestamp parsed and the outcome is allowed.
    valid_mask = (
        df["timestamp"].notna()
        & df["outcome"].isin(ALLOWED_OUTCOMES)
        & df["user_id"].notna()
        & df["source_ip"].notna()
    )

    clean_df = df[valid_mask].reset_index(drop=True)
    rejected_df = df[~valid_mask].reset_index(drop=True)

    return clean_df, rejected_df