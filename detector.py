# Detection rules that turn parsed log rows into alerts.

import pandas as pd
from config import (
    FAILED_LOGIN_THRESHOLD,
    FAILED_LOGIN_WINDOW_MINUTES,
    SPRAY_ACCOUNT_THRESHOLD,
    SPRAY_WINDOW_MINUTES,
    SUCCESS_AFTER_FAILURES_MIN,
    SUCCESS_AFTER_FAILURES_WINDOW_MINUTES,
)


def failures_only(df):
    """Return only the failed login rows."""
    return df[df["outcome"] == "failure"]

def repeated_failed_logins(df):
    """Rule 1: a user has FAILED_LOGIN_THRESHOLD or more failures within the window."""
    alerts = []
    failures = failures_only(df)

    for user, group in failures.groupby("user_id"):
        times = group["timestamp"].sort_values().tolist()
        window = pd.Timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)

        for start in times:
            end = start + window
            in_window = group[(group["timestamp"] >= start) & (group["timestamp"] <= end)]
            if len(in_window) >= FAILED_LOGIN_THRESHOLD:
                alerts.append({
                    "time": start,
                    "rule": "Repeated failed logins",
                    "user_id": user,
                    "source_ip": in_window["source_ip"].iloc[0],
                    "count": len(in_window),
                    "evidence": in_window,
                })
                break

    return alerts