# Detection rules that turn parsed log rows into alerts.

import pandas as pd
from config import (
    HIGH_FAILURE_COUNT,
    MEDIUM_SUCCESS_FAILURE_COUNT,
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

def spray_detection(df):
    """Rule 2: one source IP fails against SPRAY_ACCOUNT_THRESHOLD or more different accounts within the window."""
    alerts = []
    failures = failures_only(df)
    window = pd.Timedelta(minutes=SPRAY_WINDOW_MINUTES)

    for ip, group in failures.groupby("source_ip"):
        times = group["timestamp"].sort_values().tolist()

        for start in times:
            end = start + window
            in_window = group[(group["timestamp"] >= start) & (group["timestamp"] <= end)]
            distinct_users = in_window["user_id"].nunique()
            if distinct_users >= SPRAY_ACCOUNT_THRESHOLD:
                alerts.append({
                    "time": start,
                    "rule": "Spraying (multi-account single source)",
                    "user_id": ", ".join(sorted(in_window["user_id"].unique())),
                    "source_ip": ip,
                    "count": distinct_users,
                    "evidence": in_window,
                })
                break

    return alerts

def success_after_failures(df):
    """Rule 3: a successful login follows SUCCESS_AFTER_FAILURES_MIN or more failures by the same user within the window."""
    alerts = []
    window = pd.Timedelta(minutes=SUCCESS_AFTER_FAILURES_WINDOW_MINUTES)

    for user, group in df.groupby("user_id"):
        group = group.sort_values("timestamp")

        for _, row in group[group["outcome"] == "success"].iterrows():
            success_time = row["timestamp"]
            window_start = success_time - window
            prior_failures = group[
                (group["outcome"] == "failure")
                & (group["timestamp"] >= window_start)
                & (group["timestamp"] < success_time)
            ]
            if len(prior_failures) >= SUCCESS_AFTER_FAILURES_MIN:
                alerts.append({
                    "time": success_time,
                    "rule": "Success after failures",
                    "user_id": user,
                    "source_ip": row["source_ip"],
                    "count": len(prior_failures),
                    "evidence": prior_failures,
                })

    return alerts

def add_severity(alerts):
    """Set a 'severity' field (Low, Medium or High) on each alert."""
    for alert in alerts:
        rule = alert["rule"]
        count = alert["count"]

        if rule == "Spraying (multi-account single source)":
            alert["severity"] = "High"
        elif rule == "Repeated failed logins":
            alert["severity"] = "High" if count >= HIGH_FAILURE_COUNT else "Medium"
        elif rule == "Success after failures":
            alert["severity"] = "Medium" if count >= MEDIUM_SUCCESS_FAILURE_COUNT else "Low"
        else:
            alert["severity"] = "Low"

    return alerts