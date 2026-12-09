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