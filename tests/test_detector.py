# Automated checks that each detection rule fires on the sample data.
import sys
import os

sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from parser import load_logs
from detector import (
    repeated_failed_logins,
    spray_detection,
    success_after_failures,
)

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "data", "sample_logs.csv")
INVALID = os.path.join(os.path.dirname(__file__), "..", "data", "invalid_logs.csv")


def get_clean_logs():
    clean, _ = load_logs(SAMPLE)
    return clean


def test_repeated_failures_fires_for_vikram():
    alerts = repeated_failed_logins(get_clean_logs())
    users = [a["user_id"] for a in alerts]
    assert users == ["vikram"]


def test_spray_fires_for_single_ip():
    alerts = spray_detection(get_clean_logs())
    ips = [a["source_ip"] for a in alerts]
    assert ips == ["10.0.0.99"]


def test_success_after_failures_fires_for_vikram_and_ananya():
    alerts = success_after_failures(get_clean_logs())
    users = sorted(a["user_id"] for a in alerts)
    assert users == ["ananya", "vikram"]


def test_normal_users_produce_no_alerts():
    clean = get_clean_logs()
    normal = clean[clean["user_id"].isin(["aarav", "priya", "rohan"])]
    assert repeated_failed_logins(normal) == []
    assert spray_detection(normal) == []
    assert success_after_failures(normal) == []


def test_invalid_logs_are_rejected():
    clean, rejected = load_logs(INVALID)
    assert len(clean) == 2
    assert len(rejected) == 3