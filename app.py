# app.py
# Streamlit web console for uploading logs and viewing alerts.

import os
import tempfile

import streamlit as st
import pandas as pd

from detector import repeated_failed_logins, spray_detection, success_after_failures, add_severity

from config import MAX_UPLOAD_MB, ALLOWED_EXTENSIONS
from parser import load_logs

st.set_page_config(page_title="Security Log Monitoring Console", layout="wide")
st.title("Security Log Monitoring Console")
st.write("Upload an authentication log file (CSV) to check it for suspicious activity.")

uploaded = st.file_uploader(
    f"Choose a log file (max {MAX_UPLOAD_MB} MB)",
    type=[ext.lstrip(".") for ext in ALLOWED_EXTENSIONS],
)

if uploaded is not None:
    # Check the size before doing anything else.
    size_mb = uploaded.size / (1024 * 1024)
    if size_mb > MAX_UPLOAD_MB:
        st.error(f"File is {size_mb:.2f} MB. The limit is {MAX_UPLOAD_MB} MB.")
        st.stop()

    # Save the upload to a temporary file so pandas can read it.
    suffix = os.path.splitext(uploaded.name)[1].lower()
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(uploaded.getvalue())
        tmp_path = tmp.name

    try:
        clean_df, rejected_df = load_logs(tmp_path)
    except ValueError as e:
        st.error(f"Could not read this file: {e}")
        st.stop()
    except Exception:
        st.error("Could not read this file. Check that it is a valid CSV.")
        st.stop()
    finally:
        os.remove(tmp_path)

    col1, col2 = st.columns(2)
    col1.metric("Valid rows", len(clean_df))
    col2.metric("Rejected rows", len(rejected_df))

    if len(rejected_df) > 0:
        with st.expander("Show rejected rows"):
            st.dataframe(rejected_df)

    st.subheader("Clean log preview")
    st.dataframe(clean_df.head(20))

     # Run all three detection rules and add severity.
    alerts = add_severity(
        repeated_failed_logins(clean_df)
        + spray_detection(clean_df)
        + success_after_failures(clean_df)
    )

    st.subheader(f"Alerts ({len(alerts)})")

    if not alerts:
        st.success("No suspicious patterns detected.")
    else:
        # Filters: the user picks which rules, severities and dates to show.
        rule_names = sorted({a["rule"] for a in alerts})
        severity_levels = ["High", "Medium", "Low"]

        col_a, col_b = st.columns(2)
        selected_rules = col_a.multiselect("Filter by rule", rule_names, default=rule_names)
        selected_severity = col_b.multiselect("Filter by severity", severity_levels, default=severity_levels)

        # Only offer dates that appear in the alerts.
        alert_dates = sorted({a["time"].date() for a in alerts})
        selected_dates = st.date_input(
            "Filter by date",
            value=(alert_dates[0], alert_dates[-1]),
            min_value=alert_dates[0],
            max_value=alert_dates[-1],
        )

        # Keep only alerts that match all three filters.
        if isinstance(selected_dates, tuple) and len(selected_dates) == 2:
            start_date, end_date = selected_dates
        else:
            start_date = end_date = selected_dates

        filtered = [
            a for a in alerts
            if a["rule"] in selected_rules
            and a["severity"] in selected_severity
            and start_date <= a["time"].date() <= end_date
        ]

        st.write(f"Showing {len(filtered)} of {len(alerts)} alerts")

        if filtered:
            alert_rows = [
                {
                    "time": a["time"],
                    "severity": a["severity"],
                    "rule": a["rule"],
                    "user_id": a["user_id"],
                    "source_ip": a["source_ip"],
                    "count": a["count"],
                }
                for a in filtered
            ]
            st.dataframe(pd.DataFrame(alert_rows))

            st.subheader("Evidence")
            for a in filtered:
                with st.expander(f"{a['severity']} | {a['time']} | {a['rule']} | {a['user_id']}"):
                    st.dataframe(a["evidence"][["timestamp", "user_id", "source_ip", "outcome"]])
        else:
            st.info("No alerts match these filters.")