# Security Log Monitoring Console

**Demo video:** https://drive.google.com/file/d/1DX6fVhUPEgC_CUgUOH-EoLZy1KWqxXC4/view?usp=sharing

## Overview
This is a small local tool that reads application authentication logs and highlights suspicious activity, so an administrator can tell ordinary login failures apart from patterns that need investigation. It accepts CSV log files, applies three detection rules, and shows the alerts in a Streamlit web console. All sample data is synthetic.

## Setup
1. Clone the repository: git clone https://github.com/dewanshlohakare1234/security-log-console.git
2. Open a terminal in the project folder: cd security-log-console
3. Create a virtual environment: py -m venv venv
4. Activate it: venv\Scripts\activate
5. Install the packages: pip install -r requirements.txt
6. Run the app: streamlit run app.py
7. Open http://localhost:8501 in the browser and upload data/sample_logs.csv

## Log format
The log file must be a CSV with these four columns:
- **timestamp**: date and time of the attempt, in the format `YYYY-MM-DD HH:MM:SS`.
- **user_id**: the account name that tried to log in. It cannot be empty.
- **source_ip**: the IP address the attempt came from. It cannot be empty.
- **outcome**: either `success` or `failure`. Any other value is rejected.

Rows that fail these checks are shown in a "Rejected rows" table and are not used for detection.

## Detection rules
**Rule 1: Repeated failed logins.** For each user, the tool looks at every failure and counts how many failures from that same user fall within the next 10 minutes. If the count reaches 5, it raises an alert. It raises one alert per user to avoid duplicate alerts for the same burst.

**Rule 2: Spraying (multi-account single source).** For each source IP, the tool counts how many different user IDs failed within a 10-minute window. If that number reaches 5, it raises an alert. Counting distinct accounts, rather than total failures, targets the pattern of one IP trying many accounts.

**Rule 3: Success after failures.** For each successful login, the tool looks back 10 minutes and counts that user's failures. If there are at least 3, it raises an alert. Unlike Rules 1 and 2, this rule checks every success, because each success is a separate event.

All thresholds and window lengths are set in `config.py`.

## Severity levels
| Rule | Severity |
|---|---|
| Spraying (many accounts from one IP) | High |
| Repeated failed logins, 10 or more failures | High |
| Repeated failed logins, fewer than 10 | Medium |
| Success after failures, 5 or more failures | Medium |
| Success after failures, fewer than 5 | Low |

## Expected results (sample data)
Running `data/sample_logs.csv` with default settings should produce 4 alerts:
- **Rows for vikram (09:20 to 09:21:30, 7 failures, then a success at 09:22):** Repeated failed logins (Medium) and Success after failures (Medium).
- **Rows for user01 to user06 from 10.0.0.99 (10:00):** Spraying (High).
- **Rows for ananya (11:00 to 11:02, 3 failures, then a success at 11:03):** Success after failures (Low).
- **Rows for aarav, priya and rohan:** normal activity, no alerts.

## False positives
Ananya's case is a likely false positive. She may have mistyped her password three times and then logged in correctly. The tool only sees the pattern, not the reason, so it raises a Low alert. An admin should check the evidence before acting. Raising `SUCCESS_AFTER_FAILURES_MIN` to 4 or 5 would reduce this alert, but a real attacker who fails only 3 times would then be missed. This trade-off is the reason severity is set to Low for small counts.

## Limitations
- Timestamps are assumed to be in one timezone, with no clock-skew handling.
- Detection looks at patterns, not intent, so every alert needs human review.
- Thresholds are read from `config.py` when the app starts. Changing them requires a restart.
- Rule 1 raises only one alert per user, so a second separate attack by the same user on the same day may be hidden.
- Uploads over 5 MB are rejected; tested with a 5+ MB synthetic file.
- Only CSV files are supported. JSON input is not implemented.

## Testing
Run `pytest -v` from the project folder. The tests load `data/sample_logs.csv` and check that:
- Rule 1 fires only for vikram.
- Rule 2 fires only for 10.0.0.99.
- Rule 3 fires for vikram and ananya.
- The normal users (aarav, priya, rohan) produce no alerts from any rule.

## Credits
- [pandas](https://pandas.pydata.org/) for loading and processing the logs.
- [Streamlit](https://streamlit.io/) for the web console.
- [pytest](https://pytest.org/) for automated tests.