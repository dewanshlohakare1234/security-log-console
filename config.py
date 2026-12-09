MAX_UPLOAD_MB = 5
ALLOWED_EXTENSIONS = [".csv", ".json"]
REQUIRED_COLUMNS = ["timestamp", "user_id", "source_ip", "outcome"]
ALLOWED_OUTCOMES = ["success", "failure"]

# Rule 1: Repeated failed logins for the same user.
# Alert if a user has at least this many failures...
FAILED_LOGIN_THRESHOLD = 5
# ...within this many minutes.
FAILED_LOGIN_WINDOW_MINUTES = 10

# Rule 2: One source IP failing against several different accounts.
SPRAY_ACCOUNT_THRESHOLD = 5
SPRAY_WINDOW_MINUTES = 10

# Rule 3: Successful login shortly after repeated failures.
# Alert if the user had at least this many failures before a success...
SUCCESS_AFTER_FAILURES_MIN = 3
# ...within this many minutes before the success.
SUCCESS_AFTER_FAILURES_WINDOW_MINUTES = 10
# Severity levels: failure counts that raise an alert's severity.
HIGH_FAILURE_COUNT = 10
MEDIUM_SUCCESS_FAILURE_COUNT = 5