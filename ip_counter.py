import ipaddress
from datetime import datetime, timedelta


# Configuration
THRESHOLD = 5
WINDOW = timedelta(minutes=5)
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

REQUIRED_FIELDS = ["ip", "status", "path", "time"]


# Sample HTTP request records
requests = [
    {"ip": "192.168.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:00:00"},
    {"ip": "192.168.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:01:00"},
    {"ip": "192.168.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:02:00"},
    {"ip": "192.168.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:03:00"},
    {"ip": "192.168.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:04:00"},
    {"ip": "192.168.1.20", "status": 401, "path": "/login", "time": "2026-12-22 10:00:00"},
    {"ip": "192.168.1.20", "status": 200, "path": "/login", "time": "2026-12-22 10:02:00"},
    {"ip": "192.168.1.50", "status": 401, "path": "/login", "time": "2026-12-22 10:00:00"},
    {"ip": "192.168.1.50", "status": 401, "path": "/login", "time": "2026-12-22 10:02:00"},
    {"ip": "192.168.1.50", "status": 401, "path": "/login", "time": "2026-12-22 10:04:00"},
    {"ip": "192.168.1.50", "status": 401, "path": "/login", "time": "2026-12-22 10:06:00"},
    {"ip": "192.168.1.50", "status": 401, "path": "/login", "time": "2026-12-22 10:10:00"},
    {"ip": "192.168.1.60", "status": 401, "path": "/dashboard", "time": "2026-12-22 10:00:00"},
    {"ip": "999.999.1.10", "status": 401, "path": "/login", "time": "2026-12-22 10:00:00"},
    {"ip": "192.168.1.70", "status": 401, "path": "/login", "time": "not-a-valid-timestamp"},
]


def validate_ip(ip):
    """Return True when the supplied value is a valid IP address."""
    if not isinstance(ip, str):
        return False

    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def validate_record(record):
    """Check that a record contains the required fields and valid values."""
    if not isinstance(record, dict):
        return False, "Record is not a dictionary"

    missing = [
        field for field in REQUIRED_FIELDS
        if field not in record
    ]

    if missing:
        return False, f"Missing fields: {missing}"

    if not validate_ip(record["ip"]):
        return False, f"Invalid IP address: {record['ip']}"

    if (
        isinstance(record["status"], bool)
        or not isinstance(record["status"], int)
    ):
        return False, "Invalid status type"

    if not isinstance(record["path"], str):
        return False, "Invalid path type"

    if not isinstance(record["time"], str):
        return False, "Invalid timestamp type"

    return True, None


def analyse_requests(records):
    """Validate records and identify repeated failed login attempts."""
    failed_attempts = {}
    invalid_records = []
    invalid_timestamps = []

    for index, record in enumerate(records, start=1):
        valid, error = validate_record(record)

        if not valid:
            invalid_records.append((index, error))
            continue

        if record["status"] == 401 and record["path"] == "/login":
            try:
                timestamp = datetime.strptime(
                    record["time"], TIMESTAMP_FORMAT
                )
            except (ValueError, TypeError):
                invalid_timestamps.append((index, record["time"]))
                continue

            ip = record["ip"]
            failed_attempts.setdefault(ip, []).append(timestamp)

    return failed_attempts, invalid_records, invalid_timestamps


def detect_login_alerts(failed_attempts):
    """Detect threshold-reaching failed logins within the time window."""
    alerts = []

    for ip, timestamps in failed_attempts.items():
        timestamps.sort()

        for start_index, start_time in enumerate(timestamps):
            end_time = start_time + WINDOW

            attempts = [
                timestamp
                for timestamp in timestamps
                if start_time <= timestamp <= end_time
            ]

            if len(attempts) >= THRESHOLD:
                alerts.append((ip, len(attempts)))
                break

    return alerts


def main():
    failed_attempts, invalid_records, invalid_timestamps = (
        analyse_requests(requests)
    )

    alerts = detect_login_alerts(failed_attempts)

    print("=== INPUT VALIDATION ===")

    for index, error in invalid_records:
        print(f"INVALID RECORD {index}: {error}")

    for index, timestamp in invalid_timestamps:
        print(f"INVALID TIMESTAMP ON RECORD {index}: {timestamp}")

    print(f"Invalid records: {len(invalid_records)}")
    print(f"Invalid timestamps: {len(invalid_timestamps)}")

    print("\n=== LOGIN SECURITY ANALYSIS ===")

    alerted_ips = {ip for ip, count in alerts}

    for ip, count in alerts:
        print(
            f"ALERT: {ip} generated {count} failed login attempts "
            f"within {WINDOW}"
        )

    for ip in failed_attempts:
        if ip not in alerted_ips:
            print(f"Normal: {ip} did not reach the threshold")

    print(f"\nTotal IPs analysed: {len(failed_attempts)}")
    print(f"Security alerts: {len(alerts)}")


if __name__ == "__main__":
    main()
