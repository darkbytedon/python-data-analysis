import argparse
import ipaddress
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path


WINDOW = timedelta(minutes=5)

THRESHOLDS = {
    401: 5,
    403: 5,
    404: 3,
}


def validate_ip(value):
    """Check whether a value is a valid IPv4 or IPv6 address."""
    if not isinstance(value, str):
        return False

    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_timestamp(value):
    """Parse an ISO 8601 timestamp and normalize it to UTC."""
    if not isinstance(value, str):
        return None

    try:
        timestamp = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:
            return None

        return timestamp.astimezone(timezone.utc)

    except ValueError:
        return None


def detect_alerts(events):
    """Detect repeated HTTP events within a five-minute window."""
    grouped_events = defaultdict(list)

    for event in events:
        key = (event["ip"], event["http_status"])
        grouped_events[key].append(event["timestamp"])

    alerts = []

    for (ip, status), timestamps in sorted(grouped_events.items()):
        threshold = THRESHOLDS.get(status)

        if threshold is None:
            continue

        timestamps.sort()

        left = 0

        for right, current_time in enumerate(timestamps):
            while current_time - timestamps[left] > WINDOW:
                left += 1

            count = right - left + 1

            if count >= threshold:
                if status == 401:
                    description = "Repeated authentication failures"
                elif status == 403:
                    description = "Repeated forbidden responses"
                else:
                    description = "Possible endpoint discovery"

                alerts.append({
                    "ip": ip,
                    "http_status": status,
                    "count": count,
                    "threshold": threshold,
                    "description": description,
                    "window_minutes": 5,
                })
                break

    return alerts


def analyse_security_events(file_path):
    events = []
    invalid_records = 0
    invalid_timestamps = 0

    with Path(file_path).open(encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                print(f"Invalid JSON on line {line_number}")
                invalid_records += 1
                continue

            if not isinstance(record, dict):
                print(f"Invalid record on line {line_number}")
                invalid_records += 1
                continue

            ip = record.get("ip")
            status = record.get("http_status")
            path = record.get("path")

            if not validate_ip(ip):
                print(f"Invalid IP on line {line_number}")
                invalid_records += 1
                continue

            if (
                isinstance(status, bool)
                or not isinstance(status, int)
                or not 100 <= status <= 599
            ):
                print(f"Invalid HTTP status on line {line_number}")
                invalid_records += 1
                continue

            if not isinstance(path, str) or not path:
                print(f"Invalid request path on line {line_number}")
                invalid_records += 1
                continue

            timestamp = parse_timestamp(record.get("timestamp"))

            if timestamp is None:
                print(f"Invalid timestamp on line {line_number}")
                invalid_timestamps += 1
                continue

            events.append({
                "ip": ip,
                "http_status": status,
                "path": path,
                "timestamp": timestamp,
            })

    alerts = detect_alerts(events)

    print("\n=== HTTP SECURITY ANALYSIS ===")
    print("Valid records:", len(events))
    print("Invalid records:", invalid_records)
    print("Invalid timestamps:", invalid_timestamps)
    print("Security alerts:", len(alerts))

    for alert in alerts:
        print(
            f"ALERT: {alert['ip']} | "
            f"HTTP {alert['http_status']} | "
            f"{alert['description']} | "
            f"Count: {alert['count']} | "
            f"Window: {alert['window_minutes']} minutes"
        )

    return {
        "valid_records": len(events),
        "invalid_records": invalid_records,
        "invalid_timestamps": invalid_timestamps,
        "security_alerts": alerts,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Analyse HTTP security events."
    )
    parser.add_argument("file", help="Path to JSONL security-event file")
    args = parser.parse_args()

    try:
        analyse_security_events(args.file)
    except FileNotFoundError:
        parser.error(f"File not found: {args.file}")
