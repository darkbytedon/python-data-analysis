import json
import tempfile
import unittest
from pathlib import Path

from http_security_analyser import (
    analyse_security_events,
    detect_sensitive_path_alerts,
    parse_timestamp,
    validate_ip,
)


class TestHTTPSecurityAnalyser(unittest.TestCase):

    def create_dataset(self, records):
        temporary_file = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".jsonl",
            delete=False,
        )

        with temporary_file:
            for record in records:
                item = record.copy()
                item.setdefault("timestamp", "2026-12-22T10:00:00Z")
                temporary_file.write(json.dumps(item) + "\n")

        self.addCleanup(Path(temporary_file.name).unlink, missing_ok=True)
        return temporary_file.name

    def make_event(
        self,
        status=401,
        ip="192.168.1.10",
        timestamp="2026-12-22T10:00:00Z",
    ):
        return {
            "ip": ip,
            "http_status": status,
            "path": "/login",
            "timestamp": timestamp,
        }

    def make_sensitive_event(
        self,
        path,
        ip="192.168.1.50",
        minute=0,
    ):
        timestamp = f"2026-12-22T10:{minute:02d}:00Z"

        event = self.make_event(
            status=200,
            ip=ip,
            timestamp=timestamp,
        )
        event["path"] = path
        event["timestamp"] = parse_timestamp(timestamp)
        return event

    def test_three_sensitive_paths_trigger_alert(self):
        events = [
            self.make_sensitive_event("/.env", minute=0),
            self.make_sensitive_event("/admin", minute=1),
            self.make_sensitive_event("/backup", minute=2),
        ]

        alerts = detect_sensitive_path_alerts(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["ip"], "192.168.1.50")
        self.assertEqual(alerts[0]["count"], 3)
        self.assertEqual(
            alerts[0]["paths"],
            ["/.env", "/admin", "/backup"],
        )

    def test_two_sensitive_requests_do_not_trigger_alert(self):
        events = [
            self.make_sensitive_event("/.env", minute=0),
            self.make_sensitive_event("/admin", minute=1),
        ]

        self.assertEqual(detect_sensitive_path_alerts(events), [])

    def test_sensitive_requests_outside_window_do_not_alert(self):
        events = [
            self.make_sensitive_event("/.env", minute=0),
            self.make_sensitive_event("/admin", minute=3),
            self.make_sensitive_event("/backup", minute=6),
        ]

        self.assertEqual(detect_sensitive_path_alerts(events), [])

    def test_sensitive_requests_from_different_ips_do_not_combine(self):
        events = [
            self.make_sensitive_event("/.env", ip="192.168.1.50"),
            self.make_sensitive_event("/admin", ip="192.168.1.60"),
            self.make_sensitive_event("/backup", ip="192.168.1.70"),
        ]

        self.assertEqual(detect_sensitive_path_alerts(events), [])

    def test_non_sensitive_paths_are_ignored(self):
        events = [
            self.make_sensitive_event("/home", minute=0),
            self.make_sensitive_event("/login", minute=1),
            self.make_sensitive_event("/about", minute=2),
        ]

        self.assertEqual(detect_sensitive_path_alerts(events), [])

    def test_sensitive_requests_at_five_minute_boundary_trigger_alert(self):
        events = [
            self.make_sensitive_event("/.env", minute=0),
            self.make_sensitive_event("/admin", minute=2),
            self.make_sensitive_event("/backup", minute=5),
        ]

        self.assertEqual(len(detect_sensitive_path_alerts(events)), 1)

    def test_analysis_report_includes_sensitive_path_alerts(self):
        records = [
            {
                "ip": "192.168.1.50",
                "http_status": 200,
                "path": path,
                "timestamp": f"2026-12-22T10:0{minute}:00Z",
            }
            for minute, path in enumerate(
                ["/.env", "/admin", "/backup"]
            )
        ]

        result = analyse_security_events(self.create_dataset(records))

        self.assertEqual(len(result["security_alerts"]), 0)
        self.assertEqual(len(result["sensitive_path_alerts"]), 1)

    def test_valid_ipv4(self):
        self.assertTrue(validate_ip("192.168.1.10"))

    def test_valid_ipv6(self):
        self.assertTrue(validate_ip("2001:db8::1"))

    def test_invalid_ip(self):
        self.assertFalse(validate_ip("999.999.1.10"))

    def test_non_string_ip(self):
        self.assertFalse(validate_ip(None))

    def test_valid_utc_timestamp(self):
        timestamp = parse_timestamp("2026-12-22T10:00:00Z")
        self.assertIsNotNone(timestamp)
        self.assertEqual(timestamp.utcoffset().total_seconds(), 0)

    def test_invalid_timestamp(self):
        self.assertIsNone(parse_timestamp("not-a-timestamp"))

    def test_timestamp_without_timezone_rejected(self):
        self.assertIsNone(parse_timestamp("2026-12-22T10:00:00"))

    def test_five_401_responses_trigger_alert(self):
        records = [self.make_event() for _ in range(5)]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(len(result["security_alerts"]), 1)
        self.assertEqual(result["security_alerts"][0]["http_status"], 401)

    def test_four_401_responses_do_not_trigger_alert(self):
        records = [self.make_event() for _ in range(4)]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["security_alerts"], [])

    def test_five_401_responses_outside_window_do_not_alert(self):
        records = [
            self.make_event(timestamp=f"2026-12-22T10:{minute:02d}:00Z")
            for minute in [0, 2, 4, 6, 8]
        ]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["security_alerts"], [])

    def test_five_401_responses_at_window_boundary_trigger_alert(self):
        records = [
            self.make_event(timestamp=f"2026-12-22T10:{minute:02d}:00Z")
            for minute in [0, 1, 2, 3, 5]
        ]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(len(result["security_alerts"]), 1)

    def test_five_403_responses_trigger_alert(self):
        records = [
            self.make_event(status=403, ip="192.168.1.20")
            for _ in range(5)
        ]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(len(result["security_alerts"]), 1)
        self.assertEqual(result["security_alerts"][0]["http_status"], 403)

    def test_three_404_responses_trigger_alert(self):
        records = [
            self.make_event(status=404, ip="192.168.1.30")
            for _ in range(3)
        ]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(len(result["security_alerts"]), 1)
        self.assertEqual(result["security_alerts"][0]["http_status"], 404)

    def test_three_404_responses_outside_window_do_not_alert(self):
        records = [
            self.make_event(
                status=404,
                ip="192.168.1.30",
                timestamp=f"2026-12-22T10:{minute:02d}:00Z",
            )
            for minute in [0, 3, 6]
        ]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["security_alerts"], [])

    def test_invalid_ip_is_rejected(self):
        records = [self.make_event(ip="999.999.1.10")]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["valid_records"], 0)
        self.assertEqual(result["invalid_records"], 1)

    def test_invalid_http_status_is_rejected(self):
        records = [self.make_event(status=700)]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["invalid_records"], 1)
        self.assertEqual(result["security_alerts"], [])

    def test_missing_path_is_rejected(self):
        record = self.make_event()
        del record["path"]
        result = analyse_security_events(self.create_dataset([record]))
        self.assertEqual(result["invalid_records"], 1)

    def test_boolean_http_status_is_rejected(self):
        records = [self.make_event(status=True)]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["invalid_records"], 1)

    def test_invalid_timestamp_is_counted(self):
        records = [self.make_event(timestamp="not-a-valid-timestamp")]
        result = analyse_security_events(self.create_dataset(records))
        self.assertEqual(result["invalid_timestamps"], 1)
        self.assertEqual(result["valid_records"], 0)

    def test_missing_timestamp_is_counted(self):
        record = self.make_event()
        del record["timestamp"]

        temporary_file = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".jsonl",
            delete=False,
        )
        with temporary_file:
            temporary_file.write(json.dumps(record) + "\n")

        self.addCleanup(Path(temporary_file.name).unlink, missing_ok=True)
        result = analyse_security_events(temporary_file.name)

        self.assertEqual(result["invalid_timestamps"], 1)
        self.assertEqual(result["valid_records"], 0)

    def test_malformed_json_is_rejected(self):
        temporary_file = tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".jsonl",
            delete=False,
        )
        with temporary_file:
            temporary_file.write("{invalid json}\n")

        self.addCleanup(Path(temporary_file.name).unlink, missing_ok=True)
        result = analyse_security_events(temporary_file.name)

        self.assertEqual(result["invalid_records"], 1)
        self.assertEqual(result["valid_records"], 0)


if __name__ == "__main__":
    unittest.main()
