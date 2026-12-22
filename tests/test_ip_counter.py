import unittest
from datetime import datetime, timedelta

from ip_counter import (
    validate_ip,
    validate_record,
    analyse_requests,
    detect_login_alerts,
)


class TestIPCounter(unittest.TestCase):

    def setUp(self):
        self.valid_record = {
            "ip": "192.168.1.10",
            "status": 401,
            "path": "/login",
            "time": "2026-12-22 10:00:00",
        }

    def test_valid_ip(self):
        self.assertTrue(validate_ip("192.168.1.10"))

    def test_invalid_ip(self):
        self.assertFalse(validate_ip("999.999.1.10"))

    def test_none_ip(self):
        self.assertFalse(validate_ip(None))

    def test_missing_required_field(self):
        record = self.valid_record.copy()
        del record["path"]

        valid, error = validate_record(record)

        self.assertFalse(valid)
        self.assertIn("Missing fields", error)

    def test_non_dictionary_record(self):
        valid, error = validate_record("invalid")

        self.assertFalse(valid)
        self.assertEqual(error, "Record is not a dictionary")

    def test_none_timestamp(self):
        record = self.valid_record.copy()
        record["time"] = None

        valid, error = validate_record(record)

        self.assertFalse(valid)
        self.assertEqual(error, "Invalid timestamp type")

    def test_malformed_timestamp(self):
        record = self.valid_record.copy()
        record["time"] = "not-a-valid-timestamp"

        failed, invalid, timestamps = analyse_requests([record])

        self.assertEqual(len(timestamps), 1)
        self.assertEqual(len(invalid), 0)
        self.assertEqual(failed, {})

    def test_five_failures_trigger_alert(self):
        start = datetime(2026, 12, 22, 10, 0, 0)
        timestamps = [
            start + timedelta(minutes=i)
            for i in range(5)
        ]

        alerts = detect_login_alerts({
            "192.168.1.10": timestamps
        })

        self.assertEqual(
            alerts,
            [("192.168.1.10", 5)]
        )

    def test_four_failures_do_not_trigger_alert(self):
        start = datetime(2026, 12, 22, 10, 0, 0)
        timestamps = [
            start + timedelta(minutes=i)
            for i in range(4)
        ]

        alerts = detect_login_alerts({
            "192.168.1.10": timestamps
        })

        self.assertEqual(alerts, [])

    def test_five_failures_outside_window_do_not_alert(self):
        start = datetime(2026, 12, 22, 10, 0, 0)
        timestamps = [
            start + timedelta(minutes=i * 2)
            for i in range(5)
        ]

        alerts = detect_login_alerts({
            "192.168.1.10": timestamps
        })

        self.assertEqual(alerts, [])


if __name__ == "__main__":
    unittest.main()
