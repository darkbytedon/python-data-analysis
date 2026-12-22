import csv
import json
import tempfile
import unittest
from pathlib import Path

from analyze_requests import (
    analyze_requests,
    calculate_percentile,
    calculate_statistics,
    export_to_csv,
    export_to_json,
    positive_threshold,
)


class TestRequestAnalysis(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.temp_path = Path(self.temp_dir.name)

    def create_jsonl(self, records, filename="test.jsonl"):
        path = self.temp_path / filename
        with path.open("w", encoding="utf-8") as file:
            for record in records:
                if isinstance(record, str):
                    file.write(record + "\n")
                else:
                    file.write(json.dumps(record) + "\n")
        return path

    def analyze(self, records, threshold=1000):
        path = self.create_jsonl(records)
        return analyze_requests(path, threshold)

    def test_legacy_records_without_http_status(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100},
            {"status": "error", "response_ms": 200},
        ])
        self.assertEqual(results["valid_requests"], 2)
        self.assertEqual(results["http_status_code_counts"], {})

    def test_http_status_code_counts(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100, "http_status": 200},
            {"status": "success", "response_ms": 150, "http_status": 200},
            {"status": "error", "response_ms": 300, "http_status": 404},
        ])
        self.assertEqual(
            results["http_status_code_counts"],
            {"200": 2, "404": 1}
        )

    def test_http_status_class_counts(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100, "http_status": 200},
            {"status": "success", "response_ms": 100, "http_status": 301},
            {"status": "error", "response_ms": 100, "http_status": 404},
            {"status": "error", "response_ms": 100, "http_status": 500},
        ])
        self.assertEqual(
            results["http_status_class_counts"],
            {"2xx": 1, "3xx": 1, "4xx": 1, "5xx": 1}
        )

    def test_success_and_failure_rates(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100},
            {"status": "success", "response_ms": 100},
            {"status": "error", "response_ms": 100},
        ])
        self.assertEqual(results["success_rate_percent"], 66.67)
        self.assertEqual(results["failure_rate_percent"], 33.33)

    def test_response_time_statistics(self):
        results = self.analyze([
            {"status": "success", "response_ms": 10},
            {"status": "success", "response_ms": 20},
            {"status": "error", "response_ms": 30},
            {"status": "error", "response_ms": 40},
            {"status": "success", "response_ms": 50},
        ])
        stats = results["response_time_statistics"]
        self.assertEqual(stats["count"], 5)
        self.assertEqual(stats["minimum_ms"], 10)
        self.assertEqual(stats["maximum_ms"], 50)
        self.assertEqual(stats["average_ms"], 30)
        self.assertEqual(stats["median_ms"], 30)
        self.assertEqual(stats["p95_ms"], 50)

    def test_empty_statistics(self):
        stats = calculate_statistics([])
        self.assertEqual(stats["count"], 0)
        self.assertEqual(stats["p95_ms"], 0)

    def test_single_value_statistics(self):
        stats = calculate_statistics([125])
        self.assertEqual(stats["minimum_ms"], 125)
        self.assertEqual(stats["maximum_ms"], 125)
        self.assertEqual(stats["median_ms"], 125)

    def test_nearest_rank_percentile(self):
        self.assertEqual(calculate_percentile([1, 2, 3, 4, 5], 95), 5)
        self.assertEqual(calculate_percentile([10, 20, 30, 40], 95), 40)

    def test_empty_percentile(self):
        self.assertEqual(calculate_percentile([], 95), 0)

    def test_slow_request_detection(self):
        results = self.analyze([
            {"request_id": 1, "status": "success", "response_ms": 500},
            {"request_id": 2, "status": "error", "response_ms": 1500},
        ])
        self.assertEqual(results["slow_request_count"], 1)
        self.assertEqual(results["slow_requests"][0]["request_id"], 2)
        self.assertEqual(results["slow_requests"][0]["line_number"], 2)

    def test_slow_request_threshold_is_strict(self):
        results = self.analyze([
            {"status": "success", "response_ms": 1000},
        ], threshold=1000)
        self.assertEqual(results["slow_request_count"], 0)

    def test_custom_slow_threshold(self):
        results = self.analyze([
            {"status": "success", "response_ms": 600},
        ], threshold=500)
        self.assertEqual(results["slow_request_count"], 1)

    def test_empty_file(self):
        path = self.create_jsonl([])
        results = analyze_requests(path)
        self.assertEqual(results["valid_requests"], 0)
        self.assertEqual(results["success_rate_percent"], 0)

    def test_missing_file(self):
        results = analyze_requests(self.temp_path / "missing.jsonl")
        self.assertIsNone(results)

    def test_malformed_json(self):
        path = self.create_jsonl(["{invalid json"])
        results = analyze_requests(path)
        self.assertEqual(results["invalid_json_records"], 1)

    def test_non_dictionary_record(self):
        path = self.create_jsonl(['["not", "an", "object"]'])
        results = analyze_requests(path)
        self.assertEqual(results["invalid_records"], 1)

    def test_missing_required_field(self):
        results = self.analyze([{"status": "success"}])
        self.assertEqual(results["invalid_records"], 1)

    def test_invalid_status(self):
        results = self.analyze([
            {"status": "unknown", "response_ms": 100}
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_negative_response_time(self):
        results = self.analyze([
            {"status": "success", "response_ms": -1}
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_string_response_time(self):
        results = self.analyze([
            {"status": "success", "response_ms": "100"}
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_boolean_response_time(self):
        results = self.analyze([
            {"status": "success", "response_ms": True}
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_nan_response_time(self):
        results = self.analyze([
            '{"status":"success","response_ms":NaN}'
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_infinite_response_time(self):
        results = self.analyze([
            '{"status":"success","response_ms":Infinity}'
        ])
        self.assertEqual(results["invalid_records"], 1)

    def test_invalid_http_status_code(self):
        for code in (99, 600, 200.5, True, "200"):
            with self.subTest(code=code):
                results = self.analyze([
                    {
                        "status": "success",
                        "response_ms": 100,
                        "http_status": code
                    }
                ])
                self.assertEqual(results["invalid_records"], 1)

    def test_null_http_status_is_invalid(self):
        results = self.analyze([
            {
                "status": "success",
                "response_ms": 100,
                "http_status": None
            }
        ])
        self.assertEqual(results["valid_requests"], 0)
        self.assertEqual(results["invalid_records"], 1)

    def test_csv_export(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100}
        ])
        output = self.temp_path / "report.csv"
        export_to_csv(results, output)

        with output.open(encoding="utf-8", newline="") as file:
            rows = list(csv.reader(file))

        self.assertEqual(rows[0], ["Metric", "Value"])
        self.assertTrue(any(row[0] == "valid_requests" for row in rows))

    def test_json_export(self):
        results = self.analyze([
            {"status": "success", "response_ms": 100}
        ])
        output = self.temp_path / "report.json"
        export_to_json(results, output)

        with output.open(encoding="utf-8") as file:
            exported = json.load(file)

        self.assertEqual(exported["valid_requests"], 1)
        self.assertIn("response_time_statistics", exported)

    def test_non_negative_threshold(self):
        self.assertEqual(positive_threshold("0"), 0)
        self.assertEqual(positive_threshold("500"), 500)

    def test_invalid_threshold(self):
        for value in ("-1", "nan", "inf", "invalid"):
            with self.subTest(value=value):
                with self.assertRaises(Exception):
                    positive_threshold(value)


    def test_extremely_large_response_time(self):
        results = self.analyze([
            {"status": "success", "response_ms": 10 ** 1000}
        ])
        self.assertEqual(results["invalid_records"], 1)
        self.assertEqual(results["valid_requests"], 0)

    def test_direct_negative_threshold_rejected(self):
        path = self.create_jsonl([
            {"status": "success", "response_ms": 100}
        ])
        with self.assertRaises(ValueError):
            analyze_requests(path, slow_threshold_ms=-1)

    def test_extremely_large_integer_threshold(self):
        path = self.create_jsonl([
            {"status": "success", "response_ms": 100}
        ])

        results = analyze_requests(
            path,
            slow_threshold_ms=10 ** 400
        )

        self.assertIsNotNone(results)
        self.assertEqual(results["valid_requests"], 1)
        self.assertEqual(results["slow_request_count"], 0)


    def test_direct_non_finite_threshold_rejected(self):
        path = self.create_jsonl([
            {"status": "success", "response_ms": 100}
        ])
        for threshold in (float("nan"), float("inf")):
            with self.subTest(threshold=threshold):
                with self.assertRaises(ValueError):
                    analyze_requests(path, slow_threshold_ms=threshold)


if __name__ == "__main__":
    unittest.main()
