import csv
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from analyze_requests import analyze_requests, export_to_csv, export_to_json


class TestRequestAnalysis(unittest.TestCase):

    def run_analysis(self, records):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "test.jsonl"

            file_path.write_text(
                "\n".join(records),
                encoding="utf-8"
            )

            with patch("builtins.print") as mock_print:
                analyze_requests(file_path)

            output = "\n".join(
                " ".join(str(arg) for arg in call.args)
                for call in mock_print.call_args_list
            )

            return output

    def test_valid_records(self):
        records = [
            '{"status":"success","response_ms":100}',
            '{"status":"error","response_ms":300}'
        ]

        output = self.run_analysis(records)

        self.assertIn("Valid requests: 2", output)
        self.assertIn("Successful requests: 1", output)
        self.assertIn("Failed requests: 1", output)

    def test_malformed_json(self):
        records = [
            '{"status":"success","response_ms":100}',
            '{"status":'
        ]

        output = self.run_analysis(records)

        self.assertIn("Invalid JSON records: 1", output)

    def test_missing_field(self):
        records = [
            '{"status":"success"}'
        ]

        output = self.run_analysis(records)

        self.assertIn("Missing required field on line 1", output)
        self.assertIn("Invalid records: 1", output)

    def test_invalid_response_time(self):
        records = [
            '{"status":"success","response_ms":"fast"}'
        ]

        output = self.run_analysis(records)

        self.assertIn("Invalid records: 1", output)

    def test_negative_response_time(self):
        records = [
            '{"status":"success","response_ms":-10}'
        ]

        output = self.run_analysis(records)

        self.assertIn("Invalid records: 1", output)

    def test_invalid_status(self):
        records = [
            '{"status":"unknown","response_ms":100}'
        ]

        output = self.run_analysis(records)

        self.assertIn("Invalid records: 1", output)


    def test_empty_file(self):
        output = self.run_analysis([])

        self.assertIn("Valid requests: 0", output)

    def test_non_dictionary_record(self):
        records = ['["success", 100]']

        output = self.run_analysis(records)

        self.assertIn("Invalid record structure on line 1", output)
        self.assertIn("Invalid records: 1", output)

    def test_missing_file(self):
        with patch("builtins.print") as mock_print:
            analyze_requests("file_that_does_not_exist.jsonl")

        output = " ".join(
            " ".join(str(arg) for arg in call.args)
            for call in mock_print.call_args_list
        )

        self.assertIn("File not found", output)


    def test_export_to_csv(self):
        results = {
            "valid_requests": 6,
            "successful_requests": 4,
            "failed_requests": 2,
            "success_rate_percent": 66.67
        }

        with tempfile.TemporaryDirectory() as directory:
            output_file = Path(directory) / "report.csv"

            with patch("builtins.print"):
                export_to_csv(results, output_file)

            with output_file.open(
                encoding="utf-8",
                newline=""
            ) as file:
                rows = list(csv.reader(file))

        self.assertEqual(rows[0], ["Metric", "Value"])
        self.assertIn(["valid_requests", "6"], rows)
        self.assertIn(["successful_requests", "4"], rows)
        self.assertIn(["success_rate_percent", "66.67"], rows)



    def test_export_to_json(self):
        results = {
            "valid_requests": 6,
            "successful_requests": 4,
            "failed_requests": 2,
            "success_rate_percent": 66.67
        }

        with tempfile.TemporaryDirectory() as directory:
            output_file = Path(directory) / "report.json"

            with patch("builtins.print"):
                export_to_json(results, output_file)

            with output_file.open(encoding="utf-8") as file:
                exported_results = json.load(file)

        self.assertEqual(exported_results["valid_requests"], 6)
        self.assertEqual(exported_results["successful_requests"], 4)
        self.assertEqual(exported_results["failed_requests"], 2)
        self.assertEqual(exported_results["success_rate_percent"], 66.67)


if __name__ == "__main__":
    unittest.main()
