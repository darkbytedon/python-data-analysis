import argparse
import json
import math
from pathlib import Path


def analyze_requests(file_path):
    total_requests = 0
    successful_times = []
    failed_times = []

    invalid_json = 0
    invalid_records = 0

    try:
        with Path(file_path).open(encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):

                if not line.strip():
                    continue

                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    print(f"Invalid JSON on line {line_number}")
                    invalid_json += 1
                    continue

                if not isinstance(record, dict):
                    print(f"Invalid record structure on line {line_number}")
                    invalid_records += 1
                    continue

                if not {"status", "response_ms"}.issubset(record):
                    print(f"Missing required field on line {line_number}")
                    invalid_records += 1
                    continue

                status = record["status"]
                response_ms = record["response_ms"]

                if status not in ("success", "error"):
                    print(f"Invalid status on line {line_number}")
                    invalid_records += 1
                    continue

                if (
                    isinstance(response_ms, bool)
                    or not isinstance(response_ms, (int, float))
                    or not math.isfinite(response_ms)
                    or response_ms < 0
                ):
                    print(f"Invalid response time on line {line_number}")
                    invalid_records += 1
                    continue

                total_requests += 1

                if status == "success":
                    successful_times.append(response_ms)
                else:
                    failed_times.append(response_ms)

    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return

    print("\n=== REQUEST ANALYSIS ===")
    print("Valid requests:", total_requests)
    print("Successful requests:", len(successful_times))
    print("Failed requests:", len(failed_times))
    print("Invalid JSON records:", invalid_json)
    print("Invalid records:", invalid_records)

    if total_requests:
        print(
            "Success rate:",
            round(len(successful_times) / total_requests * 100, 2),
            "%"
        )

    if successful_times:
        print(
            "Successful average:",
            round(sum(successful_times) / len(successful_times), 2),
            "ms"
        )

    if failed_times:
        print(
            "Failed average:",
            round(sum(failed_times) / len(failed_times), 2),
            "ms"
        )


def main():
    parser = argparse.ArgumentParser(
        description="Analyze application request data stored in JSONL format."
    )

    parser.add_argument(
        "file",
        help="Path to the JSONL input file"
    )

    args = parser.parse_args()
    analyze_requests(args.file)


if __name__ == "__main__":
    main()
