import argparse
import csv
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

    results = {
        "valid_requests": total_requests,
        "successful_requests": len(successful_times),
        "failed_requests": len(failed_times),
        "invalid_json_records": invalid_json,
        "invalid_records": invalid_records,
        "success_rate_percent": (
            round(len(successful_times) / total_requests * 100, 2)
            if total_requests else 0
        ),
        "successful_average_ms": (
            round(sum(successful_times) / len(successful_times), 2)
            if successful_times else 0
        ),
        "failed_average_ms": (
            round(sum(failed_times) / len(failed_times), 2)
            if failed_times else 0
        )
    }

    print("\n=== REQUEST ANALYSIS ===")
    print("Valid requests:", results["valid_requests"])
    print("Successful requests:", results["successful_requests"])
    print("Failed requests:", results["failed_requests"])
    print("Invalid JSON records:", results["invalid_json_records"])
    print("Invalid records:", results["invalid_records"])
    print("Success rate:", results["success_rate_percent"], "%")
    print("Successful average:", results["successful_average_ms"], "ms")
    print("Failed average:", results["failed_average_ms"], "ms")

    return results



def export_to_csv(results, output_file):
    with Path(output_file).open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:
        writer = csv.writer(file)

        writer.writerow(["Metric", "Value"])

        for metric, value in results.items():
            writer.writerow([metric, value])

    print(f"CSV report exported to: {output_file}")


def export_to_json(results, output_file):
    with Path(output_file).open(
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(results, file, indent=4)

    print(f"JSON report exported to: {output_file}")



def main():
    parser = argparse.ArgumentParser(
        description="Analyze application request data stored in JSONL format."
    )

    parser.add_argument(
        "file",
        help="Path to the JSONL input file"
    )

    parser.add_argument(
        "--output",
        help="Optional path for exporting analysis results as CSV"
    )

    parser.add_argument(
        "--json-output",
        help="Optional path for exporting analysis results as JSON"
    )

    args = parser.parse_args()
    results = analyze_requests(args.file)

    if results is not None:
        if args.output:
            export_to_csv(results, args.output)

        if args.json_output:
            export_to_json(results, args.json_output)


if __name__ == "__main__":
    main()
