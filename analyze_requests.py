import argparse
import csv
import json
import math
import statistics
from collections import Counter
from pathlib import Path


def calculate_percentile(values, percentile):
    """Calculate a percentile using the nearest-rank method."""
    if not values:
        return 0

    ordered = sorted(values)
    rank = math.ceil(percentile / 100 * len(ordered))
    return ordered[max(rank - 1, 0)]


def calculate_statistics(values):
    """Calculate response-time statistics."""
    if not values:
        return {
            "count": 0,
            "minimum_ms": 0,
            "maximum_ms": 0,
            "average_ms": 0,
            "median_ms": 0,
            "p95_ms": 0
        }

    return {
        "count": len(values),
        "minimum_ms": round(min(values), 2),
        "maximum_ms": round(max(values), 2),
        "average_ms": round(statistics.mean(values), 2),
        "median_ms": round(statistics.median(values), 2),
        "p95_ms": round(calculate_percentile(values, 95), 2)
    }


def analyze_requests(file_path, slow_threshold_ms=1000):
    if (
        isinstance(slow_threshold_ms, bool)
        or not isinstance(slow_threshold_ms, (int, float))
        or (
            isinstance(slow_threshold_ms, float)
            and not math.isfinite(slow_threshold_ms)
        )
        or slow_threshold_ms < 0
    ):
        raise ValueError(
            "slow_threshold_ms must be a finite, non-negative number"
        )

    successful_times = []
    failed_times = []
    all_times = []

    status_codes = Counter()
    status_classes = Counter()
    slow_requests = []

    invalid_json = 0
    invalid_records = 0
    valid_requests = 0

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
                has_http_status = "http_status" in record
                http_status = record.get("http_status")

                if status not in ("success", "error"):
                    print(f"Invalid status on line {line_number}")
                    invalid_records += 1
                    continue

                if isinstance(response_ms, bool) or not isinstance(
                    response_ms, (int, float)
                ):
                    finite_response_time = False
                else:
                    try:
                        finite_response_time = math.isfinite(response_ms)
                    except OverflowError:
                        finite_response_time = False

                if not finite_response_time or response_ms < 0:
                    print(f"Invalid response time on line {line_number}")
                    invalid_records += 1
                    continue

                if has_http_status and (
                    http_status is None
                    or isinstance(http_status, bool)
                    or not isinstance(http_status, int)
                    or not 100 <= http_status <= 599
                ):
                    print(f"Invalid HTTP status code on line {line_number}")
                    invalid_records += 1
                    continue

                valid_requests += 1
                all_times.append(response_ms)

                if status == "success":
                    successful_times.append(response_ms)
                else:
                    failed_times.append(response_ms)

                if has_http_status:
                    status_codes[str(http_status)] += 1
                    status_classes[f"{http_status // 100}xx"] += 1

                if response_ms > slow_threshold_ms:
                    slow_requests.append({
                        "line_number": line_number,
                        "request_id": record.get("request_id"),
                        "status": status,
                        "http_status": http_status,
                        "response_ms": response_ms
                    })

    except FileNotFoundError:
        print(f"Error: File not found: {file_path}")
        return None

    successful_count = len(successful_times)
    failed_count = len(failed_times)

    results = {
        "valid_requests": valid_requests,
        "successful_requests": successful_count,
        "failed_requests": failed_count,
        "success_rate_percent": (
            round(successful_count / valid_requests * 100, 2)
            if valid_requests else 0
        ),
        "failure_rate_percent": (
            round(failed_count / valid_requests * 100, 2)
            if valid_requests else 0
        ),
        "invalid_json_records": invalid_json,
        "invalid_records": invalid_records,
        "http_status_code_counts": dict(sorted(status_codes.items())),
        "http_status_class_counts": dict(sorted(status_classes.items())),
        "response_time_statistics": calculate_statistics(all_times),
        "successful_average_ms": (
            round(statistics.mean(successful_times), 2)
            if successful_times else 0
        ),
        "failed_average_ms": (
            round(statistics.mean(failed_times), 2)
            if failed_times else 0
        ),
        "slow_request_threshold_ms": slow_threshold_ms,
        "slow_request_count": len(slow_requests),
        "slow_requests": slow_requests
    }

    print("\n=== HTTP REQUEST ANALYSIS ===")
    print("Valid requests:", valid_requests)
    print("Successful requests:", successful_count)
    print("Failed requests:", failed_count)
    print("Success rate:", results["success_rate_percent"], "%")
    print("Failure rate:", results["failure_rate_percent"], "%")
    print("Invalid JSON records:", invalid_json)
    print("Invalid records:", invalid_records)

    print("\n=== HTTP STATUS CODE BREAKDOWN ===")
    for code, count in results["http_status_code_counts"].items():
        print(f"HTTP {code}: {count}")

    print("\n=== HTTP STATUS CLASS BREAKDOWN ===")
    for status_class, count in results["http_status_class_counts"].items():
        print(f"{status_class}: {count}")


    print("\n=== RESPONSE TIME STATISTICS ===")
    for metric, value in results["response_time_statistics"].items():
        print(f"{metric}: {value}")

    print("\n=== SLOW REQUEST ANALYSIS ===")
    print("Threshold:", slow_threshold_ms, "ms")
    print("Slow requests:", len(slow_requests))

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
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False)
            writer.writerow([metric, value])

    print(f"CSV report exported to: {output_file}")


def export_to_json(results, output_file):
    with Path(output_file).open(
        "w",
        encoding="utf-8"
    ) as file:
        json.dump(results, file, indent=4, allow_nan=False)

    print(f"JSON report exported to: {output_file}")


def positive_threshold(value):
    try:
        threshold = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            "Threshold must be a number."
        ) from error

    if not math.isfinite(threshold) or threshold < 0:
        raise argparse.ArgumentTypeError(
            "Threshold must be a finite, non-negative number."
        )

    return threshold


def main():
    parser = argparse.ArgumentParser(
        description="Analyze HTTP request data stored in JSONL format."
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

    parser.add_argument(
        "--slow-threshold-ms",
        type=positive_threshold,
        default=1000,
        help="Slow-request threshold in milliseconds (default: 1000)"
    )

    args = parser.parse_args()

    results = analyze_requests(
        args.file,
        slow_threshold_ms=args.slow_threshold_ms
    )

    if results is None:
        return 1

    if args.output:
        export_to_csv(results, args.output)

    if args.json_output:
        export_to_json(results, args.json_output)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
