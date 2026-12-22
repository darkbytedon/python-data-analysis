# HTTP Request Data Analysis

## Overview

A Python command-line tool for analysing HTTP request records stored in JSON Lines (JSONL) format.

The tool evaluates request outcomes, HTTP status codes, response-time performance, slow requests, and input data quality. It supports CSV and JSON report exports.

## Features

- Analyses successful and failed requests.
- Calculates success and failure rates.
- Breaks down HTTP status codes and status classes (2xx, 3xx, 4xx, 5xx).
- Calculates minimum, maximum, mean, median, and P95 response times.
- Detects slow requests using a configurable response-time threshold.
- Distinguishes malformed JSON records from other invalid records.
- Validates input fields, data types, and HTTP status codes.
- Supports legacy records without an HTTP status code.
- Exports analysis results to CSV and JSON.
- Includes automated unit tests using Python's built-in unittest framework.

## Requirements

- Python 3.10 or later.
- No external Python packages required.

## Input Format

The input file must contain one JSON object per line.

| Field | Requirement | Description |
|---|---|---|
| request_id | Optional | Request identifier |
| status | Required | Application-level outcome: `success` or `error` |
| response_ms | Required | Non-negative response time in milliseconds |
| http_status | Optional | Integer HTTP status code from 100 to 599 |

Example:

    {"request_id":1,"status":"success","http_status":200,"response_ms":120}
    {"request_id":2,"status":"error","http_status":500,"response_ms":850}

The `http_status` field may be omitted for compatibility with older records. If supplied, it must contain a valid integer; an explicit `null` value is invalid.

**Classification note:** Success and failure counts are determined by the `status` field. HTTP status codes are analysed separately and do not override the application-level outcome.

## Usage

Analyse the included sample dataset:

    python3 analyze_requests.py sample-data/requests.jsonl

Set a custom slow-request threshold:

    python3 analyze_requests.py sample-data/requests.jsonl --slow-threshold-ms 500

The default slow-request threshold is 1000 milliseconds. A request is classified as slow when its response time is greater than the configured threshold.

Export results to CSV:

    python3 analyze_requests.py sample-data/requests.jsonl --output report.csv

Export results to JSON:

    python3 analyze_requests.py sample-data/requests.jsonl --json-output report.json

Export both formats:

    python3 analyze_requests.py sample-data/requests.jsonl --output report.csv --json-output report.json

## Analysis Metrics

### Request outcomes
- Total valid requests.
- Successful and failed request counts.
- Success and failure percentages.

### HTTP status analysis
- Individual HTTP status code counts.
- Status class counts for 2xx, 3xx, 4xx, and 5xx responses.

### Response-time analysis
- Minimum response time.
- Maximum response time.
- Mean response time.
- Median response time.
- 95th percentile (P95).
- Slow-request count and details.

### Data quality
- Malformed JSON record count.
- Invalid record count.
- Validation of required fields and supported data types.

Invalid records are excluded from request metrics and reported separately.

## Example Results

Using `sample-data/requests.jsonl`:

| Metric | Result |
|---|---:|
| Valid requests | 12 |
| Successful requests | 5 |
| Failed requests | 7 |
| Success rate | 41.67% |
| Failure rate | 58.33% |
| 2xx responses | 4 |
| 3xx responses | 1 |
| 4xx responses | 5 |
| 5xx responses | 2 |
| Minimum response time | 75 ms |
| Maximum response time | 2400 ms |
| Mean response time | 601.67 ms |
| Median response time | 235 ms |
| P95 response time | 2400 ms |
| Slow requests (default threshold) | 3 |

All included request records are synthetic.

## Testing

Run the automated test suite:

    python3 -m unittest discover -s tests -v

The project currently includes 32 automated tests covering request analysis, input validation, response-time calculations, HTTP status codes, slow-request detection, and CSV/JSON exports.

## Project Structure

    python-data-analysis/
    ├── analyze_requests.py
    ├── requests.jsonl
    ├── sample-data/
    │   └── requests.jsonl
    ├── tests/
    │   └── test_analyze_requests.py
    └── README.md

## Data Disclaimer

The included datasets contain synthetic records created for educational, development, and software-testing purposes. They do not represent real production traffic.
