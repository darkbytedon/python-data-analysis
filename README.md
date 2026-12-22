# HTTP Request Data Analysis

## Overview

A Python command-line tool for analysing synthetic HTTP request records stored in JSON Lines (JSONL) format.

The tool calculates request totals, success and failure counts, success rate, and average response times. It also validates input records and handles malformed or missing data.

## Features

- Reads JSONL request data.
- Counts successful and failed requests.
- Calculates success rate.
- Calculates average response time for successful and failed requests.
- Detects malformed JSON records.
- Validates required fields and data types.
- Rejects negative and invalid response times.
- Handles missing files and empty datasets.
- Includes automated unit tests.

## Requirements

- Python 3.10 or later.
- No external Python packages required.

## Input Format

Each line must contain a JSON object with:

| Field | Description |
|---|---|
| request_id | Unique request identifier |
| status | `success` or `error` |
| response_ms | Response time in milliseconds |

Example:

    {"request_id":1,"status":"success","response_ms":120}
    {"request_id":2,"status":"error","response_ms":450}

## Usage

Run the analysis:

    python3 analyze_requests.py requests.jsonl

Run the automated tests:

    python3 -m unittest discover -s tests -v

## Example Results

Using the included synthetic dataset:

- Valid requests: 6
- Successful requests: 4
- Failed requests: 2
- Success rate: 66.67%
- Successful average: 162.5 ms
- Failed average: 500.0 ms

## Validation

Invalid records are excluded from the calculations and reported separately. The tool handles malformed JSON, missing fields, invalid status values, invalid response-time values, and missing input files.

## Testing

The project includes nine automated unit tests using Python's built-in `unittest` framework.

## Data Disclaimer

All included request records are synthetic and intended for educational and software-testing purposes. They do not represent real production traffic.
