import argparse
import csv
import json
import statistics
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


EVALUATION_DIR = Path(__file__).resolve().parent
RESULTS_DIR = EVALUATION_DIR / "results"
DEFAULT_CASES = EVALUATION_DIR / "response_cases.json"


def load_cases(path):
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    cases = data.get("cases", [])

    if not cases:
        raise ValueError("No response test cases were found.")

    return cases


def send_chat_request(url, engagement_id, message):
    payload = {
        "engagement_id": engagement_id,
        "message": message,
        "history": []
    }

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    start = time.perf_counter()

    try:
        with urllib.request.urlopen(request, timeout=300) as response:
            response_body = response.read()
            status_code = response.status

    except urllib.error.HTTPError as error:
        error_body = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"Chat API returned HTTP {error.code}: {error_body}"
        ) from error

    except urllib.error.URLError as error:
        raise RuntimeError(
            f"Could not connect to Fortis: {error.reason}"
        ) from error

    elapsed_ms = (time.perf_counter() - start) * 1000

    data = json.loads(response_body.decode("utf-8"))
    reply = data.get("reply", "")

    if not reply:
        raise RuntimeError(
            f"Fortis returned no reply. HTTP status: {status_code}"
        )

    return elapsed_ms, reply


def main():
    parser = argparse.ArgumentParser(
        description="Fortis end-to-end response latency benchmark"
    )

    parser.add_argument(
        "--engagement-id",
        required=True,
        help="Existing Fortis engagement ID to use for testing",
    )
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8757/chat",
        help="Fortis chat endpoint URL",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=3,
        help="Measured repetitions per prompt",
    )
    parser.add_argument(
        "--warmups",
        type=int,
        default=1,
        help="Unrecorded warm-up requests per prompt",
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=DEFAULT_CASES,
        help="Path to the response test-case JSON file",
    )

    args = parser.parse_args()

    if args.runs < 1 or args.warmups < 0:
        parser.error("--runs must be at least 1 and --warmups cannot be negative")

    cases = load_cases(args.cases)
    rows = []

    print(f"Loaded {len(cases)} response test cases.")
    print(f"Measured runs per case: {args.runs}")

    for index, case in enumerate(cases, start=1):
        case_id = case["id"]
        message = case["message"]

        print(f"\n[{index}/{len(cases)}] {case_id}")

        # Warm-up requests are deliberately excluded from the results.
        for warmup in range(args.warmups):
            print(f"    Warm-up {warmup + 1}/{args.warmups}")

            send_chat_request(
                args.url,
                args.engagement_id,
                message,
            )

        for run_number in range(1, args.runs + 1):
            latency_ms, reply = send_chat_request(
                args.url,
                args.engagement_id,
                message,
            )

            rows.append({
                "case_id": case_id,
                "run": run_number,
                "latency_ms": round(latency_ms, 3),
                "response_characters": len(reply),
            })

            print(
                f"    Run {run_number}: "
                f"{latency_ms / 1000:.2f} seconds"
            )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    csv_path = RESULTS_DIR / f"response_results_{timestamp}.csv"
    summary_path = RESULTS_DIR / f"response_summary_{timestamp}.json"

    fieldnames = [
        "case_id",
        "run",
        "latency_ms",
        "response_characters",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    latencies = [row["latency_ms"] for row in rows]

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "endpoint": args.url,
        "engagement_id": args.engagement_id,
        "runs_per_case": args.runs,
        "warmups_per_case": args.warmups,
        "total_measured_responses": len(rows),
        "average_response_latency_ms": round(
            statistics.mean(latencies), 3
        ),
        "median_response_latency_ms": round(
            statistics.median(latencies), 3
        ),
        "minimum_response_latency_ms": round(
            min(latencies), 3
        ),
        "maximum_response_latency_ms": round(
            max(latencies), 3
        ),
    }

    with summary_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n--- Response benchmark summary ---")
    print(
        f"Average response latency: "
        f"{summary['average_response_latency_ms']} ms"
    )
    print(
        f"Median response latency: "
        f"{summary['median_response_latency_ms']} ms"
    )
    print(
        f"Minimum response latency: "
        f"{summary['minimum_response_latency_ms']} ms"
    )
    print(
        f"Maximum response latency: "
        f"{summary['maximum_response_latency_ms']} ms"
    )

    print(f"\nCSV results: {csv_path}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()