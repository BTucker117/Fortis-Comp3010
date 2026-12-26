import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

# Add the project root so this script can import core.
PROJECT_ROOT = Path(__file__).resolve().parents[3]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core import vectorstore


EVALUATION_DIR = Path(__file__).resolve().parent
RESULTS_DIR = EVALUATION_DIR / "results"
DEFAULT_CASES = EVALUATION_DIR / "retrieval_cases.json"


def get_result_id(hit, framework):
    """Extract the comparable identifier from a retrieval result."""
    metadata = hit.get("metadata") or {}

    if framework == "MITRE_ATTACK":
        return metadata.get("attack_id")

    if framework == "CISA_KEV":
        return metadata.get("control_id")

    return metadata.get("control_id")


def load_cases(path):
    with path.open("r", encoding="utf-8") as file:
        data = json.load(file)

    cases = data.get("cases", [])

    if not cases:
        raise ValueError("No retrieval test cases were found.")

    for case in cases:
        required = ("id", "framework", "query", "expected_id")
        if any(not case.get(field) for field in required):
            raise ValueError(f"Invalid test case: {case}")

    return cases


def run_retrieval(case, top_k):
    """Run one hybrid retrieval query and return its timing and results."""
    start = perf_counter()

    hits = vectorstore.query_frameworks_hybrid(
        query=case["query"],
        top_k=top_k,
        framework=case["framework"],
        object_type="attack-pattern" if ["framework"] == "MITRE_ATTACK" else None,
    )

    elapsed_ms = (perf_counter() - start) * 1000

    result_ids = [
        get_result_id(hit, case["framework"])
        for hit in hits
    ]

    # Ignore records without a comparable CVE or ATT&CK identifier.
    result_ids = [value for value in result_ids if value]

    expected_id = case["expected_id"]

    rank = (
        result_ids.index(expected_id) + 1
        if expected_id in result_ids
        else None
    )

    return {
        "latency_ms": round(elapsed_ms, 3),
        "hit": rank is not None,
        "rank": rank,
        "result_ids": result_ids,
    }


def summarise(rows):
    """Calculate overall and per-framework evaluation metrics."""
    grouped = defaultdict(list)

    for row in rows:
        grouped[row["framework"]].append(row)

    summaries = {}

    for framework, framework_rows in grouped.items():
        latencies = [row["latency_ms"] for row in framework_rows]

        hits = sum(row["hit"] for row in framework_rows)

        reciprocal_ranks = [
            1 / row["rank"] if row["rank"] else 0
            for row in framework_rows
        ]

        # Count each expected record once, even if it has multiple queries.
        expected_ids = {
            row["expected_id"] for row in framework_rows
        }

        retrieved_ids = {
            row["expected_id"]
            for row in framework_rows
            if row["hit"]
        }

        summaries[framework] = {
            "queries_tested": len(framework_rows),
            "hit_rate_at_5_percent": round(
                hits / len(framework_rows) * 100, 2
            ),
            "mean_reciprocal_rank": round(
                statistics.mean(reciprocal_ranks), 4
            ),
            "average_latency_ms": round(
                statistics.mean(latencies), 3
            ),
            "median_latency_ms": round(
                statistics.median(latencies), 3
            ),
            "unique_records_tested": len(expected_ids),
            "unique_records_retrieved": len(retrieved_ids),
            "retrieval_coverage_percent": round(
                len(retrieved_ids) / len(expected_ids) * 100, 2
            ),
        }

    return summaries


def main():
    parser = argparse.ArgumentParser(
        description="Fortis hybrid retrieval benchmark"
    )
    parser.add_argument(
        "--runs", type=int, default=3,
        help="Measured repetitions per test case"
    )
    parser.add_argument(
        "--top-k", type=int, default=5,
        help="Number of retrieval results to evaluate"
    )
    parser.add_argument(
        "--cases", type=Path, default=DEFAULT_CASES,
        help="Path to the retrieval test-case JSON file"
    )

    args = parser.parse_args()

    if args.runs < 1 or args.top_k < 1:
        parser.error("--runs and --top-k must both be at least 1")

    cases = load_cases(args.cases)

    print(f"Loaded {len(cases)} retrieval test cases.")
    print(f"Measured runs per case: {args.runs}")
    print(f"Evaluating the top {args.top_k} results.")

    # Warm up each framework once before collecting measurements.
    warmed_frameworks = set()

    for case in cases:
        framework = case["framework"]

        if framework not in warmed_frameworks:
            print(f"Warming up {framework}...")
            vectorstore.query_frameworks_hybrid(
                query=case["query"],
                top_k=args.top_k,
                framework=framework,
            )
            warmed_frameworks.add(framework)

    rows = []

    for index, case in enumerate(cases, start=1):
        print(
            f"[{index}/{len(cases)}] "
            f"{case['id']}: {case['expected_id']}"
        )

        for run_number in range(1, args.runs + 1):
            result = run_retrieval(case, args.top_k)

            rows.append({
                "case_id": case["id"],
                "framework": case["framework"],
                "query": case["query"],
                "expected_id": case["expected_id"],
                "run": run_number,
                "latency_ms": result["latency_ms"],
                "hit": result["hit"],
                "rank": result["rank"] or "",
                "top_result_ids": json.dumps(result["result_ids"]),
            })

            status = "HIT" if result["hit"] else "MISS"
            print(
                f"    Run {run_number}: {status} "
                f"({result['latency_ms']} ms)"
            )

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    csv_path = RESULTS_DIR / f"retrieval_results_{timestamp}.csv"
    summary_path = RESULTS_DIR / f"retrieval_summary_{timestamp}.json"

    fieldnames = [
        "case_id",
        "framework",
        "query",
        "expected_id",
        "run",
        "latency_ms",
        "hit",
        "rank",
        "top_result_ids",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    summary = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "runs_per_case": args.runs,
        "top_k": args.top_k,
        "total_measured_queries": len(rows),
        "frameworks": summarise(rows),
    }

    with summary_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4)

    print("\n--- Retrieval benchmark summary ---")

    for framework, metrics in summary["frameworks"].items():
        print(f"\n{framework}")
        print(
            f"Hit Rate@{args.top_k}: "
            f"{metrics['hit_rate_at_5_percent']}%"
        )
        print(
            f"MRR: {metrics['mean_reciprocal_rank']}"
        )
        print(
            f"Average latency: "
            f"{metrics['average_latency_ms']} ms"
        )
        print(
            f"Median latency: "
            f"{metrics['median_latency_ms']} ms"
        )
        print(
            f"Retrieval coverage: "
            f"{metrics['retrieval_coverage_percent']}%"
        )

    print(f"\nCSV results: {csv_path}")
    print(f"Summary: {summary_path}")


if __name__ == "__main__":
    main()