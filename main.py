import argparse
import json
import sys
import os
from scanner import scan_repo, LeakReport

def positive_int(value: str) -> int:
    ivalue = int(value)
    if ivalue <= 0:
        raise argparse.ArgumentTypeError(f"{value} is not a positive integer")
    return ivalue

def deduplicate_findings(findings: list[LeakReport]) -> list[LeakReport]:
    """Remove duplicates by (commit, file, line_start, finding)."""
    seen: set[tuple] = set()
    unique_findings: list[LeakReport] = []

    for f in findings:
        key = (f.commit, f.file, f.line_start, f.finding)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    return unique_findings


def main():
    parser = argparse.ArgumentParser(description="Scan a Git repository for secrets.")
    parser.add_argument(
        "--repo", required=True, help="Path or URL to the Git repository."
    )
    parser.add_argument(
        "--n", type=positive_int, default=1, help="Number of last commits to scan."
    )
    parser.add_argument(
        "--out", default="report.json", help="Output file for the JSON report."
    )

    args = parser.parse_args()

    if not os.environ.get("GOOGLE_API_KEY"):
        print("GOOGLE_API_KEY environment variable not set.", file=sys.stderr)
        sys.exit(1)

    findings = scan_repo(args.repo, args.n)
    findings = deduplicate_findings(findings)
    json_data = [f.model_dump() for f in findings]  # convert from pydantic to python

    with open("report.json", "w", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2)  # convert from python to json

    print(f"Scan complete. {len(findings)} findings written to {args.out}")


if __name__ == "__main__":
    main()
