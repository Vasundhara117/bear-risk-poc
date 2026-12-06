
import csv
import json
import sys
from pathlib import Path

REPORTS = Path("reports")


def read_csv(filename):
    path = REPORTS / filename

    if not path.exists():
        raise FileNotFoundError(f"Required report not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        return list(csv.DictReader(file))


def build_summary(repo_name):
    packages = read_csv(f"{repo_name}_packages.csv")
    osv_results = read_csv(f"{repo_name}_osv_summary.csv")
    checks = read_csv(f"{repo_name}_scorecard_checks.csv")

    scorecard_file = REPORTS / f"{repo_name}_scorecard.json"

    with scorecard_file.open("r", encoding="utf-8-sig") as file:
        scorecard = json.load(file)

    vulnerability_count = sum(
        int(row.get("vulnerability_count") or 0)
        for row in osv_results
    )

    unavailable_checks = sum(
        row.get("check_score") == "-1"
        for row in checks
    )

    zero_score_checks = sum(
        row.get("check_score") == "0"
        for row in checks
    )

    summary = {
        "repository": scorecard.get("repo", {}).get("name", repo_name),
        "scan_date": scorecard.get("date", ""),
        "scorecard_score": scorecard.get("score", ""),
        "packages_scanned": len(packages),
        "known_vulnerabilities": vulnerability_count,
        "scorecard_checks": len(checks),
        "zero_score_checks": zero_score_checks,
        "unavailable_checks": unavailable_checks
    }

    output = REPORTS / f"{repo_name}_repository_summary.csv"

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=summary.keys()
        )
        writer.writeheader()
        writer.writerow(summary)

    print("\nRepository summary generated:")
    for key, value in summary.items():
        print(f"{key}: {value}")

    print(f"Saved to: {output}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/build_repository_summary.py <repository_name>")
        sys.exit(1)

    build_summary(sys.argv[1])
