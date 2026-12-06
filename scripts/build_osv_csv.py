
import csv
import json
import sys
from pathlib import Path

REPORTS = Path("reports")


def build_osv_csv(repo_name):
    packages_file = REPORTS / f"{repo_name}_packages.csv"
    osv_file = REPORTS / f"{repo_name}_osv_results.json"
    output_file = REPORTS / f"{repo_name}_osv_summary.csv"

    with packages_file.open("r", encoding="utf-8-sig") as file:
        packages = list(csv.DictReader(file))

    with osv_file.open("r", encoding="utf-8-sig") as file:
        osv_data = json.load(file)

    results = osv_data.get("results", [])

    if len(results) != len(packages):
        raise ValueError(
            f"OSV returned {len(results)} results for "
            f"{len(packages)} packages."
        )

    rows = []

    for package, result in zip(packages, results):
        vulnerabilities = result.get("vulns", [])

        rows.append({
            "name": package["name"],
            "version": package["version"],
            "purl": package["purl"],
            "vulnerability_count": len(vulnerabilities),
            "vulnerability_ids": ";".join(
                vuln.get("id", "") for vuln in vulnerabilities
            )
        })

    with output_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=[
                "name",
                "version",
                "purl",
                "vulnerability_count",
                "vulnerability_ids"
            ]
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"Saved {len(rows)} package results to {output_file}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python scripts/build_osv_csv.py <repository_name>")
        sys.exit(1)

    build_osv_csv(sys.argv[1])
