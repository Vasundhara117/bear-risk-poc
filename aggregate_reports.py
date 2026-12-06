
import csv
import json
from pathlib import Path

REPORT_DIR = Path("reports")
OUTPUT_DIR = Path("dataset")
OUTPUT_DIR.mkdir(exist_ok=True)


def write_csv(filename, rows, fields):
    with (OUTPUT_DIR / filename).open(
        "w", newline="", encoding="utf-8"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


repositories = []
packages = []
vulnerabilities = []

for report_file in REPORT_DIR.glob("*/report.json"):
    data = json.loads(report_file.read_text(encoding="utf-8"))

    repo = data.get("repository", {})
    inventory = data.get("inventory", {})
    analysis = data.get("vulnerability_analysis", {})
    scorecard = data.get("scorecard", {})

    repo_name = f"{repo.get('owner')}/{repo.get('name')}"

    repositories.append({
        "repository": repo_name,
        "components": inventory.get("component_count", 0),
        "unique_packages": inventory.get("package_count", 0),
        "dependency_relationships": len(
            inventory.get("dependencies", [])
        ),
        "scorecard_available": scorecard.get("available", False),
        "scorecard_score": scorecard.get("overall_score", ""),
        "scorecard_checks": scorecard.get("total_checks", ""),
        "packages_checked": analysis.get("packages_checked", 0),
        "packages_with_vulnerabilities": analysis.get(
            "packages_with_vulnerabilities", 0
        ),
        "unique_vulnerabilities": analysis.get(
            "unique_vulnerability_count", 0
        )
    })

    for package in inventory.get("packages", []):
        packages.append({
            "repository": repo_name,
            "name": package.get("name", ""),
            "version": package.get("version", ""),
            "purl": package.get("purl", "")
        })

    for finding in analysis.get("findings", []):
        if finding.get("vulnerability_count", 0) == 0:
            continue

        for vulnerability in finding.get("vulnerabilities", []):
            vulnerabilities.append({
                "repository": repo_name,
                "package": finding.get("name", ""),
                "version": finding.get("version", ""),
                "purl": finding.get("purl", ""),
                "vulnerability_id": vulnerability.get("id", "")
            })


write_csv(
    "repositories.csv",
    repositories,
    [
        "repository", "components", "unique_packages",
        "dependency_relationships", "scorecard_available",
        "scorecard_score", "scorecard_checks", "packages_checked",
        "packages_with_vulnerabilities", "unique_vulnerabilities"
    ]
)

write_csv(
    "packages.csv",
    packages,
    ["repository", "name", "version", "purl"]
)

write_csv(
    "vulnerabilities.csv",
    vulnerabilities,
    ["repository", "package", "version", "purl",
     "vulnerability_id"]
)

print(f"Repositories: {len(repositories)}")
print(f"Package records: {len(packages)}")
print(f"Vulnerability records: {len(vulnerabilities)}")
print(f"Dataset saved in: {OUTPUT_DIR.resolve()}")
