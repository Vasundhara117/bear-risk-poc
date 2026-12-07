
import csv
import json
from pathlib import Path

REPORT_DIR = Path("reports")
OUTPUT_DIR = Path("dataset")
OUTPUT_DIR.mkdir(exist_ok=True)

# Explicit research sample. Test repositories are excluded.
REPOSITORIES = {
    "encode-httpx",
    "expressjs-express",
    "pallets-flask",
    "psf-requests",
    "spf13-cobra",
}


def write_csv(filename, rows, fields):
    with (OUTPUT_DIR / filename).open(
        "w", newline="", encoding="utf-8-sig"
    ) as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def get_aliases(vulnerability):
    return sorted(set(vulnerability.get("aliases", [])))


def get_advisory_group(vulnerability):
    identifiers = {
        vulnerability.get("id", "")
    } | set(get_aliases(vulnerability))

    identifiers.discard("")
    return "|".join(sorted(identifiers))


def get_affected_details(vulnerability, package_name, version):
    explicitly_affected = False
    fixed_boundaries = set()

    for affected in vulnerability.get("affected", []):
        affected_package = affected.get("package", {})

        if affected_package.get("name") != package_name:
            continue

        if version in affected.get("versions", []):
            explicitly_affected = True

        for version_range in affected.get("ranges", []):
            for event in version_range.get("events", []):
                if event.get("fixed"):
                    fixed_boundaries.add(event["fixed"])

    return (
        explicitly_affected,
        "; ".join(sorted(fixed_boundaries))
    )


repositories = []
packages = []
vulnerabilities = []

for folder_name in sorted(REPOSITORIES):
    report_file = REPORT_DIR / folder_name / "report.json"

    if not report_file.exists():
        raise FileNotFoundError(f"Missing report: {report_file}")

    data = json.loads(report_file.read_text(encoding="utf-8"))

    repo = data.get("repository", {})
    inventory = data.get("inventory", {})
    analysis = data.get("vulnerability_analysis", {})
    scorecard = data.get("scorecard", {})

    repo_name = f"{repo.get('owner')}/{repo.get('name')}"

    advisory_groups = set()

    for finding in analysis.get("findings", []):
        for vulnerability in finding.get("vulnerabilities", []):
            group = get_advisory_group(vulnerability)
            if group:
                advisory_groups.add(group)

    repositories.append({
        "repository": repo_name,
        "scan_date": data.get("scan_date", ""),
        "components": inventory.get("component_count", 0),
        "unique_packages": inventory.get("package_count", 0),
        "dependency_relationships": len(
            inventory.get("dependencies", [])
        ),
        "scorecard_available": scorecard.get("available", False),
        "scorecard_date": scorecard.get("date", ""),
        "scorecard_score": scorecard.get("overall_score", ""),
        "scorecard_checks": scorecard.get("total_checks", ""),
        "packages_checked": analysis.get("packages_checked", 0),
        "packages_with_vulnerabilities": analysis.get(
            "packages_with_vulnerabilities", 0
        ),
        "advisory_records": sum(
            len(finding.get("vulnerabilities", []))
            for finding in analysis.get("findings", [])
        ),
        "unique_advisory_groups": len(advisory_groups)
    })

    for package in inventory.get("packages", []):
        packages.append({
            "repository": repo_name,
            "name": package.get("name", ""),
            "version": package.get("version", ""),
            "purl": package.get("purl", "")
        })

    for finding in analysis.get("findings", []):
        for vulnerability in finding.get("vulnerabilities", []):
            explicitly_affected, fixed_boundaries = (
                get_affected_details(
                    vulnerability,
                    finding.get("name", ""),
                    finding.get("version", "")
                )
            )

            vulnerabilities.append({
                "repository": repo_name,
                "package": finding.get("name", ""),
                "version": finding.get("version", ""),
                "purl": finding.get("purl", ""),
                "vulnerability_id": vulnerability.get("id", ""),
                "aliases": "; ".join(get_aliases(vulnerability)),
                "advisory_group": get_advisory_group(vulnerability),
                "severity": vulnerability.get(
                    "database_specific", {}
                ).get("severity", ""),
                "summary": vulnerability.get("summary", ""),
                "explicitly_listed_as_affected": explicitly_affected,
                "fixed_boundaries": fixed_boundaries,
                "published": vulnerability.get("published", ""),
                "modified": vulnerability.get("modified", ""),
                "reference": next(
                    (
                        ref.get("url", "")
                        for ref in vulnerability.get("references", [])
                        if ref.get("url")
                    ),
                    ""
                )
            })


write_csv(
    "repositories.csv",
    repositories,
    [
        "repository", "scan_date", "components", "unique_packages",
        "dependency_relationships", "scorecard_available",
        "scorecard_date", "scorecard_score", "scorecard_checks",
        "packages_checked", "packages_with_vulnerabilities",
        "advisory_records", "unique_advisory_groups"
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
    [
        "repository", "package", "version", "purl",
        "vulnerability_id", "aliases", "advisory_group",
        "severity", "summary", "explicitly_listed_as_affected",
        "fixed_boundaries", "published", "modified", "reference"
    ]
)

print(f"Repositories: {len(repositories)}")
print(f"Package records: {len(packages)}")
print(f"Vulnerability records: {len(vulnerabilities)}")
print(
    "Unique advisory groups across sample: "
    f"{len(set(row['advisory_group'] for row in vulnerabilities))}"
)
print(f"Dataset saved in: {OUTPUT_DIR.resolve()}")
