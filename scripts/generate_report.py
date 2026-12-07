
import json
import csv
from pathlib import Path


def generate_report(result):
    repo = result["repository"]
    owner = repo["owner"]
    name = repo["name"]

    output_dir = Path("reports") / f"{owner}-{name}"
    output_dir.mkdir(parents=True, exist_ok=True)

    json_file = output_dir / "report.json"
    markdown_file = output_dir / "report.md"
    csv_file = output_dir / "components.csv"

    inventory = result["inventory"]
    packages = inventory["packages"]
    dependencies = inventory["dependencies"]

    vulnerability = result["vulnerability_analysis"]
    findings = vulnerability.get("findings", [])

    vulnerable_packages = [
        finding for finding in findings
        if finding.get("vulnerability_count", 0) > 0
    ]

    unique_ids = set()

    for finding in vulnerable_packages:
        for vuln in finding.get("vulnerabilities", []):
            identifiers = {
                vuln.get("id", "")
            } | set(vuln.get("aliases", []))

            identifiers.discard("")

            if identifiers:
                unique_ids.add(frozenset(identifiers))

    # Save complete JSON
    with json_file.open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=4, ensure_ascii=False)

    # Export CSV inventory
    with csv_file.open("w", newline="", encoding="utf-8-sig") as file:
        fields = ["name", "version", "purl", "type"]
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()

        for package in packages:
            writer.writerow({
                field: package.get(field, "")
                for field in fields
            })

    # Markdown report
    lines = [
        f"# Supply Chain Risk Report: {owner}/{name}",
        "",
        f"- Repository: {repo['url']}",
        f"- Scan date: {result.get('scan_date', 'Unknown')}",
        "",
        "## 1. Software Inventory",
        "",
        f"- Total components: {inventory.get('component_count', 0)}",
        f"- Unique packages: {inventory.get('package_count', len(packages))}",
        f"- Dependency relationships: {len(dependencies)}",
        "",
        "## 2. Vulnerability Analysis",
        "",
        f"- Packages checked: {vulnerability.get('packages_checked', len(packages))}",
        f"- Packages with vulnerability matches: {len(vulnerable_packages)}",
        f"- Unique advisory groups (deduplicated by aliases): {len(unique_ids)}",
        "",
        "### Vulnerable packages",
        ""
    ]

    if vulnerable_packages:
        for finding in vulnerable_packages:
            lines.extend([
                f"#### {finding.get('name', 'Unknown')} "
                f"({finding.get('version', 'Unknown')})",
                "",
                f"- Vulnerability matches: {finding.get('vulnerability_count', 0)}",
            ])

            for vuln in finding.get("vulnerabilities", []):
                vuln_id = vuln.get("id", "Unknown ID")
                summary = vuln.get("summary") or "No summary provided."

                aliases = ", ".join(vuln.get("aliases", []))
                severity = vuln.get("database_specific", {}).get(
                    "severity", "Not specified"
                )

                lines.append(f"- **{vuln_id}**: {summary}")
                lines.append(f"  - Severity: {severity}")

                if aliases:
                    lines.append(f"  - Aliases: {aliases}")

                for affected in vuln.get("affected", []):
                    affected_package = affected.get("package", {})
                    if affected_package.get("name") != finding.get("name"):
                        continue

                    for version in affected.get("versions", []):
                        if version == finding.get("version"):
                            lines.append(
                                f"  - Detected version: {version} "
                                f"(explicitly listed as affected)"
                            )
                            break

                    for version_range in affected.get("ranges", []):
                        for event in version_range.get("events", []):
                            if "fixed" in event:
                                lines.append(
                                    f"  - Fixed boundary: {event['fixed']}"
                                )

                references = vuln.get("references", [])
                if references:
                    lines.append(
                        f"  - Reference: {references[0].get('url', '')}"
                    )

            lines.append("")
    else:
        lines.extend(["No vulnerability matches were returned by OSV.", ""])

    # Scorecard
    scorecard = result.get("scorecard", {})

    lines.extend(["## 3. OpenSSF Scorecard", ""])

    if scorecard.get("available"):
        lines.extend([
            f"- Overall score: {scorecard.get('overall_score', 'Unknown')}",
            f"- Total checks: {scorecard.get('total_checks', 0)}",
            f"- Zero-score checks: {scorecard.get('zero_score_checks', 0)}",
            f"- Unavailable checks: {scorecard.get('unavailable_checks', 0)}",
            "",
            "### Individual checks",
            ""
        ])

        for check in scorecard.get("checks", []):
            lines.append(
                f"- **{check.get('check_name', 'Unknown')}**: "
                f"{check.get('check_score', 'Unknown')}/10 — "
                f"{check.get('reason', '')}"
            )
    else:
        lines.append(
            scorecard.get(
                "reason",
                "Scorecard data was unavailable for this repository."
            )
        )

    lines.extend([
        "",
        "## 4. Methodology and Limitations",
        "",
        "- Syft generated the CycloneDX software inventory.",
        "- OSV was queried for known vulnerabilities affecting detected package versions.",
        "- OpenSSF Scorecard was queried separately to assess repository security practices.",
        "- Detected packages depend on repository files and Syft cataloger support.",
        "- An empty dependency relationship list does not establish that no dependencies exist.",
        "- No OSV matches do not prove that software is vulnerability-free.",
        "- An unavailable Scorecard result is not equivalent to a zero score.",
        "- This report does not calculate a combined risk score.",
        "",
        "## 5. Generated Files",
        "",
        "- `report.md`: Human-readable report",
        "- `report.json`: Complete structured analysis",
        "- `components.csv`: Detected package inventory",
        ""
    ])

    markdown_file.write_text("\n".join(lines), encoding="utf-8")

    print("\nReports generated:")
    print(f"Markdown: {markdown_file}")
    print(f"JSON:     {json_file}")
    print(f"CSV:      {csv_file}")

    return {
        "markdown": str(markdown_file),
        "json": str(json_file),
        "csv": str(csv_file)
    }
