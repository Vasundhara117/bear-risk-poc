
import json
import re
import subprocess
import tempfile
import urllib.request
import zipfile
import io
import stat
import urllib.error

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

from .extract_sbom import extract_components
from .query_osv import query_osv
from .fetch_scorecard import fetch_scorecard
from .extract_scorecard import extract_scorecard as extract_scorecard_checks


MAX_DOWNLOAD_SIZE = 100 * 1024 * 1024
MAX_EXTRACTED_SIZE = 500 * 1024 * 1024
MAX_FILES = 20000


def normalize_requirements_files(source_dir):
    """Convert UTF-16 requirements files to UTF-8 for Syft."""
    for file in source_dir.rglob("requirements*.txt"):
        raw_content = file.read_bytes()

        if raw_content.startswith((b"\xff\xfe", b"\xfe\xff")):
            content = raw_content.decode("utf-16")
            file.write_text(content, encoding="utf-8", newline="\n")
            print(f"Normalized requirements file: {file.name}")


def parse_github_url(repo_url):
    parsed = urlparse(repo_url)

    if parsed.scheme != "https" or parsed.hostname != "github.com":
        raise ValueError(
            "Please provide a valid HTTPS GitHub repository URL."
        )

    parts = parsed.path.strip("/").split("/")

    if len(parts) != 2:
        raise ValueError(
            "URL must look like https://github.com/owner/repository"
        )

    owner, repo = parts
    repo = repo.removesuffix(".git")

    if not re.fullmatch(r"[A-Za-z0-9-]+", owner):
        raise ValueError("Invalid GitHub owner.")

    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo):
        raise ValueError("Invalid repository name.")

    return owner, repo


def github_request(url):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "BEAR-Risk-Analyzer"}
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def download_repository(owner, repo, destination):
    print("\n[1/6] Getting repository information...")

    metadata_url = f"https://api.github.com/repos/{owner}/{repo}"
    metadata = json.loads(github_request(metadata_url))

    default_branch = metadata["default_branch"]

    print(f"Default branch: {default_branch}")

    print("\n[2/6] Downloading repository temporarily...")

    archive_url = (
        f"https://api.github.com/repos/{owner}/{repo}"
        f"/zipball/{default_branch}"
    )

    archive_data = github_request(archive_url)

    if len(archive_data) > MAX_DOWNLOAD_SIZE:
        raise ValueError(
            "Repository archive exceeds the 100 MB download limit."
        )

    with zipfile.ZipFile(io.BytesIO(archive_data)) as archive:
        members = archive.infolist()

        if len(members) > MAX_FILES:
            raise ValueError("Repository contains too many files.")

        total_size = sum(member.file_size for member in members)

        if total_size > MAX_EXTRACTED_SIZE:
            raise ValueError(
                "Extracted repository would exceed 500 MB."
            )

        for member in members:
            path = PurePosixPath(member.filename)

            if (
                path.is_absolute()
                or ".." in path.parts
                or "\\" in member.filename
                or (path.parts and ":" in path.parts[0])
            ):
                raise ValueError(
                    "Unsafe path found in repository archive."
                )

            mode = member.external_attr >> 16

            if stat.S_ISLNK(mode):
                raise ValueError(
                    "Symbolic links are not allowed in the archive."
                )

            if member.is_dir() or not path.parts:
                continue

            relative_path = Path(*path.parts[1:])

            if not relative_path.parts:
                continue

            output_path = destination / relative_path
            output_path.parent.mkdir(parents=True, exist_ok=True)

            with archive.open(member) as source:
                with output_path.open("wb") as target:
                    while chunk := source.read(1024 * 1024):
                        target.write(chunk)

    print("Repository downloaded and extracted.")


def generate_sbom(source_dir, sbom_file):
    print("\n[3/6] Generating CycloneDX SBOM with Syft...")

    subprocess.run(
        [
            "syft",
            f"dir:{source_dir}",
            "-o",
            f"cyclonedx-json={sbom_file}"
        ],
        check=True
    )

    print("Temporary SBOM generated.")


def run_pipeline(repo_url):
    owner, repo = parse_github_url(repo_url)

    print(f"\nAnalyzing: {owner}/{repo}")

    with tempfile.TemporaryDirectory(
        prefix="bear_scan_"
    ) as temp:

        temp_dir = Path(temp)

        source_dir = temp_dir / "source"
        source_dir.mkdir()

        sbom_file = temp_dir / "sbom.cdx.json"

        # Step 1: Download and prepare repository
        download_repository(owner, repo, source_dir)
        normalize_requirements_files(source_dir)

        # Step 2: Generate SBOM
        generate_sbom(source_dir, sbom_file)

        # Step 3: Extract package information
        print("\n[4/6] Extracting SBOM components...")

        inventory = extract_components(sbom_file)

        components = inventory["components"]
        packages = inventory["packages"]

        print(f"Components found: {len(components)}")
        print(f"Unique packages found: {len(packages)}")
        print(
            f"Dependency relationships found: "
            f"{len(inventory['dependencies'])}"
        )

        # Step 4: Query OSV
        print("\n[5/6] Querying OSV...")

        osv_findings = query_osv(packages)

        packages_with_vulnerabilities = [
            finding for finding in osv_findings
            if finding["vulnerability_count"] > 0
        ]

        package_advisory_matches = sum(
            finding["vulnerability_count"]
            for finding in osv_findings
        )

        unique_vulnerability_ids = {
            vulnerability.get("id")
            for finding in osv_findings
            for vulnerability in finding["vulnerabilities"]
            if vulnerability.get("id")
        }

        # Step 5: Retrieve and process Scorecard
        print("\n[6/6] Retrieving and processing Scorecard...")

        try:
            scorecard_data = fetch_scorecard(owner, repo)

            scorecard = extract_scorecard_checks(
                scorecard_data,
                f"{owner}/{repo}"
            )

            scorecard["available"] = True

        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise

            print("Scorecard data is not available for this repository.")

            scorecard = {
                "repository": f"{owner}/{repo}",
                "available": False,
                "reason": "No Scorecard data found for this repository."
            }

        # Step 6: Build final result
        result = {
            "repository": {
                "owner": owner,
                "name": repo,
                "url": f"https://github.com/{owner}/{repo}"
            },
            "scan_date": datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            ),
            "inventory": {
                "component_count": len(components),
                "package_count": len(packages),
                "packages": packages,
                "dependencies": inventory["dependencies"]
            },
            "vulnerability_analysis": {
                "packages_checked": len(osv_findings),
                "packages_with_vulnerabilities": len(
                    packages_with_vulnerabilities
                ),
                "package_advisory_matches": package_advisory_matches,
                "unique_vulnerability_count": len(
                    unique_vulnerability_ids
                ),
                "unique_vulnerability_ids": sorted(
                    unique_vulnerability_ids
                ),
                "findings": osv_findings
            },
            "scorecard": scorecard
        }

    print("\nTemporary files cleaned up.")
    print("Analysis completed successfully!")

    return result


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        print(
            "Usage: python -m scripts.run_analysis "
            "<GitHub repository URL>"
        )
        sys.exit(1)

    try:
        result = run_pipeline(sys.argv[1])

        print("\nAnalysis summary:")

        print(json.dumps({
            "repository": result["repository"],
            "components": result["inventory"]["component_count"],
            "packages": result["inventory"]["package_count"],
            "dependency_relationships": len(
                result["inventory"]["dependencies"]
            ),
            "unique_vulnerabilities": (
                result["vulnerability_analysis"][
                    "unique_vulnerability_count"
                ]
            ),
            "scorecard_available": result["scorecard"]["available"],
            "scorecard_score": result["scorecard"].get("overall_score")
        }, indent=2))

    except Exception as error:
        print(f"\nAnalysis failed: {error}")
        sys.exit(1)
