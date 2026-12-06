
import json
import urllib.request

OSV_URL = "https://api.osv.dev/v1/querybatch"


def query_osv(packages):
    queries = []

    valid_packages = []

    for package in packages:
        purl = package.get("purl", "")

        if not purl.startswith("pkg:"):
            continue

        parts = purl.split("/")
        package_type = parts[0].replace("pkg:", "")
        package_name = parts[-1].split("@")[0]

        if package_type == "pypi":
            ecosystem = "PyPI"
        elif package_type == "npm":
            ecosystem = "npm"
        elif package_type == "golang":
            ecosystem = "Go"
        elif package_type == "maven":
            ecosystem = "Maven"
        else:
            continue

        version = package.get("version", "")

        if not version:
            continue

        queries.append({
            "package": {
                "name": package_name,
                "ecosystem": ecosystem
            },
            "version": version
        })

        valid_packages.append(package)

    if not queries:
        return []

    payload = json.dumps({"queries": queries}).encode("utf-8")

    request = urllib.request.Request(
        OSV_URL,
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.loads(response.read().decode("utf-8"))

    results = data.get("results", [])

    if len(results) != len(valid_packages):
        raise ValueError("OSV response count does not match query count.")

    findings = []

    for package, result in zip(valid_packages, results):
        vulnerabilities = result.get("vulns", [])

        findings.append({
            "name": package.get("name", ""),
            "version": package.get("version", ""),
            "purl": package.get("purl", ""),
            "vulnerability_count": len(vulnerabilities),
            "vulnerabilities": vulnerabilities
        })

    return findings
