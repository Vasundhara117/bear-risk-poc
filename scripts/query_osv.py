
import json
import urllib.request
from urllib.parse import quote

OSV_URL = "https://api.osv.dev/v1/querybatch"
VULN_URL = "https://api.osv.dev/v1/vulns/"

def get_vulnerability_details(vuln_id, cache):
    if vuln_id in cache:
        return cache[vuln_id]

    url = OSV_URL.replace("/querybatch", "/vulns/") + quote(vuln_id, safe="")

    request = urllib.request.Request(
        url,
        headers={"Accept": "application/json"}
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        details = json.loads(response.read().decode("utf-8"))

    cache[vuln_id] = details
    return details


def query_osv(packages):
    queries = []
    valid_packages = []

    for package in packages:
        purl = package.get("purl", "")
        version = package.get("version", "")

        if not purl.startswith("pkg:") or not version:
            continue

        queries.append({
            "package": {
                "purl": purl
            }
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
    vulnerability_cache = {}

    for package, result in zip(valid_packages, results):
        vulnerabilities = []

        for vuln in result.get("vulns", []):
            vuln_id = vuln.get("id")

            if not vuln_id:
                continue

            details = get_vulnerability_details(
                vuln_id,
                vulnerability_cache
            )

            vulnerabilities.append(details)

        findings.append({
            "name": package.get("name", ""),
            "version": package.get("version", ""),
            "purl": package.get("purl", ""),
            "vulnerability_count": len(vulnerabilities),
            "vulnerabilities": vulnerabilities
        })

    return findings
