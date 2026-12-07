
import csv
from collections import defaultdict
from pathlib import Path

package_repos = defaultdict(set)

with open("dataset/packages.csv", encoding="utf-8") as file:
    for row in csv.DictReader(file):
        package_repos[row["purl"]].add(row["repository"])

shared = {
    purl: repos
    for purl, repos in package_repos.items()
    if purl and len(repos) > 1
}

print("Unique package identifiers:", len(package_repos))
print("Packages shared across repositories:", len(shared))

for purl, repos in sorted(
    shared.items(), key=lambda item: len(item[1]), reverse=True
):
    print(f"\n{purl}")
    for repo in sorted(repos):
        print("  -", repo)

import json
from pathlib import Path
from collections import Counter

counts = Counter()

print("\nZERO-SCORE CHECKS")

for report_file in Path("reports").glob("*/report.json"):
    if "Vasundhara117-bom-risk-analyzer" in str(report_file):
        continue

    data = json.loads(report_file.read_text(encoding="utf-8"))
    repo = data["repository"]
    repo_name = f'{repo["owner"]}/{repo["name"]}'
    scorecard = data.get("scorecard", {})

    print(f"\n{repo_name} | Scorecard date: {scorecard.get('scan_date')}")

    for check in scorecard.get("checks", []):
        if check.get("check_score") == 0:
            counts[check["check_name"]] += 1
            print("  ", check["check_name"])

print("\nZERO-SCORE FREQUENCY")
for name, count in counts.most_common():
    print(f"{name}: {count}/5 repositories")