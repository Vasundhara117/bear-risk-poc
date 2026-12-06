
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
