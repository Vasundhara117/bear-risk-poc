
import json
from pathlib import Path


def extract_components(sbom_file):
    sbom_file = Path(sbom_file)

    if not sbom_file.exists():
        raise FileNotFoundError(f"SBOM not found: {sbom_file}")

    with sbom_file.open("r", encoding="utf-8") as file:
        sbom = json.load(file)

    components = sbom.get("components", [])
    dependency_entries = sbom.get("dependencies", [])

    print(f"SBOM dependency entries: {len(dependency_entries)}")
    print(
        "SBOM dependency edges:",
        sum(len(item.get("dependsOn", [])) for item in dependency_entries)
    )
    all_components = []
    packages = {}
    component_map = {}

    for component in components:
        row = {
            "bom_ref": component.get("bom-ref", ""),
            "name": component.get("name", ""),
            "version": component.get("version", ""),
            "purl": component.get("purl", ""),
            "type": component.get("type", "")
        }

        all_components.append(row)

        if row["bom_ref"]:
            component_map[row["bom_ref"]] = row

        purl = row["purl"]

        if purl.startswith("pkg:"):
            packages[purl] = row

    dependencies = []

    for item in sbom.get("dependencies", []):
        source_ref = item.get("ref", "")

        for target_ref in item.get("dependsOn", []):
            dependencies.append({
                "source": component_map.get(source_ref),
                "target": component_map.get(target_ref),
                "source_ref": source_ref,
                "target_ref": target_ref
            })

    return {
        "components": all_components,
        "packages": list(packages.values()),
        "dependencies": dependencies
    }
