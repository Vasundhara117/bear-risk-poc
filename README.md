# BEAR-Risk-POC

A Python-based, BEAR-inspired prototype for analyzing inherited software supply chain risk across public GitHub repositories.

The tool generates software inventories, checks packages against known vulnerability advisories, retrieves repository security signals, and aggregates results to identify packages shared across projects.

## Features

- **Repository ingestion:** Downloads public GitHub repositories for temporary analysis.
- **SBOM generation:** Uses Syft to generate CycloneDX JSON SBOMs.
- **Package inventory:** Extracts software components, package metadata, and available dependency relationships.
- **Vulnerability analysis:** Queries the OSV API using package ecosystem and version.
- **Repository security:** Retrieves OpenSSF Scorecard data when available.
- **Structured reports:** Generates Markdown, JSON, and CSV outputs for individual repository scans.
- **Cross-repository analysis:** Aggregates reports from multiple repositories into a common dataset.
- **Shared package identification:** Identifies package identifiers appearing across multiple repositories.

## Technology Stack

- Python
- Syft
- CycloneDX
- OSV API
- OpenSSF Scorecard API

## Requirements

- Python 3.10+
- Git
- Syft installed and available on PATH
- Internet connection

## Usage

Clone the repository and install the required Python dependencies.

Run an individual repository analysis:

```bash
python main.py analyze https://github.com/pallets/flask
```

After analyzing multiple repositories, aggregate the generated reports:

```bash
python aggregate_reports.py
```

This creates a `dataset/` directory containing:

- `repositories.csv` — Repository-level package counts, dependency relationship counts, Scorecard results, and vulnerability statistics.
- `packages.csv` — Package identifiers, versions, and the repositories in which they appear.
- `vulnerabilities.csv` — Package-level OSV advisory matches.

Identify packages shared across repositories:

```bash
python inspect_dataset.py
```

## Analysis Workflow

1. Retrieve a public GitHub repository.
2. Generate a CycloneDX SBOM using Syft.
3. Extract package inventory and available dependency relationships.
4. Query OSV for version-specific vulnerability advisory matches.
5. Retrieve OpenSSF Scorecard results where available.
6. Generate structured repository reports.
7. Aggregate reports to compare packages across repositories.

## Current Limitations

- Dependency relationship extraction depends on the repository's available metadata and Syft cataloging capabilities.
- Some repositories produce package inventories without dependency relationships.
- Missing dependency relationships do not imply that a repository has no dependencies.
- OSV advisory matches require further affected-version validation before being treated as confirmed vulnerabilities.
- Scorecard data may be unavailable for some repositories.
- Cross-repository results currently represent package-level comparisons, not a complete transitive dependency graph.
- The current prototype does not calculate a combined inherited-risk score.

## Scope

This is an exploratory proof of concept inspired by the OpenSSF BEAR mentorship project. It is not a complete implementation of BEAR.

The prototype currently demonstrates repository-level package analysis and cross-repository package identification. Further work is needed to improve dependency graph coverage, validate vulnerability applicability, and perform larger-scale inherited-risk analysis.