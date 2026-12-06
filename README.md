@'
# BEAR-Risk-POC

A Python-based, BEAR-inspired tool for analyzing inherited software supply chain risk in public GitHub repositories.

The tool generates a software inventory, queries known vulnerabilities, retrieves repository security signals, and produces structured reports.

## Features

- **Repository ingestion:** Downloads public GitHub repositories for temporary analysis.
- **SBOM generation:** Uses Syft to generate CycloneDX JSON SBOMs.
- **Package inventory:** Extracts software components, package metadata, and available dependency relationships.
- **Vulnerability analysis:** Queries the OSV API using package ecosystem and version.
- **Repository security:** Retrieves OpenSSF Scorecard data when available.
- **Reports:** Generates Markdown, JSON, and CSV outputs.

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

Run an analysis:

```bash
python main.py analyze https://github.com/pallets/flask