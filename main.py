
import argparse
import sys

from scripts.run_analysis import run_pipeline
from scripts.generate_report import generate_report


def main():
    parser = argparse.ArgumentParser(
        description="BEAR-inspired Software Supply Chain Risk Analyzer"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_parser = subparsers.add_parser(
        "analyze",
        help="Analyze a public GitHub repository"
    )

    analyze_parser.add_argument(
        "repository_url",
        help="Public GitHub repository URL"
    )

    args = parser.parse_args()

    if args.command == "analyze":
        try:
            result = run_pipeline(args.repository_url)
            generate_report(result)

        except Exception as error:
            print(f"\nAnalysis failed: {error}")
            sys.exit(1)


if __name__ == "__main__":
    main()
