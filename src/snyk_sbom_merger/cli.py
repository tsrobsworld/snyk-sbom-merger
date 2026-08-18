"""
cli.py

Command-line entry point. Wires together SnykClient (network I/O) and
merge_sboms (pure logic) with argument parsing, logging, and file output.

Usage:
    export SNYK_TOKEN=xxxxx
    python -m snyk_sbom_merger \
        --org-id <ORG_ID> \
        --repo-name rhicksiii91/java-goof \
        --app-name "my-multi-module-app" \
        --app-version "1.0.0" \
        --output merged-sbom.json

Or with explicit project IDs:
    python -m snyk_sbom_merger \
        --org-id <ORG_ID> \
        --project-ids <PROJECT_ID_1> <PROJECT_ID_2> \
        --output merged-sbom.json

Or, once installed (pip install -e .):
    snyk-sbom-merger --org-id ... --target-id ... --output merged-sbom.json
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys

from .client import SnykAPIError, SnykClient, SBOM_API_VERSION_DEFAULT
from .merge import SourceDocument, merge_sboms

DEFAULT_FORMAT = "cyclonedx1.6+json"

SUPPORTED_FORMATS = [
    "cyclonedx1.4+json",
    "cyclonedx1.4+xml",
    "cyclonedx1.5+json",
    "cyclonedx1.5+xml",
    "cyclonedx1.6+json",
    "cyclonedx1.6+xml",
    "spdx2.3+json",
]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="snyk-sbom-merger",
        description=(
            "Fetch SBOMs for multiple Snyk Projects and merge them into "
            "a single CycloneDX document."
        ),
    )
    parser.add_argument("--org-id", required=True, help="Snyk Organization ID (UUID)")

    source_group = parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument(
        "--project-ids",
        nargs="+",
        help="One or more Snyk Project IDs (UUIDs) to merge",
    )
    source_group.add_argument(
        "--target-id",
        help="Snyk Target ID (UUID); all SBOM-eligible projects for this target are merged",
    )
    source_group.add_argument(
        "--repo-name",
        help=(
            "Snyk target display_name or repo slug (e.g. rhicksiii91/java-goof or "
            "java-goof); resolves the target then discovers its projects"
        ),
    )
    parser.add_argument(
        "--app-name",
        default="merged-application",
        help="Name for the merged SBOM's top-level component",
    )
    parser.add_argument(
        "--app-version",
        default="unspecified",
        help="Version for the merged SBOM's top-level component",
    )
    parser.add_argument(
        "--format",
        default=DEFAULT_FORMAT,
        choices=SUPPORTED_FORMATS,
        help=(
            f"SBOM format to request from Snyk (default: {DEFAULT_FORMAT}). "
            "Note: merge logic assumes JSON; XML formats are fetched but not "
            "merged component-by-component -- see docs/ARCHITECTURE.md."
        ),
    )
    parser.add_argument(
        "--sbom-api-version",
        default=SBOM_API_VERSION_DEFAULT,
        help="Snyk SBOM REST API version query param (yyyy-mm-dd)",
    )
    parser.add_argument("--output", default="merged-sbom.json", help="Output file path")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Logging verbosity",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger = logging.getLogger("snyk_sbom_merger.cli")

    if not args.format.endswith("+json"):
        logger.error(
            "Refusing to merge non-JSON format '%s'. Fetch each project's "
            "SBOM separately for XML formats, or use +json for merging.",
            args.format,
        )
        return 2

    token = os.environ.get("SNYK_TOKEN") or os.environ.get("SNYK_API_TOKEN")
    if not token:
        logger.error("Set the SNYK_TOKEN environment variable and retry.")
        return 1

    sources: list[SourceDocument] = []

    try:
        with SnykClient(
            api_token=token,
            org_id=args.org_id,
            sbom_api_version=args.sbom_api_version,
        ) as client:
            project_ids = client.resolve_project_ids(
                project_ids=args.project_ids,
                target_id=args.target_id,
                repo_name=args.repo_name,
            )
            for project_id in project_ids:
                document = client.get_project_sbom(project_id, args.format)
                sources.append(SourceDocument(document=document, project_id=project_id))
    except (SnykAPIError, ValueError) as exc:
        logger.error("Snyk API error: %s", exc)
        return 1

    merged = merge_sboms(sources, app_name=args.app_name, app_version=args.app_version)

    with open(args.output, "w") as f:
        json.dump(merged, f, indent=2)

    logger.info(
        "Merged %d project SBOM(s) -> %s (%d unique components)",
        len(project_ids),
        args.output,
        len(merged["components"]),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
