"""
merge.py

Pure logic for merging multiple CycloneDX SBOM documents into a single
document. No network calls live here - this module only transforms data
that's already been fetched, which makes it straightforward to unit test.

Merge strategy (documented in detail in docs/ARCHITECTURE.md):

1. Components are de-duplicated across source documents using `purl` as the
   identity key. Components without a purl fall back to a `name@version`
   key.
2. When the same component appears in more than one source project, it is
   kept once, and a `snyk:sourceProject` property is added for each project
   it was seen in (for traceability).
3. Each source document's `dependencies` graph is preserved and appended
   as-is. Cross-project dependency edges are NOT invented - Snyk's API does
   not expose how the source projects relate to one another at the
   dependency-graph level, so this module does not guess.
4. A new top-level `metadata.component` is synthesized to represent the
   merged application as a whole.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, NamedTuple

CYCLONEDX_SPEC_VERSION = "1.6"
PROVENANCE_PROPERTY_NAME = "snyk:sourceProject"
MERGED_FROM_PROPERTY_NAME = "snyk:mergedFrom"


class SourceDocument(NamedTuple):
    """A fetched SBOM document paired with the Snyk project ID it came from."""

    document: dict[str, Any]
    project_id: str


def component_key(component: dict[str, Any]) -> str:
    """Return the de-duplication key for a CycloneDX component."""
    purl = component.get("purl")
    if purl:
        return purl
    return f"{component.get('name', '')}@{component.get('version', '')}"


def _source_project_name(document: dict[str, Any], fallback: str) -> str:
    return document.get("metadata", {}).get("component", {}).get("name", fallback)


def _tag_provenance(component: dict[str, Any], project_name: str) -> None:
    component.setdefault("properties", [])
    component["properties"].append(
        {"name": PROVENANCE_PROPERTY_NAME, "value": project_name}
    )


def merge_sboms(
    sources: list[SourceDocument],
    app_name: str,
    app_version: str,
) -> dict[str, Any]:
    """
    Merge multiple CycloneDX SBOM documents into one.

    Args:
        sources: List of (document, project_id) pairs, one per Snyk project.
        app_name: Name for the merged application's top-level component.
        app_version: Version for the merged application's top-level component.

    Returns:
        A single CycloneDX 1.6 JSON-compatible dict.

    Raises:
        ValueError: if `sources` is empty.
    """
    if not sources:
        raise ValueError("merge_sboms requires at least one source document")

    merged_components: dict[str, dict[str, Any]] = {}
    merged_dependencies: list[dict[str, Any]] = []
    source_project_names: list[str] = []

    for source in sources:
        document, project_id = source
        project_name = _source_project_name(document, fallback=project_id)
        source_project_names.append(project_name)

        for component in document.get("components", []):
            key = component_key(component)
            _tag_provenance(component, project_name)

            if key not in merged_components:
                merged_components[key] = component
            else:
                # Already present from a previous source - keep the first
                # occurrence's fields but record this project also uses it.
                merged_components[key]["properties"].append(
                    {"name": PROVENANCE_PROPERTY_NAME, "value": project_name}
                )

        merged_dependencies.extend(document.get("dependencies", []))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": app_name,
                "version": app_version,
            },
            "properties": [
                {
                    "name": MERGED_FROM_PROPERTY_NAME,
                    "value": ", ".join(source_project_names),
                }
            ],
        },
        "components": list(merged_components.values()),
        "dependencies": merged_dependencies,
    }
