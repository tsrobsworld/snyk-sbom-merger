"""
Unit tests for merge.py. These are pure logic tests - no network access,
no Snyk API involved. Run with: pytest tests/
"""

import pytest

from snyk_sbom_merger.merge import SourceDocument, component_key, merge_sboms


def make_doc(project_name: str, components: list[dict], dependencies: list[dict] = None):
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": project_name}},
        "components": components,
        "dependencies": dependencies or [],
    }


def test_component_key_uses_purl_when_present():
    component = {"name": "lodash", "version": "4.17.21", "purl": "pkg:npm/lodash@4.17.21"}
    assert component_key(component) == "pkg:npm/lodash@4.17.21"


def test_component_key_falls_back_to_name_version():
    component = {"name": "some-lib", "version": "1.0.0"}
    assert component_key(component) == "some-lib@1.0.0"


def test_merge_sboms_requires_at_least_one_source():
    with pytest.raises(ValueError):
        merge_sboms([], app_name="app", app_version="1.0")


def test_merge_sboms_combines_components_from_all_sources():
    doc_a = make_doc(
        "module-a",
        components=[{"name": "left-pad", "version": "1.0.0", "purl": "pkg:npm/left-pad@1.0.0"}],
    )
    doc_b = make_doc(
        "module-b",
        components=[{"name": "right-pad", "version": "2.0.0", "purl": "pkg:npm/right-pad@2.0.0"}],
    )

    merged = merge_sboms(
        [SourceDocument(doc_a, "proj-a"), SourceDocument(doc_b, "proj-b")],
        app_name="my-app",
        app_version="1.0.0",
    )

    names = {c["name"] for c in merged["components"]}
    assert names == {"left-pad", "right-pad"}
    assert merged["metadata"]["component"]["name"] == "my-app"
    assert merged["metadata"]["component"]["version"] == "1.0.0"
    assert merged["bomFormat"] == "CycloneDX"
    assert merged["specVersion"] == "1.6"


def test_merge_sboms_deduplicates_shared_component_by_purl():
    shared_purl = "pkg:npm/shared-lib@3.0.0"
    doc_a = make_doc(
        "module-a",
        components=[{"name": "shared-lib", "version": "3.0.0", "purl": shared_purl}],
    )
    doc_b = make_doc(
        "module-b",
        components=[{"name": "shared-lib", "version": "3.0.0", "purl": shared_purl}],
    )

    merged = merge_sboms(
        [SourceDocument(doc_a, "proj-a"), SourceDocument(doc_b, "proj-b")],
        app_name="my-app",
        app_version="1.0.0",
    )

    # Only one copy of the shared component should survive the merge.
    assert len(merged["components"]) == 1

    # But it should carry provenance tags for both source projects.
    props = merged["components"][0]["properties"]
    provenance_values = {p["value"] for p in props if p["name"] == "snyk:sourceProject"}
    assert provenance_values == {"module-a", "module-b"}


def test_merge_sboms_preserves_each_source_dependency_graph():
    doc_a = make_doc(
        "module-a",
        components=[{"name": "a-lib", "version": "1.0.0", "purl": "pkg:npm/a-lib@1.0.0"}],
        dependencies=[{"ref": "pkg:npm/a-lib@1.0.0", "dependsOn": []}],
    )
    doc_b = make_doc(
        "module-b",
        components=[{"name": "b-lib", "version": "1.0.0", "purl": "pkg:npm/b-lib@1.0.0"}],
        dependencies=[{"ref": "pkg:npm/b-lib@1.0.0", "dependsOn": []}],
    )

    merged = merge_sboms(
        [SourceDocument(doc_a, "proj-a"), SourceDocument(doc_b, "proj-b")],
        app_name="my-app",
        app_version="1.0.0",
    )

    refs = {dep["ref"] for dep in merged["dependencies"]}
    assert refs == {"pkg:npm/a-lib@1.0.0", "pkg:npm/b-lib@1.0.0"}


def test_merge_sboms_handles_missing_purl_via_name_version_key():
    doc_a = make_doc(
        "module-a",
        components=[{"name": "generic-dep", "version": "0.1.0"}],  # no purl
    )
    doc_b = make_doc(
        "module-b",
        components=[{"name": "generic-dep", "version": "0.1.0"}],  # same, no purl
    )

    merged = merge_sboms(
        [SourceDocument(doc_a, "proj-a"), SourceDocument(doc_b, "proj-b")],
        app_name="my-app",
        app_version="1.0.0",
    )

    # Should still de-duplicate via the name@version fallback key.
    assert len(merged["components"]) == 1


def test_merge_sboms_records_merged_from_metadata():
    doc_a = make_doc("module-a", components=[])
    doc_b = make_doc("module-b", components=[])

    merged = merge_sboms(
        [SourceDocument(doc_a, "proj-a"), SourceDocument(doc_b, "proj-b")],
        app_name="my-app",
        app_version="1.0.0",
    )

    merged_from_props = [
        p for p in merged["metadata"]["properties"] if p["name"] == "snyk:mergedFrom"
    ]
    assert len(merged_from_props) == 1
    assert "module-a" in merged_from_props[0]["value"]
    assert "module-b" in merged_from_props[0]["value"]
