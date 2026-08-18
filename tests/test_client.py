"""
Unit tests for client.py using `responses` to mock the Snyk API over HTTP,
so no real network calls or credentials are needed to run the suite.

Run with: pytest tests/
"""

import responses

from snyk_sbom_merger.client import SnykAPIError, SnykClient

ORG_ID = "11111111-1111-1111-1111-111111111111"
PROJECT_ID = "22222222-2222-2222-2222-222222222222"
TARGET_ID = "33333333-3333-3333-3333-333333333333"
API_BASE = "https://api.snyk.io/rest"


def _sbom_url() -> str:
    return f"{API_BASE}/orgs/{ORG_ID}/projects/{PROJECT_ID}/sbom"


@responses.activate
def test_get_project_sbom_success():
    fake_sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    responses.add(responses.GET, _sbom_url(), json=fake_sbom, status=200)

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    result = client.get_project_sbom(PROJECT_ID, "cyclonedx1.6+json")

    assert result == fake_sbom


@responses.activate
def test_get_project_sbom_raises_on_404():
    responses.add(
        responses.GET, _sbom_url(), json={"errors": [{"detail": "not found"}]}, status=404
    )

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)

    try:
        client.get_project_sbom(PROJECT_ID, "cyclonedx1.6+json")
        assert False, "expected SnykAPIError"
    except SnykAPIError as exc:
        assert exc.status_code == 404


@responses.activate
def test_get_project_sbom_retries_on_429_then_succeeds():
    fake_sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    # First response: rate limited. Second response: success.
    responses.add(responses.GET, _sbom_url(), json={"errors": []}, status=429)
    responses.add(responses.GET, _sbom_url(), json=fake_sbom, status=200)

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    result = client.get_project_sbom(PROJECT_ID, "cyclonedx1.6+json")

    assert result == fake_sbom
    assert len(responses.calls) == 2


@responses.activate
def test_resolve_target_id_exact_repo_name():
    responses.add(
        responses.GET,
        f"{API_BASE}/orgs/{ORG_ID}/targets",
        json={
            "data": [
                {
                    "id": TARGET_ID,
                    "attributes": {
                        "display_name": "owner/java-goof",
                        "created_at": "2026-01-01T00:00:00Z",
                    },
                }
            ],
            "links": {},
        },
        status=200,
    )

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    assert client.resolve_target_id("owner/java-goof") == TARGET_ID


@responses.activate
def test_resolve_target_id_picks_newest_duplicate_display_name():
    older = "44444444-4444-4444-4444-444444444444"
    responses.add(
        responses.GET,
        f"{API_BASE}/orgs/{ORG_ID}/targets",
        json={
            "data": [
                {
                    "id": older,
                    "attributes": {
                        "display_name": "owner/java-goof",
                        "created_at": "2024-01-01T00:00:00Z",
                    },
                },
                {
                    "id": TARGET_ID,
                    "attributes": {
                        "display_name": "owner/java-goof",
                        "created_at": "2026-01-01T00:00:00Z",
                    },
                },
            ],
            "links": {},
        },
        status=200,
    )

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    assert client.resolve_target_id("owner/java-goof") == TARGET_ID


@responses.activate
def test_resolve_project_ids_from_target_id():
    project_a = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    project_b = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    responses.add(
        responses.GET,
        f"{API_BASE}/orgs/{ORG_ID}/projects",
        json={
            "data": [
                {
                    "id": project_a,
                    "attributes": {
                        "name": "owner/repo(module-a)",
                        "type": "maven",
                    },
                },
                {
                    "id": project_b,
                    "attributes": {
                        "name": "owner/repo(module-b)",
                        "type": "sast",
                    },
                },
            ],
            "links": {},
        },
        status=200,
    )

    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    assert client.resolve_project_ids(target_id=TARGET_ID) == [project_a]


@responses.activate
def test_resolve_project_ids_keeps_explicit_project_ids():
    client = SnykClient(api_token="fake-token", org_id=ORG_ID)
    explicit = ["11111111-1111-1111-1111-111111111111"]
    assert client.resolve_project_ids(project_ids=explicit) == explicit
