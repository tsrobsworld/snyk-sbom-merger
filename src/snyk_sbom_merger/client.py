"""
client.py

Thin wrapper around the Snyk REST API endpoints this tool depends on:

    GET /orgs/{org_id}/targets
    GET /orgs/{org_id}/projects
    GET /orgs/{org_id}/projects/{project_id}/sbom

Kept deliberately small and dependency-light (just `requests`) so it's easy
to extend if Snyk adds new SBOM-related endpoints (e.g. sbom_tests) later.
"""

from __future__ import annotations

import logging
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests

logger = logging.getLogger(__name__)

SNYK_API_BASE_DEFAULT = "https://api.snyk.io/rest"
REST_API_VERSION_DEFAULT = "2024-10-15"
SBOM_API_VERSION_DEFAULT = "2024-08-22"

# Snyk Code (sast) projects do not expose dependency SBOMs via the SBOM API.
SBOM_EXCLUDED_PROJECT_TYPES = frozenset({"sast"})

# Retry behavior for transient failures (429 / 5xx). Snyk's API is
# rate-limited; a small backoff-and-retry loop is enough for a handful of
# sequential project fetches.
MAX_RETRIES = 4
BACKOFF_BASE_SECONDS = 2


class SnykAPIError(RuntimeError):
    """Raised when the Snyk API returns a non-recoverable error."""

    def __init__(self, message: str, status_code: int | None = None, body: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class SnykClient:
    """Minimal client for the Snyk SBOM REST endpoints."""

    def __init__(
        self,
        api_token: str,
        org_id: str,
        api_base: str = SNYK_API_BASE_DEFAULT,
        rest_api_version: str = REST_API_VERSION_DEFAULT,
        sbom_api_version: str = SBOM_API_VERSION_DEFAULT,
        timeout_seconds: int = 60,
    ):
        if not api_token:
            raise ValueError("api_token is required")
        if not org_id:
            raise ValueError("org_id is required")

        self.api_token = api_token
        self.org_id = org_id
        self.api_base = api_base.rstrip("/")
        self.rest_api_version = rest_api_version
        self.sbom_api_version = sbom_api_version
        self.timeout_seconds = timeout_seconds

        self._session = requests.Session()
        self._session.headers.update({"Authorization": f"token {api_token}"})

    def _request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        context: str = "",
    ) -> requests.Response:
        last_error: SnykAPIError | None = None

        for attempt in range(1, MAX_RETRIES + 1):
            if context:
                logger.info("%s (attempt %d/%d)", context, attempt, MAX_RETRIES)
            resp = self._session.request(
                method,
                url,
                params=params,
                timeout=self.timeout_seconds,
            )

            if resp.status_code == 200:
                return resp

            if resp.status_code == 429 or resp.status_code >= 500:
                wait = BACKOFF_BASE_SECONDS * attempt
                logger.warning(
                    "Transient error %s for %s, retrying in %ds",
                    resp.status_code,
                    context or url,
                    wait,
                )
                last_error = SnykAPIError(
                    f"Transient error for {context or url}",
                    status_code=resp.status_code,
                    body=resp.text,
                )
                time.sleep(wait)
                continue

            raise SnykAPIError(
                f"Failed {context or method + ' ' + url}: "
                f"{resp.status_code} {resp.text}",
                status_code=resp.status_code,
                body=resp.text,
            )

        assert last_error is not None
        raise last_error

    def _get_paginated(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        context: str = "",
    ) -> list[dict[str, Any]]:
        request_params = {"version": self.rest_api_version, "limit": 100}
        if params:
            request_params.update(params)

        url = f"{self.api_base}{path}"
        items: list[dict[str, Any]] = []

        while url:
            resp = self._request("GET", url, params=request_params, context=context)
            payload = resp.json()
            items.extend(payload.get("data", []))

            next_link = payload.get("links", {}).get("next")
            if not next_link:
                break

            parsed = urlparse(next_link)
            url = f"{self.api_base}{parsed.path}"
            request_params = {
                key: values[-1]
                for key, values in parse_qs(parsed.query).items()
            }

        return items

    def list_targets(self, display_name: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {}
        if display_name:
            params["display_name"] = display_name
        return self._get_paginated(
            f"/orgs/{self.org_id}/targets",
            params=params,
            context=f"Listing targets for org {self.org_id}",
        )

    def resolve_target_id(self, repo_name: str) -> str:
        """
        Resolve a user-supplied repo name to a Snyk target UUID.

        Matches targets whose display_name equals repo_name or ends with
        '/{repo_name}'. When multiple targets share the same display_name,
        the most recently created target is chosen and a warning is logged.
        """
        candidates = self.list_targets(display_name=repo_name)
        matches = [
            target
            for target in candidates
            if self._target_matches_repo_name(target, repo_name)
        ]

        if not matches:
            raise SnykAPIError(
                f"No target found matching repo name '{repo_name}' in org {self.org_id}"
            )

        if len(matches) == 1:
            target_id = matches[0]["id"]
            logger.info(
                "Resolved repo '%s' -> target %s (%s)",
                repo_name,
                target_id,
                matches[0]["attributes"].get("display_name"),
            )
            return target_id

        by_name: dict[str, list[dict[str, Any]]] = {}
        for target in matches:
            name = target["attributes"].get("display_name", "")
            by_name.setdefault(name, []).append(target)

        if len(by_name) == 1:
            display_name = next(iter(by_name))
            duplicates = by_name[display_name]
            chosen = max(
                duplicates,
                key=lambda target: target["attributes"].get("created_at", ""),
            )
            logger.warning(
                "Multiple targets named '%s'; using newest target %s. "
                "Pass --target-id to choose explicitly: %s",
                display_name,
                chosen["id"],
                ", ".join(target["id"] for target in duplicates),
            )
            return chosen["id"]

        options = ", ".join(
            f"{target['attributes'].get('display_name')} ({target['id']})"
            for target in matches
        )
        raise SnykAPIError(
            f"Repo name '{repo_name}' matched multiple targets: {options}. "
            "Pass --target-id to disambiguate."
        )

    @staticmethod
    def _target_matches_repo_name(target: dict[str, Any], repo_name: str) -> bool:
        display_name = target.get("attributes", {}).get("display_name", "")
        return display_name == repo_name or display_name.endswith(f"/{repo_name}")

    def list_projects(
        self,
        target_id: str,
        *,
        exclude_types: frozenset[str] = SBOM_EXCLUDED_PROJECT_TYPES,
    ) -> list[dict[str, Any]]:
        projects = self._get_paginated(
            f"/orgs/{self.org_id}/projects",
            params={"target_id": target_id},
            context=f"Listing projects for target {target_id}",
        )
        if not exclude_types:
            return projects

        filtered = [
            project
            for project in projects
            if project.get("attributes", {}).get("type") not in exclude_types
        ]
        skipped = len(projects) - len(filtered)
        if skipped:
            logger.info(
                "Skipping %d project(s) with unsupported SBOM types: %s",
                skipped,
                ", ".join(sorted(exclude_types)),
            )
        return filtered

    def resolve_project_ids(
        self,
        *,
        project_ids: list[str] | None = None,
        target_id: str | None = None,
        repo_name: str | None = None,
    ) -> list[str]:
        if project_ids:
            return project_ids

        resolved_target_id = target_id or (
            self.resolve_target_id(repo_name) if repo_name else None
        )
        if not resolved_target_id:
            raise ValueError(
                "One of project_ids, target_id, or repo_name is required"
            )

        projects = self.list_projects(resolved_target_id)
        if not projects:
            raise SnykAPIError(
                f"No SBOM-eligible projects found for target {resolved_target_id}"
            )

        resolved_ids = [project["id"] for project in projects]
        for project in projects:
            attrs = project.get("attributes", {})
            logger.info(
                "Discovered project %s (%s): %s",
                project["id"],
                attrs.get("type"),
                attrs.get("name"),
            )
        return resolved_ids

    def get_project_sbom(self, project_id: str, sbom_format: str) -> dict[str, Any]:
        """
        Fetch a single Snyk Project's SBOM document.

        Args:
            project_id: Snyk Project UUID.
            sbom_format: One of the Snyk-supported SBOM format strings, e.g.
                "cyclonedx1.6+json", "cyclonedx1.5+json", "spdx2.3+json".

        Returns:
            Parsed JSON SBOM document (only valid for +json formats).

        Raises:
            SnykAPIError: on non-2xx responses after retries are exhausted.
        """
        url = f"{self.api_base}/orgs/{self.org_id}/projects/{project_id}/sbom"
        params = {"version": self.sbom_api_version, "format": sbom_format}
        resp = self._request(
            "GET",
            url,
            params=params,
            context=f"Fetching SBOM for project {project_id}",
        )
        return resp.json()

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "SnykClient":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()
