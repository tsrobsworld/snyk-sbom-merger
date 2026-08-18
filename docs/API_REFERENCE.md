# Snyk API reference (as used by this tool)

This tool depends on one Snyk REST API endpoint. This doc captures the
contract this tool relies on, so changes to Snyk's API can be checked
against it.

## `GET /orgs/{org_id}/projects/{project_id}/sbom`

Generates an SBOM document for a single Snyk Project (Open Source or
Container).

**Auth:** `Authorization: token <SNYK_API_TOKEN>` header.

**Query params:**
| Param | Required | Description |
|---|---|---|
| `version` | yes | Snyk REST API version, `yyyy-mm-dd` format. This tool defaults to `2024-08-22`; see `SBOM_API_VERSION_DEFAULT` in `client.py`. |
| `format` | yes | One of: `cyclonedx1.4+json`, `cyclonedx1.4+xml`, `cyclonedx1.5+json`, `cyclonedx1.5+xml`, `cyclonedx1.6+json`, `cyclonedx1.6+xml`, `spdx2.3+json`. This tool defaults to `cyclonedx1.6+json`. |

**Example request:**
```bash
curl --location \
  'https://api.snyk.io/rest/orgs/<ORG_ID>/projects/<PROJECT_ID>/sbom?version=2024-08-22&format=cyclonedx1.6%2Bjson' \
  --header 'Authorization: token <SNYK_API_TOKEN>'
```

**Response codes this tool handles (see `client.py`):**
| Code | Meaning | This tool's behavior |
|---|---|---|
| 200 | Success, body is the SBOM document | Parsed as JSON and returned |
| 401 | Invalid/missing API token | Raises `SnykAPIError`, fails immediately (not retried) |
| 403 | Not entitled / insufficient project access | Raises `SnykAPIError`, fails immediately (not retried) |
| 404 | Project not found | Raises `SnykAPIError`, fails immediately (not retried) |
| 429 | Rate limited | Retried with backoff, up to `MAX_RETRIES` (default 4) |
| 5xx | Snyk-side error | Retried with backoff, up to `MAX_RETRIES` (default 4) |

**What this tool does NOT use, but exists on the Snyk platform:**

- `POST /orgs/{org_id}/sbom_tests` — submits an existing SBOM document for
  vulnerability testing. This is a natural next step after merging (see
  "Push results into `sbom_tests`" in `docs/ARCHITECTURE.md`), but is not
  currently wired up in `cli.py`.
- `GET /orgs/{org_id}/sbom_tests/{job_id}` and
  `GET /orgs/{org_id}/sbom_tests/{job_id}/results` — poll for status and
  fetch results of a test started via the endpoint above.

## Endpoint that does NOT exist (and why this tool exists)

There is no Snyk API endpoint of the form:

```
GET /orgs/{org_id}/sbom?projectIds=<id1>,<id2>,<id3>
```

or any org-level / multi-project SBOM aggregation endpoint. Snyk's SBOM
generation is scoped to exactly one Project per API call. This is the gap
`snyk_sbom_merger` fills — see `docs/ARCHITECTURE.md` for the merge
approach.

If Snyk ships a native multi-project or org-level SBOM endpoint in the
future, `client.py` would gain a new method (e.g. `get_org_sbom()`), and
`cli.py` could offer it as a faster path when available, falling back to
the current fetch-and-merge approach otherwise.

## Where to verify current behavior

Snyk's docs are the source of truth and may change:
- https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/sbom-apis
- https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/sbom-apis/rest-api-get-a-projects-sbom-document
- https://docs.snyk.io/developer-tools/snyk-api/using-specific-snyk-apis/sbom-apis/rest-api-endpoint-test-an-sbom-document-for-vulnerabilities

If Cursor (or anyone) is adding features to this tool, re-check these pages
first — the SBOM API is versioned (`version=yyyy-mm-dd` query param) and
Snyk does add fields/capabilities over time.
