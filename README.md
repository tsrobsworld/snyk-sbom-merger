# snyk-sbom-merger

Generates a **single, unified SBOM** for a multi-module application that is
tracked in Snyk as multiple separate Projects.

## Why this exists

Snyk's REST API can only generate an SBOM for **one Project at a time**:

```
GET /orgs/{org_id}/projects/{project_id}/sbom
```

There is no API endpoint that accepts multiple Project IDs and returns one
merged document. If your application produces N Snyk Projects (e.g. a
multi-module Maven build, a monorepo with several package manifests, or
separate frontend/backend/service scans), you have to fetch each Project's
SBOM individually and merge them yourself.

This tool does exactly that:

1. Calls the Snyk SBOM API once per Project ID you give it.
2. Merges the resulting CycloneDX documents into one, de-duplicating shared
   components.
3. Writes a single CycloneDX 1.6 JSON file you can hand to downstream tools
   (vulnerability scanners, license compliance tools, artifact registries,
   or Snyk's own `sbom_tests` endpoint).

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for exactly how the merge
works and what it deliberately does **not** attempt to do.

## Quick start

```bash
pip install -e .
export SNYK_API_TOKEN=<your-snyk-api-token>

snyk-sbom-merger \
  --org-id <ORG_ID> \
  --project-ids <PROJECT_ID_1> <PROJECT_ID_2> <PROJECT_ID_3> \
  --app-name "my-multi-module-app" \
  --app-version "1.0.0" \
  --output merged-sbom.json
```

Or without installing, run as a module:

```bash
python -m snyk_sbom_merger \
  --org-id <ORG_ID> \
  --project-ids <PROJECT_ID_1> <PROJECT_ID_2> <PROJECT_ID_3> \
  --output merged-sbom.json
```

Full CLI reference: [`docs/USAGE.md`](docs/USAGE.md).

## Project layout

```
snyk-sbom-merger/
├── README.md                   <- you are here
├── pyproject.toml              <- package metadata, dependencies, pytest config
├── src/snyk_sbom_merger/
│   ├── client.py                <- talks to the Snyk API (network I/O only)
│   ├── merge.py                 <- merges SBOM documents (pure logic, no I/O)
│   ├── cli.py                   <- argument parsing, wires client + merge together
│   └── __main__.py              <- `python -m snyk_sbom_merger` entry point
├── tests/
│   ├── test_client.py           <- mocked-HTTP tests for the API client
│   └── test_merge.py            <- pure logic tests for the merge algorithm
└── docs/
    ├── ARCHITECTURE.md          <- how the merge algorithm works, and its limits
    ├── API_REFERENCE.md         <- the Snyk API endpoints this tool depends on
    └── USAGE.md                 <- full CLI usage, examples, troubleshooting
```

`client.py` and `merge.py` are intentionally separated: `client.py` is the
only file that makes network calls, and `merge.py` is pure data
transformation with no I/O. That split is what makes `test_merge.py` fast
and dependency-free, and it's the natural seam to extend along (see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#extension-points)).

## Running tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

All tests run offline against mocked HTTP responses — no real Snyk
credentials or network access required.

## Known limitations

- The merged `dependencies` graph is a concatenation of each source
  project's own graph — it does **not** reconstruct cross-project
  dependency edges, because Snyk's API doesn't expose those relationships.
  See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#limitations) for detail.
- Only JSON SBOM formats (`cyclonedx1.4/1.5/1.6+json`) are merged
  component-by-component. XML formats and SPDX are fetched fine via
  `client.py` but `merge.py` currently only implements the CycloneDX JSON
  merge path.
- Subject to Snyk's API rate limits — fine for a handful of projects,
  add more aggressive backoff if scaling to dozens.
