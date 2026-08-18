# Usage

## Installation

```bash
git clone <this-repo>
cd snyk-sbom-merger
pip install -e .
```

For running tests too:
```bash
pip install -e ".[dev]"
```

## Authentication

Set your Snyk API token as an environment variable — the tool refuses to
run without it and never accepts it as a CLI flag (to avoid it ending up in
shell history or process listings):

```bash
export SNYK_API_TOKEN=<your-snyk-api-token>
```

Find your API token and Organization ID in the Snyk Web UI under your
account/org settings, or via `snyk config get api` if you have the CLI
installed.

## Basic usage

```bash
snyk-sbom-merger \
  --org-id <ORG_ID> \
  --project-ids <PROJECT_ID_1> <PROJECT_ID_2> <PROJECT_ID_3> \
  --app-name "my-multi-module-app" \
  --app-version "1.0.0" \
  --output merged-sbom.json
```

Finding your Project IDs: Snyk Web UI → the Project's settings page shows
its UUID, or use `GET /orgs/{org_id}/projects` to list all Projects in an
org programmatically.

## All CLI flags

| Flag | Required | Default | Description |
|---|---|---|---|
| `--org-id` | yes | — | Snyk Organization ID (UUID) |
| `--project-ids` | yes | — | One or more Project IDs (space-separated) to merge |
| `--app-name` | no | `merged-application` | Name for the merged SBOM's top-level component |
| `--app-version` | no | `unspecified` | Version for the merged SBOM's top-level component |
| `--format` | no | `cyclonedx1.6+json` | SBOM format requested from Snyk |
| `--sbom-api-version` | no | `2024-08-22` | Snyk SBOM REST API version query param |
| `--output` | no | `merged-sbom.json` | Output file path |
| `--log-level` | no | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

## Example: three Maven modules

```bash
export SNYK_API_TOKEN=abc123

snyk-sbom-merger \
  --org-id 4b9e2f1a-0000-0000-0000-000000000000 \
  --project-ids \
    aaaaaaaa-1111-1111-1111-111111111111 \
    bbbbbbbb-2222-2222-2222-222222222222 \
    cccccccc-3333-3333-3333-333333333333 \
  --app-name "checkout-service" \
  --app-version "2.4.1" \
  --output checkout-service-sbom.json \
  --log-level DEBUG
```

## Feeding the result into Snyk's SBOM vulnerability test

Not yet wired up as a CLI flag (see `docs/ARCHITECTURE.md#extension-points`
for how to add it), but can be done manually today:

```bash
curl --request POST \
  -H "Authorization: token $SNYK_API_TOKEN" \
  -H "Content-Type: application/vnd.api+json" \
  --data-binary @merged-sbom.json \
  'https://api.snyk.io/rest/orgs/<ORG_ID>/sbom_tests?version=2023-08-31~beta'
```

This returns a `job_id`; poll
`GET /orgs/<ORG_ID>/sbom_tests/<job_id>?version=2024-09-03~beta` until
`status` is `finished`, then fetch `/results`.

## Troubleshooting

**`Error: set SNYK_API_TOKEN environment variable`**
The token isn't set in your shell. Run `export SNYK_API_TOKEN=...` in the
same shell session before invoking the tool.

**`Snyk API error: ... 401 ...`**
Token is invalid or expired. Regenerate it in the Snyk Web UI.

**`Snyk API error: ... 403 ...`**
Either the org isn't entitled to use the Snyk API, you're not a member of
the org, or you lack read access to one of the specified Projects. Verify
`--org-id` and each `--project-ids` value against the Snyk Web UI.

**`Snyk API error: ... 404 ...`**
One of the Project IDs doesn't exist in the given org, or was deleted.
Double check the UUID.

**Retries happening / slow run**
Snyk's API is rate-limited (429 responses). `client.py` retries
transient errors (429 and 5xx) automatically with backoff, up to 4
attempts. If you're merging many projects and hitting this a lot,
consider spacing out runs or reducing concurrency if you've added
parallel fetching (see `docs/ARCHITECTURE.md#extension-points`).

**Output looks wrong / missing components**
Check `--log-level DEBUG` output for exactly which projects were fetched
and how many components came back per project before merging. If a
specific project's SBOM comes back empty from Snyk directly (test with the
raw `curl` command in `docs/API_REFERENCE.md`), that's a Snyk-side project
scanning issue, not a bug in this tool's merge logic.
