# Context for AI coding assistants (Cursor, etc.)

Read this first before making changes. It's a map of the repo, not a
duplicate of the other docs — read those too for the "why," this is the
"where."

## What this repo does, in one sentence

Fetches SBOMs for N Snyk Projects via the Snyk REST API and merges them into
one CycloneDX document, because Snyk's API has no native multi-project SBOM
endpoint.

## Read order for full context

1. `README.md` — what this is, quick start, file layout.
2. `docs/ARCHITECTURE.md` — the merge algorithm, why it's shaped this way,
   its known limitations, and a list of extension points if you're adding
   features.
3. `docs/API_REFERENCE.md` — the exact Snyk API contract this tool depends
   on, including response codes handled and links to Snyk's live docs.
4. `docs/USAGE.md` — CLI flags and troubleshooting, useful if a "bug" is
   actually a usage/config issue rather than a code issue.

## Where the actual logic lives

```
src/snyk_sbom_merger/client.py   <- Snyk API calls (network I/O)
src/snyk_sbom_merger/merge.py    <- merge algorithm (pure logic, no I/O)
src/snyk_sbom_merger/cli.py      <- argument parsing + wiring
```

If a bug report is about **fetching** (auth errors, wrong project, rate
limiting, retries) → look in `client.py` and its tests in
`tests/test_client.py`.

If a bug report is about **merged output** (duplicate components missing,
wrong provenance, missing components, wrong metadata) → look in `merge.py`
and its tests in `tests/test_merge.py`.

If a bug report is about **flags/invocation** (wrong output path, format
not accepted, env var not picked up) → look in `cli.py`.

## Before fixing a bug

1. Write a failing test first, in whichever `tests/test_*.py` file matches
   the module you're changing. `merge.py` bugs should be reproducible with
   a pure unit test (no mocking needed) — if you can't write one without
   mocking HTTP, the bug is probably actually in `client.py` or `cli.py`.
2. Fix the code.
3. Run `pytest tests/ -v` and confirm all tests pass, including the new one.
4. Update `CHANGELOG.md` under a new `[Unreleased]` heading (or the next
   version number, if this is a release).

## Before adding a feature

1. Check `docs/ARCHITECTURE.md#extension-points` first — several
   likely-requested features (SPDX support, parallel fetching, automatic
   project discovery, pushing results to `sbom_tests`) already have a
   recommended approach written down there. Don't reinvent the seam.
2. Keep the `client.py` (I/O) / `merge.py` (logic) separation. Don't add
   network calls inside `merge.py`, and don't add merge/transform logic
   inside `client.py`. This split is what keeps `test_merge.py` fast and
   mock-free — breaking it makes the test suite slower and flakier.
3. Add tests in the matching `tests/test_*.py` file. Logic changes need a
   pure test in `test_merge.py`; API changes need a mocked-HTTP test in
   `test_client.py` using the `responses` library (see existing tests for
   the pattern).
4. Update the relevant doc:
   - New CLI flag → `docs/USAGE.md` flag table.
   - New Snyk endpoint used → `docs/API_REFERENCE.md`.
   - New merge behavior or limitation → `docs/ARCHITECTURE.md`.
   - Always → `CHANGELOG.md`.

## Things to NOT do

- Don't accept the Snyk API token as a CLI flag — it must stay an
  environment variable only (`SNYK_API_TOKEN`), to avoid it leaking into
  shell history, process listings, or CI logs. This is enforced in
  `cli.py`'s `main()`.
- Don't silently swallow non-retryable errors (401/403/404) — they should
  fail fast and loud, not retry. Only 429/5xx are retried (see
  `client.py::MAX_RETRIES` / `BACKOFF_BASE_SECONDS`).
- Don't try to reconstruct cross-project dependency edges in `merge.py` —
  this was a deliberate decision (see
  `docs/ARCHITECTURE.md#limitations`), not an oversight. Snyk's API doesn't
  expose that data, so inventing it would produce a misleading SBOM. If a
  feature request asks for this, it needs a new data source, not cleverer
  merging logic — flag it back to whoever filed the request.
- Don't hardcode the SBOM API version (`2024-08-22`) as a magic string
  outside of `client.py::SBOM_API_VERSION_DEFAULT` — it's exposed as a CLI
  flag (`--sbom-api-version`) precisely because Snyk revs this periodically.

## Running things locally

```bash
pip install -e ".[dev]"      # install package + test deps
pytest tests/ -v             # run full test suite (offline, mocked HTTP)
export SNYK_API_TOKEN=...    # only needed for real runs against Snyk, not tests
snyk-sbom-merger --help      # see all CLI flags
```
