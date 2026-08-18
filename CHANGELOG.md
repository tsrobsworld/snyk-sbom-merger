# Changelog

## [0.1.0] - 2026-08-17

### Added
- Initial release.
- `snyk_sbom_merger.client.SnykClient` — fetches a single Project's SBOM
  from the Snyk REST API, with retry/backoff on 429/5xx.
- `snyk_sbom_merger.merge.merge_sboms` — merges N CycloneDX JSON SBOM
  documents into one, de-duplicating components by purl and preserving
  provenance via `snyk:sourceProject` properties.
- CLI (`snyk-sbom-merger` / `python -m snyk_sbom_merger`) wiring the two
  together with argparse, logging, and file output.
- Unit tests for both the client (mocked HTTP via `responses`) and merge
  logic (pure, no I/O).
- Docs: README, ARCHITECTURE, API_REFERENCE, USAGE.

### Known limitations (see `docs/ARCHITECTURE.md#limitations`)
- Cross-project dependency graph edges are not reconstructed — merged
  `dependencies[]` is a concatenation of each source project's own graph.
- Only CycloneDX JSON formats are merged component-by-component; SPDX and
  XML formats can be fetched via `client.py` but are not yet supported by
  `merge.py`.
