# Architecture

## Why the API can't do this natively

Snyk's REST API exposes exactly one SBOM-generation endpoint:

```
GET /orgs/{org_id}/projects/{project_id}/sbom?version=yyyy-mm-dd&format=<format>
```

It takes a single `project_id` and returns a single SBOM document. There is
no parameter for a list of project IDs, and no org-level or "application
group" aggregation endpoint. Snyk's CLI has an equivalent capability
(`snyk sbom --all-projects`, `snyk sbom --maven-aggregate-project`), but
that's a local re-scan of source code — it does not talk to the Projects
already tracked on the Snyk platform, and it isn't available as an API call.

Given those two constraints (no multi-project API endpoint, and the
customer wants API-only, not CLI), the only remaining option is:
**fetch each project's SBOM individually, then merge the documents
ourselves.** That's what this tool does.

## Module responsibilities

```
client.py   -> network I/O only. Talks to Snyk's REST API. No merge logic.
merge.py    -> pure data transformation. No network calls. Takes N CycloneDX
               documents in, returns 1 CycloneDX document out.
cli.py      -> glue. Parses args, calls client.py N times, passes results to
               merge.py, writes output.
```

This separation exists so that:
- `merge.py` can be unit tested with zero mocking, zero network, and runs in
  milliseconds (see `tests/test_merge.py`).
- `client.py`'s retry/backoff/error-handling logic can be tested against
  mocked HTTP responses without needing real Snyk credentials
  (see `tests/test_client.py`).
- Either half can be swapped independently — e.g. if Snyk later ships a
  bulk-fetch endpoint, only `client.py` needs to change; `merge.py` is
  unaffected as long as it still receives a list of CycloneDX documents.

## The merge algorithm (`merge_sboms` in `merge.py`)

Given N CycloneDX JSON documents (one per Snyk Project):

1. **Component de-duplication.** Every `components[]` entry across all N
   documents is keyed by its `purl` (Package URL). Two components with the
   same purl are considered the same dependency and collapsed into one
   entry in the output. Components without a purl (some `generic`/unmanaged
   C/C++ entries) fall back to a `name@version` key.

2. **Provenance tagging.** Every component gets one or more
   `snyk:sourceProject` entries under its CycloneDX `properties[]`, one per
   source project it was found in. This means after merging, you can still
   answer "which of the three modules pulls in `lodash@4.17.21`?" by
   inspecting that component's properties — the merge does not destroy that
   information even though it collapses duplicate entries.

3. **Dependency graph handling.** Each source document's `dependencies[]`
   array (the CycloneDX ref-graph of what-depends-on-what) is preserved and
   concatenated into the output as-is. **The three graphs are not merged
   into a single connected graph** — see [Limitations](#limitations) below
   for why.

4. **New top-level metadata.** A fresh `metadata.component` is synthesized
   to represent the merged application (using the `--app-name` /
   `--app-version` CLI flags), along with a `snyk:mergedFrom` property
   listing which source projects contributed to the document. A new
   `serialNumber` (UUID) is generated since this is now a distinct document
   from any of its three sources.

## Limitations

**Cross-project dependency edges are not invented.** CycloneDX's
`dependencies[]` array expresses "component A depends on components
[B, C]" relationships *within* a single SBOM. When you have three
separately-generated SBOMs, each one only knows about dependency edges
*internal to that project's own module*. Snyk's SBOM API does not expose
information about how the three source modules relate to each other (e.g.
"module A's build depends on module B's build output") — that information
generally isn't something SBOM generation from a manifest/lockfile can see
in the first place, since it's a build-topology fact, not a package-manager
fact.

Concretely: after merging, you get one accurate, de-duplicated **flat list**
of every component used anywhere in the application, but you should **not**
treat the merged `dependencies[]` graph as a single connected tree spanning
all three modules — it's three separate sub-graphs sitting in one document.
This is sufficient for most real-world uses of a merged SBOM (vulnerability
inventory, license compliance, "what's in this app" audits), but it is not
sufficient if you need precise transitive-dependency-path analysis across
module boundaries.

**Only CycloneDX JSON is merged component-by-component.** `client.py` can
fetch any Snyk-supported format (CycloneDX 1.4–1.6 in JSON or XML, or
SPDX 2.3 JSON), but `merge.py`'s de-duplication logic currently assumes
CycloneDX's JSON schema (`components[]`, `dependencies[]`, `purl`). Feeding
SPDX documents into `merge_sboms()` will not produce correct results without
extending it first (see [Extension points](#extension-points)).

## Extension points

If you're picking this up in Cursor to add features, here's where things
naturally extend:

- **Add SPDX merge support** → add a `merge_spdx_sboms()` function in
  `merge.py` mirroring `merge_sboms()`, using SPDX's `packages[]` /
  `relationships[]` shape instead of CycloneDX's `components[]` /
  `dependencies[]`. Branch on `bomFormat` vs `spdxVersion` in `cli.py` to
  route to the right merge function.
- **Parallel fetching** → `client.py`'s `get_project_sbom()` is a single
  blocking call; `cli.py` currently loops over `project_ids` sequentially.
  For larger project counts, swap that loop for a
  `concurrent.futures.ThreadPoolExecutor`, being mindful of Snyk's rate
  limits (keep concurrency low, e.g. 3-5 workers).
- **Automatic project discovery** → instead of requiring `--project-ids` to
  be passed explicitly, add a function that calls Snyk's
  `GET /orgs/{org_id}/projects` endpoint and filters by name pattern, tag,
  or target reference to build the project ID list automatically. This
  would slot in as a new function in `client.py` and a new optional CLI
  flag (e.g. `--project-name-pattern`) in `cli.py`.
- **Push results into `sbom_tests`** → after writing `merged-sbom.json`,
  optionally POST it straight to
  `POST /orgs/{org_id}/sbom_tests` for vulnerability testing, then poll
  `GET /orgs/{org_id}/sbom_tests/{job_id}` until status is `finished`. This
  would be a new `test_merged_sbom()` function in `client.py` plus a
  `--test-after-merge` CLI flag.
- **Component conflict resolution** → currently, when the same purl appears
  in two projects with (hypothetically) different metadata, the first
  occurrence wins silently. If stricter behavior is wanted (e.g. warn on
  version mismatches for the same package name across projects), that logic
  belongs in the de-dup loop inside `merge_sboms()`.
