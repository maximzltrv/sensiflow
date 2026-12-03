# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project follows [Semantic Versioning](https://semver.org/).
Before 1.0, a breaking change raises the minor version.

Version 0.1.0 was a development label. It was never published as a release.

## [0.2.1] - 2026-12-03

### Changed

- The build backend requirement has an upper bound: `poetry-core>=2.0,<3.0`.

### Security

- Docker image: both base images use current builds of Python 3.13.18.
- Docker image: the builder stage installs Poetry from a hash-locked file in `build-tools/`.
- Docker image: pip is upgraded to 26.3 from a hash-locked file in both stages.
- Known issue: anyio advisory GHSA-g36m-r6gw-cj73 has no patched release yet. sensiflow and its locked dependencies do not call the affected functions (`anyio.run_process`, `anyio.open_process`). If your own code uses anyio from the `server` or `openmetadata` extras, do not pass a single path-like command to these functions.

## [0.2.0] - 2026-12-03

### Added

- dbt lineage source: build the graph from a dbt `manifest.json`.
- Root selectors (`GraphSelection`) to choose where lineage walks start.
  `--root` values that contain `*`, `?` or `[` are treated as glob patterns.
- `sensiflow check`: a CI gate that fails on a PII exposure threshold.
  Exit codes 0 to 3 are fixed. Library entry point: `evaluate_gate`.
- `sensiflow propagate`: write derived PII markup back to the lineage source
  (OpenMetadata tags or dbt properties files). It is a dry run by default.
  Library entry points: `plan_writeback`, `diff_writeback`,
  `apply_writeback`, `WritebackTarget`.
- `sensiflow serve`: an HTTP API under `/v1`.
  It needs the `[server]` extra.
  A `Dockerfile` and `scripts/docker-build.sh` are included to build an image.

### Changed

- **Breaking:** `LineageSource.build_graph(roots, *, upstream_depth, downstream_depth)`
  is now `build_graph(selection: GraphSelection | None = None)`.
  `OpenMetadataSource.build_graph` changed the same way.
- **Breaking:** `sensiflow report` exit codes changed.
  Errors used to exit with 1.
  Now input errors exit with 2 and operational errors exit with 3.
- **Breaking:** `trace()` raises `SensiflowInputError` instead of `ValueError`
  when the graph contains a cycle.
- **Breaking:** `trace()` raises `SensiflowInputError` for an unknown SQL dialect.
  It used to fall back silently to presence-based classification.
- **Breaking:** The OpenMetadata host must start with `http://` or `https://`.
  It must not contain embedded credentials.
