## check-opencloud-security 1.33.4

### Changed

- **The CI tools are current again** (#209). `scripts/check_tool_pins.py`
  found seven pins behind their latest release. Each is raised wherever it
  is written (workflows, `CLAUDE.md`, `AGENTS.md`, `CONTRIBUTING.md`, the
  preflight skill, `docker/`):
  - ruff 0.17.4 → 0.17.7
  - zizmor 1.32.0 → 1.33.1
  - Biome 2.6.6 → 2.6.11, including the schema in `biome.jsonc`
  - shellcheck 0.11.0 → 0.12.0
  - hadolint 2.15.1 → 2.16.1
  - nfpm 2.48.0 → 2.49.2, which fixes two nfpm advisories of its own
    (GHSA-cfgx-mprf-xh64, GHSA-839m-5qhj-w4rm) that the packages built
    here, with metadata of our own and no SRPM, were not exposed to
  - uv 0.13.7 → 0.13.15, as `required-version` and in the `docker/` images
    alike

  The SHA-256 of each downloaded binary (shellcheck, hadolint, nfpm) is the
  digest GitHub records for the release asset, checked against the
  downloaded file and, for nfpm, its `checksums.txt`. The new ruff, zizmor
  and Biome find nothing in the repository; shellcheck and hadolint add
  checks and run on the pull request. nfpm 2.49.2 replaces its `.deb`
  archive writer, so the `.deb` built on the pull request is worth a look
  before the release. A local uv older than 0.13.15 now refuses to run here.
