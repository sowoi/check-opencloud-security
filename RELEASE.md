## check-opencloud-security 1.33.3

### Security

- **The web container image ships dnspython 2.9.2.** `uv.lock` pinned
  dnspython 2.9.0 (GHSA-vvf4-9x63-8xvv, CVE-2026-128089: excessive memory
  and CPU use), and the web image installs exactly what `uv.lock` pins.
  sigstore pulls it in for the `signing` extra through pydantic's `email`
  extra and email-validator. The PyPI package does not pin dnspython and
  picks up the fixed release on its own; the plugin image does not install
  the `signing` extra. This also turns the Supply-chain checks green again.

### Changed

- **The signed-in stack runs authentik 2026.11.1.** The setup wizard and
  `docker/docker-compose.authentik.yml` pinned 2026.8.5; `AUTHENTIK_TAG`
  still overrides it. 2026.11 does not start without a base URL, so both
  Authentik containers now get `AUTHENTIK_WEB__BASE_URL`: the wizard's
  Authentik address, and `AUTHENTIK_URL` in the hand-written compose file.
  None of the stack's blueprints use what 2026.11 removed (`set_password()`
  in expressions, property mappings returning something other than a
  dictionary, tenants, RAC endpoints). A stack the wizard generated earlier
  keeps its 2026.8 pin: a new series is pointed out, not taken. Move it to
  2026.8.7 first, read authentik's 2026.11 release notes, back up its
  database, then answer the image tag question with 2026.11.1.

### Fixed

- **A repository advisory with only a lower bound ends at its fixes again.**
  OpenCloud published GHSA-wj8x-m9gv-8fw9 (critical, CalDAV/CardDAV proxy
  authentication bypass) as `>= 5.0.0` and named the fixes 9.3.0, 9.1.2 and
  7.2.7 only in its patched list. `repository_ranges` read the patched list
  only when every bound was an upper one, so the advisory had no end and
  covered every release from 5.0.0 on - the patched ones included, and the
  versions the advisory tests invent. The daily advisory database workflow
  failed on that since 2026-12-08, and the web application's own refresh
  rated patched instances as critically vulnerable. A lone lower bound now
  ends at each patched version above it, one range per release line, as an
  upper bound with backports already did. The bundled database carries the
  advisory and two more from 2026-12-08 (GHSA-5j99-3p8p-vpjm,
  GHSA-wrv2-rmfx-j2jv).

- **The release schedule refresh reads the lifecycle page again.** The
  OpenCloud documentation now serves that page minified, without the end
  tags HTML lets a page leave out (`</li>`, `</th>`, `</td>`, `</tr>`). The
  parser waited for them, kept only the last tab label and no table row, and
  refused the page with "did not yield a rolling and a production release
  table". Both the weekly `update_release_schedule.py` workflow and the web
  application's daily refresh failed this way and kept the schedule they
  had. A label, cell or row now ends where a browser ends it, and each tab
  takes only the first table inside it, so a table further down the page
  cannot leak into the LTS tab.
- **The test suite no longer rates the fake instance by this month's
  releases.** The bundled release schedule refreshes itself, and once 9.1
  replaced 7.2 on the production track (2026-11-11) every test that expected
  the fake's stock 7.2.3 to be healthy rated it F, so the unit tests and nox
  failed on `main` without a code change. The tests now judge the fake
  against a frozen copy of the schedule (`tests/frozen_release_schedule.json`),
  in-process through `ScannerSettings(release_schedule=...)` and in a
  subprocess through `COS_SCANNER_RELEASE_SCHEDULE`. Tests about the bundled
  file itself still read it.

### Documentation

- The link password policy reference moved on the OpenCloud documentation
  site: `docs/admin/configuration/link-password-policy` is now
  `docs/admin/configuration/sharing-and-federation/link-password-policy`
  (hardening catalogue, `docs/authentication.md`, `docs/hardening.md` and
  their translations).
