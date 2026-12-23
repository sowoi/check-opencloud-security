## check-opencloud-security 1.33.6

### Changed

- **The signed-in stack runs Postgres 18.7.** The setup wizard and
  `docker/docker-compose.authentik.yml` pinned `postgres:18.6-alpine` for
  authentik's database; 18.7 is the PostgreSQL project's current security
  release for that line and fixes CVE-2026-120145 among others. It is a minor
  update: the data directory stays as it is and no dump and restore is needed.
  **Upgrade note:** a stack the wizard generated earlier keeps the tag it wrote,
  and Watchtower cannot move a pinned tag. Change the image line of
  `authentik_postgresql` to `postgres:18.7-alpine`, take a `pg_dumpall` first,
  then run `docker compose up -d`.
