# Multi-node: rules, decoders and GeoIP files

Finding for the multi-node phase 1b plan, Task 9. Verified by grep and by reading
every route that creates or edits a rule or decoder.

Status: the multi-node installer ships in 1c; see [multi-node-install.md](multi-node-install.md).

## Rules and decoders

**Result: nothing in server-api or the worker writes rules or decoders to disk.**
A rule or decoder created or edited in the UI or API lives only in Postgres.

Evidence:

- `RULES_DIR` and `DECODERS_DIR` are read in one place,
  `worker/worker/config.py` (lines 8-9), and used in one place,
  `worker/worker/seeder.py` (lines 27 and 53), which only globs `*.yaml` to
  seed the database. No code under `server-api/app` references either variable.
- `server-api/app/api/routes/rules.py` writes with `db.add(rule)` and
  `db.commit()` against the `Rule` model (`rules` table, `content` column).
- `server-api/app/api/routes/decoders.py` writes with `db.add(decoder)` and
  `_commit(db, ...)` against the `Decoder` model.
- Imports (`server-api/app/services/sigmahq.py`) read zip members in memory and
  store them in the database. There is no `extract`, `extractall` or file open.
- The only file writes in `server-api/app` are a temporary YARA rule file in
  `services/yara_capability.py` (`scan_files`, deleted in a `finally`). Worker
  file writes are the archive store, chain files and netflow output, none of
  them rules or decoders.

Consequence: the `rules/` and `decoders/` directories are a seed set shipped with
the bundle, not a store. In `docker-compose.yml` the worker mounts them read-only:

    ./decoders:/app/decoders:ro
    ./rules:/app/rules:ro

(`docker-compose.dev.yml` mounts the same two paths read-only too.)

**The bundle must carry identical `rules/` and `decoders/` to every node.**
Each node seeds from its own copy, so a node with a different copy would seed
different shipped rules into the shared Postgres. UI-created rules and decoders
need no distribution, because every node reads them from Postgres.

## GeoIP (mmdb)

GeoLite2 City and ASN files are fetched per node. The one-shot `geoip-init`
service (`docker-compose.yml`) runs `scripts/update-geoip.sh` into `./mmdb`, and
`server-api`, `worker` and `netflow-collector` mount `./mmdb` read-only at
`/app/mmdb` (`GEOIP_DIR=/app/mmdb`). Each is gated on `geoip-init`.

`./mmdb` is a host-relative bind mount, so each host holds its own copy and
nothing needs sharing between nodes. The files are not part of the bundle.
