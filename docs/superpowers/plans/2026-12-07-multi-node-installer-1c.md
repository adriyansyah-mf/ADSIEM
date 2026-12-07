# Multi-node installer, phase 1c Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A release bundle and an installer (`./adsiem`) that install ADSIEM as `single` (today's stack) or `scale` (1 data node + N app nodes) on fresh VMs, from an offline bundle, with watchtower off in multi-node.

**Architecture:** The installer is a bash entrypoint that runs an Ansible image shipped in the bundle. A pure-Python renderer turns the inventory into one compose project per node (a base file plus role overlays). Secrets and a private CA are generated once into a vault on the first node. Playbooks run preflight, install (data before app), status and rolling upgrade over SSH.

**Tech Stack:** bash, Python 3.12 (renderer, secrets, tests in pytest), Ansible (in the installer image), Docker Compose v2, `docker save`/`docker load` for the offline bundle.

**Spec:** docs/superpowers/specs/2026-12-06-multi-node-design.md (sections "Topologies", "Security between nodes", "Updates", "The installer", phase 1 in "Phases", and "How we know it works").

**Stacking:** this branch is cut from `feat/multi-node-clients` (PR #359), which depends on #358 and #356. Merge order stays #356 → #358 → #359 → this.

## Global Constraints

- Topologies in 1c: `single` and `scale` only. `ha` is rejected by `init` and `preflight` with a clear message.
- `scale` = exactly one data node and at least one app node (`1 data + N app`, N ≥ 1). Data node runs Postgres, Redis, Elasticsearch, MinIO. App nodes run nginx, dashboard, server-api, worker, syslog-receiver, netflow-collector, geoip-init, package-builder, backup-upload.
- `single` must produce the same running stack as today's `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d`, with no MinIO, no Sentinel, no extra moving part (spec anti-goal).
- Watchtower is absent from every multi-node project and present in `single` as today.
- Archive storage: `single` = `local` default; `scale` = `s3` (MinIO on the data node). Object keys unchanged.
- Data stores in `scale` are never reachable unauthenticated: ES security on with TLS on transport and HTTP; Postgres TLS + password; Redis `requirepass`; MinIO TLS and per-service keys. Secrets and CA live in the vault, never in the repo.
- Repo is PUBLIC: no real hostnames, IP addresses or customer names in code, tests, docs or commits. Use `node1`, `192.0.2.x` (RFC 5737) in examples and tests.
- Retention settings (`retention_archive_days`, `retention_alerts_days`) are not changed.
- Commits: the repository's usual author identity, ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Rulings made before the tasks (from the spec)

- **R1: no VIP in 1c.** The spec puts keepalived in phase 2, but its `scale` row promises that an app node can die without losing the dashboard, and its phase-1 test needs one address for agents. Ruling: 1c has no VIP. The dashboard and agents use one app node's address or a DNS name the customer points at it; `status` says so. Cost: an app node death needs the operator to repoint DNS or agents until phase 2. Owner to confirm.
- **R2: `add-node` in 1c** for `scale` app nodes only (same code path as install). Converting `scale` → `ha` stays phase 2.
- **R3: `upgrade` in 1c** for `scale`: app nodes one at a time, data node last-touched only for image pulls, migrations once before the first app restart. The spec's phase-1 test requires it.
- **R4: installer image** is built by CI from `installer/Dockerfile` and saved into the bundle. The bundle tag is `VERSION` (agent/VERSION is not reused).

## Review Focus

1. A `scale` node reboot leaves compose services up without manual steps (restart policies, depends_on on the data node not required at boot).
2. Re-running `install` on an existing vault does not rotate secrets or the CA (idempotent).
3. An offline bundle whose manifest sha256 does not match is refused before any `docker load`.
4. A second `add-node` for the same name is refused, not applied twice.
5. `single` rendered output equals today's resolved compose (`docker compose config`) apart from the installer labels.

---

### Task 1: Inventory model and topology rules

**Files:**
- Create: `installer/adsiem_installer/inventory.py`
- Create: `installer/adsiem_installer/__init__.py`
- Test: `tests/installer/test_inventory.py`

**Interfaces:**
- Produces: `load_inventory(path: str) -> Inventory`, `Inventory.topology: Literal["single","scale"]`, `Inventory.nodes: list[Node]`, `Node(name: str, address: str, roles: frozenset[str])`, `validate(inv) -> list[str]` (error messages; empty = valid). Roles are `data` and `app`.

- [ ] **Step 1: Write failing tests** for: `single` with 1 node valid; `single` with 2 nodes invalid; `scale` with 0 data nodes invalid; `scale` with 2 data nodes invalid; `scale` with 1 data + 1 app valid; `ha` rejected with "not available in this release"; duplicate node names invalid; `address` not an IP or hostname rejected; roles omitted are derived from topology (`single` → `{data, app}`; `scale` → first node `{data}` only when the inventory says `roles: [data]`, otherwise error).
- [ ] **Step 2: Run them** `pytest tests/installer/test_inventory.py -v`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `load_inventory` (YAML via PyYAML) and `validate`. Spec inventory format: `topology`, `vip` (ignored in 1c, warning if set), `domain`, `nodes`, `storage`.
- [ ] **Step 4: Run them.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(installer): inventory model and topology rules`.

### Task 2: Renderer: inventory → per-node compose project and .env

**Consumes:** Task 1 (`Inventory`, `Node`).

**Files:**
- Create: `installer/adsiem_installer/render.py`
- Create: `compose/base.yml` (services shared by every role, moved out of `docker-compose.yml`; `docker-compose.yml` keeps working unchanged for existing installs)
- Create: `compose/role-data.yml`, `compose/role-app.yml`, `compose/single.yml`
- Test: `tests/installer/test_render.py`

**Interfaces:**
- Produces: `render(inv: Inventory, vault: Path, out: Path) -> dict[str, Path]` mapping node name → rendered directory containing `docker-compose.yml` and `.env`.

- [ ] **Step 1: Failing test, single equivalence:** rendering a `single` inventory yields a resolved config whose service set and images equal `docker compose -f docker-compose.yml -f docker-compose.prod.yml config --services` (golden file in `tests/installer/golden/single-services.txt`, regenerated only by a script, never by the test).
- [ ] **Step 2: Failing test, watchtower absence:** for `scale`, no rendered file on any node contains `watchtower`; for `single`, it does.
- [ ] **Step 3: Failing test, data node services:** `scale` data node renders exactly {postgres, redis, elasticsearch, minio}; app node renders exactly {nginx, dashboard, server-api, worker, syslog-receiver, netflow-collector, geoip-init, package-builder, backup-upload} plus {searxng, 9router} only if the inventory enables them (default off).
- [ ] **Step 4: Failing test, .env per node** contains `DATABASE_HOSTS`, `REDIS_URL`, `ELASTICSEARCH_HOSTS`, `ARCHIVE_STORE=s3` for `scale`, and `ARCHIVE_STORE=local` for `single`; values use the data node's address.
- [ ] **Step 5: Run** `pytest tests/installer/test_render.py -v`. Expected: FAIL.
- [ ] **Step 6: Implement** by generating the files from `compose/` overlays with PyYAML deep-merge. No hand-written per-node copies.
- [ ] **Step 7: Run** the same command. Expected: PASS. Then run the full suite `pytest -q` and record the result.
- [ ] **Step 8: Commit** `feat(installer): render compose project per node`.

### Task 3: Secrets and private CA in the vault

**Files:**
- Create: `installer/adsiem_installer/secrets.py`
- Test: `tests/installer/test_secrets.py`

**Interfaces:**
- Produces: `ensure_vault(vault: Path, inv: Inventory) -> None`. Writes `vault/secrets.env` (every password in the spec's section 5 list), `vault/ca/ca.key|ca.crt` and `vault/nodes/<name>/{tls.key,tls.crt}` (SANs = node name and address). Files created mode 0600, directories 0700.

- [ ] **Step 1: Failing test, first run** creates every file listed and the key files are 0600.
- [ ] **Step 2: Failing test, second run** changes no bytes of any existing file (idempotent; no rotation).
- [ ] **Step 3: Failing test, adding a node** (`scale` app node added later) creates only that node's cert and keeps the CA.
- [ ] **Step 4: Run** `pytest tests/installer/test_secrets.py -v`. Expected: FAIL.
- [ ] **Step 5: Implement** with `cryptography` (RSA-3072 or Ed25519 CA, 825-day node certs) and `secrets.token_urlsafe` for passwords.
- [ ] **Step 6: Run.** Expected: PASS.
- [ ] **Step 7: Commit** `feat(installer): generate secrets and private CA in the vault`.

### Task 4: Data store security (ES, Postgres, Redis, MinIO)

**Files:**
- Modify: `compose/role-data.yml` (ES `xpack.security.enabled: "true"`, transport and HTTP TLS mounts, `requirepass` for Redis, MinIO `MINIO_SERVER_URL` + TLS certs, Postgres `ssl=on` with mounted cert and `scram-sha-256` in `pg_hba`)
- Modify: `compose/base.yml` (ES `xpack.security.enabled` stays `"false"` for `single` only, via `compose/single.yml` override)
- Test: `tests/installer/test_security_render.py`

- [ ] **Step 1: Failing test:** rendered `scale` data node: ES env has `xpack.security.enabled: "true"` and `xpack.security.http.ssl.enabled: "true"`; Redis command contains `--requirepass`; Postgres has `ssl=on`. Rendered `single` keeps today's values.
- [ ] **Step 2: Failing test:** no rendered `scale` file contains a literal password (only `${VAR}` references to `.env`).
- [ ] **Step 3: Run.** Expected: FAIL.
- [ ] **Step 4: Implement** the overlay changes and the env wiring. Clients get the same values through `.env` (`ELASTICSEARCH_USERNAME/PASSWORD`, `REDIS_PASSWORD`, `DATABASE_URL` with `sslmode=verify-full`).
- [ ] **Step 5: Run.** Expected: PASS. Run the full suite.
- [ ] **Step 6: Commit** `feat(installer): authenticated, TLS data stores for scale`.

### Task 5: Offline bundle build and verify

**Files:**
- Create: `scripts/build-bundle.sh` (builds the bundle: `docker save` of every image in the compose files, installer image, the `compose/` tree, rules, decoders, `manifest.json` with sha256 of each file)
- Create: `installer/adsiem_installer/bundle.py` (`verify_manifest(bundle_dir) -> None`, raises `BundleError`)
- Test: `tests/installer/test_bundle.py`

- [ ] **Step 1: Failing test:** a bundle with one file altered raises `BundleError` before any load call; an intact bundle passes.
- [ ] **Step 2: Failing test:** `verify_manifest` rejects a file present on disk but absent from the manifest.
- [ ] **Step 3: Run.** Expected: FAIL.
- [ ] **Step 4: Implement** `bundle.py`; `build-bundle.sh` is exercised by a shell test that stubs `docker` (same pattern as `tests/worker/test_backup_sh`).
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit** `feat(installer): offline bundle with verified manifest`.

### Task 6: Ansible playbooks: preflight, install, status

**Files:**
- Create: `installer/ansible/site.yml`, `installer/ansible/roles/{preflight,data,app,status}/tasks/main.yml`
- Create: `installer/Dockerfile` (Python + Ansible + the `adsiem_installer` package)
- Test: `tests/installer/test_playbooks.py` (runs `ansible-playbook --syntax-check` and `ansible-lint` when available; CI always has them)

- [ ] **Step 1: Failing test:** `ansible-playbook --syntax-check site.yml` passes; preflight tasks cover OS, Docker and Compose v2, CPU/RAM/disk minimums, `vm.max_map_count >= 262144`, NTP sync, ports, reachability from every node to every other node on the used ports.
- [ ] **Step 2: Implement** the roles. Install order: data node (`docker load`, render, `docker compose up -d` for postgres, redis, elasticsearch, minio; wait for each health check), then app nodes (`docker load`, render, `up -d`; migrations once on the first app node before its server-api starts). `status` prints per-node service health and the dashboard address.
- [ ] **Step 3: Run the syntax check and lint.** Expected: PASS.
- [ ] **Step 4: Commit** `feat(installer): ansible preflight, install and status`.

### Task 7: `./adsiem` entrypoint

**Files:**
- Create: `installer/adsiem` (bash)
- Test: `tests/installer/test_adsiem_cli.sh` (stubs `docker`; asserts the right image and arguments for each subcommand; asserts unknown subcommand exits 2)

**Interfaces:** `init`, `preflight`, `install`, `status`, `add-node <name> <address>`, `upgrade <bundle-dir>`. Each runs `docker run --rm -v "$PWD:/work" -v /var/run/docker.sock:/var/run/docker.sock adsiem-installer <cmd>` with the inventory at `/work/inventory.yml`. `init` is interactive (prompts run on the host, not in the container).

- [ ] **Step 1: Failing shell test** for each subcommand's argv.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Keep it under ~120 lines; no logic beyond dispatch and prompts.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(installer): ./adsiem entrypoint`.

### Task 8: `add-node` and rolling `upgrade` for scale

**Consumes:** Tasks 1–3, 6.

**Files:**
- Modify: `installer/adsiem_installer/inventory.py` (`add_app_node(inv, name, address) -> Inventory`, refusing duplicates and any topology but `scale`)
- Create: `installer/ansible/upgrade.yml`
- Test: `tests/installer/test_add_node.py`, `tests/installer/test_upgrade_order.py`

- [ ] **Step 1: Failing tests:** adding a duplicate name raises; adding to `single` raises; adding an app node to `scale` returns an inventory with one more node and renders without a second data node.
- [ ] **Step 2: Failing test:** `upgrade.yml` lists app nodes one at a time (`serial: 1`) and waits for green health before the next (assert via `ansible-playbook --syntax-check` plus a grep-based structure test).
- [ ] **Step 3: Run.** Expected: FAIL.
- [ ] **Step 4: Implement.** Migrations run once on the first app node, before its restart.
- [ ] **Step 5: Run.** Expected: PASS.
- [ ] **Step 6: Commit** `feat(installer): add-node and rolling upgrade for scale`.

### Task 9: Docs

**Files:**
- Create: `docs/operations/multi-node-install.md` (topologies, inventory, commands, offline bundle, the no-VIP ruling R1, what changes for `single` customers: nothing)
- Modify: `docs/operations/multi-node-shared-files.md` (status line: installer in 1c)
- Modify: `README.md` only in the server-installation section, one line pointing to the new doc for multi-node

- [ ] **Step 1:** write the doc; example addresses from RFC 5737 only.
- [ ] **Step 2: Verify no real hostnames or IPs:** `grep -nE "([0-9]{1,3}\.){3}[0-9]{1,3}" docs/operations/multi-node-install.md` shows only `192.0.2.x`/`198.51.100.x`/`203.0.113.x`.
- [ ] **Step 3: Commit** `docs(installer): multi-node install guide`.

### Task 10: Acceptance on three VMs (manual, not CI)

**Needs:** three Linux VMs with Docker, from the offline bundle, no internet on the VM network.

- [ ] **Step 1:** `./adsiem preflight` then `./adsiem install` with the `scale` example (1 data + 2 app). Expected: `status` shows all services healthy; dashboard answers on an app node.
- [ ] **Step 2:** send agent events during ingest; stop one app node (`docker compose stop` on it); no gap in the ES index for the time it was down once the agent buffer re-sends (`tests/evidence` scenarios).
- [ ] **Step 3:** archive chain verifies `ok` with workers on both app nodes (`/api/archive/verify`).
- [ ] **Step 4:** `./adsiem upgrade` with a new bundle while agents are sending: no failed ingest batch beyond the one in flight on the node being restarted.
- [ ] **Step 5:** record results in `docs/operations/multi-node-install.md` under "Acceptance log" (dates, bundle version, pass/fail per step; no hostnames).

Steps 1–5 are run by a person with the VMs; the plan's agent stops there and reports.
