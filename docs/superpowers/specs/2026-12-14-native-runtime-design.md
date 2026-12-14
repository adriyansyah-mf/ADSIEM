# Native runtime (no Docker) — design

Date: 2026-12-14. Status: approved scope (OS: Debian/Ubuntu + RHEL/Rocky/Alma;
topology: single + scale; 9router via npm, SearXNG optional/off).

## Goal

Run the whole platform without Docker: every service is a systemd unit on the
host, installed from vendor/distro packages or built from this repo. The
`./adsiem` installer offers the choice (`runtime: docker | native`), Docker stays
the default and nothing about a Docker install changes.

## What replaces each container

| Container | Native |
|---|---|
| postgres (pgvector:pg16) | PGDG `postgresql-16` + pgvector (apt `postgresql-16-pgvector`, dnf `pgvector_16`) |
| redis:7 | Debian/Ubuntu: packages.redis.io; EL: `dnf module redis:7`, else AppStream redis. AOF + noeviction like `redis/start.sh` |
| elasticsearch 8.15.3 | Elastic apt/yum repo, version pinned |
| server-api | uv-managed Python 3.12 venv, `uvicorn --workers N` on 127.0.0.1:8000 |
| worker ×N | `adsiem-worker@<i>` template units (distinct consumer name + health port) |
| syslog-receiver, netflow-collector | units from the worker venv, `CAP_NET_BIND_SERVICE` for port 514 |
| dashboard | `npm ci && npm run build` once; static files served by the host nginx |
| nginx | distro nginx; config generated from `nginx/adsiem-https.conf` and `dashboard/nginx-spa.conf` (no drift) |
| 9router (opt-in) | `npm install -g 9router` into /opt/adsiem/node, `adsiem-9router.service` |
| searxng | off; the worker degrades as it does today when SearXNG is unreachable |
| watchtower | none (no images); 9router updated by re-running the installer |
| backup | `adsiem-backup.service` running `scripts/backup.sh` (paths now configurable) |
| geoip-init | `adsiem-geoip.service` + monthly timer running `scripts/update-geoip.sh` |
| package-builder | `agent/packaging/build-packages.sh` + `publish-packages.sh` at install time (release first, local Go build as fallback) |
| minio, minio-keys, es-users (scale) | MinIO server binary + mc, same one-shot logic as shell steps |

Language toolchains (Python 3.12 via uv, Node 22, Go) come from their official
static builds under /opt/adsiem, so the same steps work on every supported distro.

## Host layout

- `/opt/adsiem/app` source of the installed version; `/opt/adsiem/venv/{server-api,worker}`
- `/opt/adsiem/{python,node,go,bin,fastembed,dashboard}`
- `/var/lib/adsiem/{packages,mmdb,backups,archive}`
- `/etc/adsiem/adsiem.env` (0640 root:adsiem) — the same variables compose sets
- `/etc/adsiem/tls/` — nginx cert (single: generated self-signed, SAN + CA:TRUE; scale: vault node cert)
- services run as the unprivileged `adsiem` user

## Installer

- `installer/native/install.sh --roles data,app|data|app [--env FILE] [--tls-dir DIR] [--with-9router]`:
  idempotent, re-running it is the upgrade. Without `--env` (single) it generates
  secrets on first run and keeps them.
- Inventory gets `runtime: docker | native` (default docker).
  - single + native: `./adsiem install` runs `install.sh --roles data,app` locally (sudo).
  - scale + native: Ansible `site-native.yml`: preflight (no Docker checks), render
    `adsiem.env` per node (`render_native.py`), copy source + env + certs, run
    `install.sh` with the node's roles, data node first, then the first app node
    (migrations), then the rest. `upgrade` re-runs it.
- Native mode does not need Docker on the controller: `./adsiem` runs the
  installer CLI from a local venv (`installer/.venv`) instead of the installer image.
- Offline bundles stay Docker-only in this release (native needs package repos).

## Code changes outside the installer

- `WORKER_INSTANCE` suffixes the Redis consumer name and heartbeat name, and
  `WORKER_HEALTH_PORT` moves the health server, so several workers share a host.
- `scripts/backup.sh`: `BACKUP_ROOT` (default `/backups`) and `ES_SNAPSHOT_OWNER`
  (default `1000:0`).
