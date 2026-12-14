# Native install (no Docker)

ADSIEM can run without Docker: every service is a systemd unit on the host, installed
from the distro and vendor package repositories or built from this checkout. Docker
stays the default; nothing about a Docker install changes. Langkah demi langkah dalam
Bahasa Indonesia: [install-guide.id.md, Bagian C](install-guide.id.md#bagian-c-native-tanpa-docker).

Design notes: [2026-12-14-native-runtime-design.md](../superpowers/specs/2026-12-14-native-runtime-design.md).

## Supported hosts

- Debian 12, Ubuntu 22.04 / 24.04, RHEL / Rocky / AlmaLinux 8 and 9
- x86_64, systemd, outbound HTTPS to the package repositories (no offline bundle for native)
- Same sizing as Docker: 4 vCPU / 8 GB RAM / 50 GB disk minimum for a single node

## What runs where

| Docker service | Native |
|---|---|
| postgres | PGDG PostgreSQL 16 + pgvector (`postgresql` / `postgresql-16` unit) |
| redis | Redis 7 (packages.redis.io on Debian/Ubuntu; `redis:7` module or AppStream on EL), AOF + `noeviction` |
| elasticsearch | Elastic's 8.15.3 package, version held |
| server-api | `adsiem-server-api` (uvicorn, `API_WORKERS` processes, 127.0.0.1:8000) |
| worker ×2 | `adsiem-worker@1`, `adsiem-worker@2` (health on 18001, 18002) |
| syslog-receiver | `adsiem-syslog` (`SYSLOG_PORT`, default 514 UDP/TCP) |
| netflow-collector | `adsiem-netflow` (2055/udp, 4739/udp) |
| dashboard | built once, served as static files by the host nginx |
| nginx | distro nginx, config generated from `nginx/adsiem-https.conf` |
| backup | `adsiem-backup` (`scripts/backup.sh`, dumps in `/var/lib/adsiem/backups/postgres`) |
| geoip-init | `adsiem-geoip.service` + weekly `adsiem-geoip.timer` |
| package-builder | run at install time (release packages first, local Go build as fallback) |
| 9router | opt-in `--with-9router`: npm package, `adsiem-9router` on 127.0.0.1:20128 |
| searxng | not installed; web-search enrichment is off |
| watchtower | none: re-run the installer to update |
| minio, es-users, minio-keys (scale) | MinIO binary as `adsiem-minio`; accounts created by the installer |

Every unit is part of `adsiem.target`: `systemctl restart adsiem.target` restarts the
platform (not the data stores, which keep their own units).

## Single node

On the server, from a checkout of this repository:

```bash
sudo installer/native/install.sh --server-name 192.0.2.10   # IP or name agents use
# optional: --with-9router  --workers 3  --api-workers 4  --skip-agent-packages
```

or through the installer front end:

```bash
installer/adsiem init      # Topology: single ... Runtime: native
installer/adsiem install   # runs install.sh with sudo
```

The first run takes 10-20 minutes (packages, Python and Node builds, the agent
packages). It generates `/etc/adsiem/adsiem.env` with fresh secrets and a self-signed
certificate (subjectAltName for the host name, its IP and `--server-name`, CA:TRUE, so
agents can import it). Then open `https://<server>`: `admin` / `admin123`, change the
password at once.

To use a real certificate, replace `/etc/nginx/adsiem/cert.pem` and `key.pem` (and
`/etc/adsiem/tls/tls.crt`/`tls.key`, which a re-run copies there) and
`systemctl reload nginx`.

## Scale (one data node, several app nodes)

Same inventory and vault as the Docker installer ([multi-node-install.md](multi-node-install.md)),
plus `runtime: native`:

```yaml
topology: scale
runtime: native
ssh_user: adsiem
nodes:
  - {name: db1,  address: 192.0.2.10, roles: [data]}
  - {name: app1, address: 192.0.2.11, roles: [app]}
  - {name: app2, address: 192.0.2.12, roles: [app]}
```

```bash
installer/adsiem init        # or write inventory.yml by hand; install creates any missing vault files
installer/adsiem preflight   # no Docker checks; systemd + x86_64 instead
installer/adsiem install     # no --bundle
installer/adsiem status
installer/adsiem add-node app3 192.0.2.13
```

The controller needs `python3` with `venv`; `./adsiem` creates `installer/.venv` with
the installer CLI and ansible-core on first use (set `ADSIEM_PYTHON` to use another
interpreter). Docker is not needed on the controller either.

`install` renders `adsiem.env` (+ `server-api.env`, `worker.env`) per node with
`${NAME}` placeholders, fills them from the vault on the way to the node, copies the
node's certificate and runs `installer/native/install.sh --roles <roles>` there: the
data node first, then the first app node alone (it applies the schema migrations), then
the other app nodes one at a time. Everything between nodes uses TLS with the vault's
private CA, as with Docker: Postgres `hostssl` + SCRAM, Redis password, Elasticsearch
HTTPS with one account per client, MinIO HTTPS.

## Upgrade

Update the checkout (`git pull`, or unpack the new release), then:

- single: `sudo installer/native/install.sh` (or `installer/adsiem upgrade`)
- scale: `installer/adsiem upgrade`

The installer is idempotent: it keeps secrets, certificates and data, reinstalls the
Python environments, rebuilds the dashboard and restarts the ADSIEM units. Elasticsearch
stays on the pinned version until the installer's `ES_VERSION` changes.

## Files

| Path | What |
|---|---|
| `/etc/adsiem/adsiem.env` | environment of every unit (0640 root:adsiem); secrets |
| `/etc/adsiem/{server-api,worker}.env` | scale: each client's Elasticsearch account |
| `/etc/adsiem/tls/` | CA and this node's certificate |
| `/opt/adsiem/app` | the installed source |
| `/opt/adsiem/{venv,python,node,go,bin,dashboard,fastembed}` | runtimes and builds |
| `/var/lib/adsiem/backups/{postgres,elasticsearch,archive}` | dumps, ES snapshots, log archive |
| `/var/lib/adsiem/{packages,mmdb}` | agent packages served to Deploy agent, GeoIP |
| `/etc/nginx/nginx.conf` | written by the installer (the distro original is `nginx.conf.orig`) |

## Operations

```bash
systemctl list-units 'adsiem*' 'postgresql*' 'redis*' 'elasticsearch*' nginx.service
journalctl -u adsiem-server-api -u 'adsiem-worker@*' -f
systemctl restart adsiem.target              # after editing /etc/adsiem/adsiem.env
sudo -u postgres psql soc_platform           # database shell
```

The dashboard's worker restart button works as under Docker: the worker exits and
systemd (`Restart=always`) starts it again.

Backups and restore follow [backup-restore.md](backup-restore.md) with
`/var/lib/adsiem/backups` in place of `./backups`, and `pg_restore -h 127.0.0.1 -U soc`
in place of `docker compose exec postgres`.

## Moving from Docker to native

There is no in-place migration. Take a dump (`docker compose exec backup sh
/usr/local/bin/backup.sh --once`), stop the compose project, run the native installer,
then restore the dump into the new database before agents reconnect.

## Limits

- No offline bundle: the hosts need the PGDG, Elastic, Redis, nodejs.org, go.dev and
  GitHub (uv, agent release) URLs.
- SearXNG is not installed. 9router only with `--with-9router`.
- x86_64 only (as the agent packages).
- SELinux (EL): the installer sets `httpd_can_network_connect` and labels the dashboard
  and certificates for nginx; other custom policies are up to you.
