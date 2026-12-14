# Multi-node install (installer 1c)

**Status.** Installer 1c: built and unit-tested; not yet run end to end. Acceptance on
three VMs is pending (Acceptance log below).

A step-by-step guide in Indonesian, from bare servers to the dashboard, is in
[install-guide.id.md](install-guide.id.md).

The `installer/adsiem` installer deploys ADSIEM over SSH from one controller machine. It
renders a compose file and `.env` per node, copies them to `/opt/adsiem` on each
node, and starts the services with Docker Compose through Ansible. Ansible runs
inside the installer image, so the controller needs only Docker, bash and an SSH
key that reaches the nodes.

**Customers on a single server are not affected.** Nothing changes for them.
`docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d` remains the
path for single, and the installer is optional there.

## Topologies

| Topology | Nodes | Roles | Status |
|----------|-------|-------|--------|
| `single` | exactly 1 | `data` and `app` on the same node | supported |
| `scale`  | 1 data node, 1 or more app nodes | `data` (Postgres, Redis, Elasticsearch, MinIO) and `app` (server-api, worker, dashboard, nginx, ...) | supported |
| `ha`     | n/a | n/a | not in this release; `init`, `validate` and `install` reject it |

A scale install has exactly one data node. A node may carry both roles
(`roles: [data, app]`). `add-node` only adds app nodes.

### No virtual IP (ruling R1)

There is no virtual IP in 1c. The dashboard and the agents use one app node's
address, or a DNS name that the operator points at one app node. If that node
dies, repoint the DNS name (or the agents) at another app node until phase 2. The
`vip` field is ignored.

#### Where agents point

In 1c agents and the dashboard use one address: an app node's address, or better a
DNS name (for example `adsiem.example.test`) that the operator points at an app
node. Any app node works: ingest goes through that node's nginx and server-api into
Redis and Postgres on the data node, and workers on every app node consume the same
queue.

If that app node goes down, agents keep events in their local buffer and resend
them later; the operator repoints the DNS record (or the agents) to another app
node. With a DNS name one record changes, not every agent.

Unverified option: one DNS name with one A record per app node (for example
`192.0.2.11` and `192.0.2.12`). Go clients usually try the next address when a
connection to the first fails, which could give connect-time failover without a
VIP. This is not yet verified for the ADSIEM agent, and it needs the nginx TLS
certificate to cover that name. To be checked in acceptance (Task 10).

## Inventory

`installer/adsiem init` writes `inventory.yml` and `vault/` in the current directory. A scale
example (all addresses are documentation addresses, RFC 5737):

```yaml
topology: scale
ssh_user: 'adsiem'
nodes:
  - name: 'data1'
    address: '192.0.2.10'
    roles: [data]
  - name: 'app1'
    address: '192.0.2.11'
    roles: [app]
  - name: 'app2'
    address: '192.0.2.12'
    roles: [app]
```

| Field | Meaning |
|-------|---------|
| `topology` | `single` or `scale` |
| `nodes[].name` | `[a-z0-9][a-z0-9-]*`, unique |
| `nodes[].address` | IP or hostname that the other nodes and the controller can reach |
| `nodes[].roles` | `data`, `app`; single requires both (default when omitted); scale requires at least one |
| `nodes[].ssh_port` | optional SSH port of that node, 1-65535; default 22 (or your `~/.ssh/config`) |
| `ssh_user` | `[a-z0-9][a-z0-9-]*`; `init` defaults it to `adsiem`; needs sudo on the nodes |
| `ssh_key` | optional path to a private key |
| `domain` | optional; parsed and validated but not used by `status` yet |
| `bundle_tag` | written by the installer when you install from a bundle; do not edit |
| `ports` | optional, scale only: `http` and `https`, the host ports nginx publishes on every app node (default 80 and 443, see below) |
| `archive.s3` | optional, scale only: archive to your own S3 instead of the bundled MinIO (see below) |
| `storage` | accepted but not used in this release |
| `vip` | ignored in this release |

### Non-standard ports (optional)

When a node's SSH listens on another port, or ports 80 and 443 on the app nodes are
already taken, set them in the inventory:

```yaml
nodes:
  - name: 'data1'
    address: '192.0.2.10'
    roles: [data]
    ssh_port: 2201
  - name: 'app1'
    address: '192.0.2.11'
    roles: [app]
    ssh_port: 2202
ports:
  http: 8080
  https: 8443
```

- `ssh_port` becomes that node's Ansible port; preflight also uses it for the
  node-to-node SSH reachability check. `add-node` takes `--ssh-port <port>`.
- `ports` changes only the host side of nginx on every app node (inside the
  container it still listens on 80 and 443), and preflight checks those ports
  instead of 80 and 443. With an `https` port other than 443, nginx starts from a
  copy of `nginx.prod.conf` whose HTTP to HTTPS redirect names that port. Agents and
  browsers then use `https://<app node or DNS name>:<https port>`; open that port in
  the node's firewall.
- The data ports (5432, 6379, 9200, 9000) are fixed in this release.

### Archive to your own S3 (optional)

By default a scale install runs MinIO on the data node and archives there. If you already
have an S3-compatible store (AWS S3, Ceph RGW, a NAS with S3, ...), add:

```yaml
archive:
  s3:
    endpoint: 'https://s3.example.test'   # https only
    bucket: 'adsiem-archive'              # must already exist
    region: 'us-east-1'                   # optional
    prefix: ''                            # optional
    ca_file: 'certs/s3-ca.pem'            # optional: PEM CA when the store uses a private CA
```

With `archive.s3` set the installer does not run MinIO or its key job, and port 9000 is
not checked. Put the access key in `vault/archive-s3.env` (mode 0600) before
`init-vault` or `install`:

```
ARCHIVE_S3_ACCESS_KEY=...
ARCHIVE_S3_SECRET_KEY=...
```

The store needs create-if-absent writes (`If-None-Match: *`): the archive uses them so two
writers cannot fork the chain. Build the bundle with `scripts/build-bundle.sh --external-s3`
to leave the MinIO images out. Without `ca_file` the apps trust the image's system CAs.

`ssh_user` and the key come from your own SSH setup: `~/.ssh` and `SSH_AUTH_SOCK` are
passed into the installer container.

## Commands

The script is `installer/adsiem` in the repo checkout (the bundle does not ship it).
It runs the installer image `adsiem-installer:<version>`, and takes the version from
`ADSIEM_VERSION` or from a `VERSION` file next to the script; with neither it stops.
Get the image before the first command, either from a bundle:

```bash
docker load -i <bundle-dir>/images/images.tar
```

Before you run `docker load`, check the tarball against the manifest:

```bash
sha256sum <bundle-dir>/images/images.tar
grep -A3 '"images/images.tar"' <bundle-dir>/manifest.json   # the "sha256" value must match
```

The manifest is unsigned: it catches corruption, not tampering, because anyone who
can change the bundle can change the manifest too. Take the bundle from a source you
trust.

or by building it from the repo root:

```bash
docker build -t adsiem-installer:<version> --build-arg ADSIEM_VERSION=<version> -f installer/Dockerfile .
```

The installer works in the current directory, so `inventory.yml` and `vault/` live
there, and any `--bundle` directory must be under it: only the current directory is
mounted into the installer container, so a bundle elsewhere is not visible to it. The
wrapper checks this for `add-node` only; for `install` and `upgrade` it is on you.

| Command | What it does |
|---------|--------------|
| `installer/adsiem init` | Asks for topology, SSH user and nodes, writes `inventory.yml`, and creates `vault/` (secrets, private CA, one TLS certificate per node). Refuses to overwrite an existing `inventory.yml`. |
| `installer/adsiem preflight` | Checks every node, see below. Makes no persistent changes. |
| `installer/adsiem install --bundle <dir>` | Scale only. Preflight, render, data node, app nodes, status, with the images loaded from the verified bundle. `install needs --bundle <dir>`: without it, it refuses. It also refuses `single`; a single server is not installed with the installer (see the top of this page). |
| `installer/adsiem status` | Per-service state and health on every node, and the dashboard address. |
| `installer/adsiem add-node <name> <address> [--ssh-port <port>] [--bundle <dir>]` | Adds one app node (scale only). Creates only the new node's certificate (the CA and secrets are never rewritten), records the node in `inventory.yml`, then installs on that node alone. If the install fails, the node stays recorded; finish with `installer/adsiem install --bundle <dir>`. |
| `installer/adsiem upgrade <bundle-dir> [--restart-data]` | Rolling upgrade from a verified bundle (scale only). See below. |

The installer image also has `validate` (inventory rules only), `render` and
`init-vault`; `installer/adsiem` calls them for you.

Set `ADSIEM_VERSION` or keep a `VERSION` file next to the script: it selects the
`adsiem-installer:<version>` image. Set `ADSIEM_ASK_BECOME=1` to be prompted for the
sudo password.

### Preflight checks

- OS family: Ubuntu, Debian, RedHat, CentOS, Rocky or AlmaLinux.
- At least 4 CPUs, 7500 MB RAM and 50 GB free on `/`.
- Docker installed, and Docker Compose 2.21 or later.
- `vm.max_map_count` at least 262144 on data nodes.
- Clock synchronised (NTP).
- App ports (`ports.http` and `ports.https`, default 80 and 443), and data ports 5432, 6379, 9200 and 9000, are free on the
  nodes that will use them. These checks are skipped on a re-run (project already
  deployed on the node).
- Every node can reach the SSH port of every other node. ICMP between nodes is a
  warning only.
- Port probes: each node starts temporary listeners (up to 40 s) on the ports it will
  use (data 5432, 6379, 9200, 9000; app `ports.http` and `ports.https`), and every
  other node probes them.

### Upgrade

- The bundle is verified first, before anything is touched.
- App nodes are upgraded one at a time. The next node starts only when every service
  on the current one is running and healthy.
- Migrations run once, from server-api startup: on the first app node, server-api is
  recreated alone and must be healthy (it holds a Postgres advisory lock while it
  migrates) before the other services or nodes move.
- The data node only loads the new images. Postgres, Redis, Elasticsearch and MinIO are
  not restarted unless you pass `--restart-data`; with it, and if any data
  image changed (one flag covers all of them), all four stores are recreated, one at a
  time, waiting for health.
- Known limit: upgrade does not redeploy the data node's config or its rendered
  compose file. It only loads images there.

## Offline bundle

Build on a machine with internet and Docker:

```bash
scripts/build-bundle.sh --version <tag> --out dist
```

The version comes from `--version` or the top-level `VERSION` file; the script
refuses to run with neither. The bundle holds:

- `images/images.tar`: every image the compose files name (pulled), the build-only
  services (built and tagged `adsiem-<service>:<version>`), and the installer image;
- `compose/`, `rules/`, `decoders/` and the other bind-mount sources from the repo
  (`mmdb`, `nginx/certs`, `nginx/acme` are shipped empty, never copied);
- `manifest.json`: the sha256 and size of every file.

The manifest is checked before any image is loaded: every listed file must match its
hash and size, and a file that is not listed makes the bundle invalid. A failed check
stops the command. Installing from a bundle records `bundle_tag` in `inventory.yml`;
from then on `add-node` requires `--bundle`, so every node runs the same build.

## Security between nodes

- The installer creates a private CA and one certificate per node (CN is the
  node name; SAN is the node name and the node address, as an IP SAN, or a DNS name if
  the address is a name). Elasticsearch, Postgres, Redis and MinIO on the data node are configured for
  TLS and authentication, and the app nodes get the CA certificate and verify it (for
  example Postgres uses `sslmode=verify-full`). Passwords are per store and per client.
- Secrets are generated once and never rotated by the installer. They live in `vault/`
  next to `inventory.yml`: `vault/secrets.env`, `vault/ca/ca.key`, `vault/ca/ca.crt`
  and `vault/nodes/<name>/tls.{crt,key}`. They are never in the repo. Keep `vault/`
  private and back it up; losing the CA key means reissuing every node certificate.
- The CA and node keys are ECDSA P-256 (Windows browsers and the JDK reject Ed25519).
  To reissue, move the files out of `vault/` (one node's `nodes/<name>/`, or `ca/` together
  with every `nodes/*/`) and run `install` again. When `install` copies a changed
  certificate or CA, it restarts the services that read it (the data stores, server-api and
  the app services), because `docker compose up -d` leaves a running container on the old
  file. Expect a short outage while they restart.
- Rendered output (compose and `.env` per node) holds secrets; it is written to a
  scratch directory on the controller and cleared at the start of each run.
- Redis has a password only, with no TLS (`rediss` is not wired): app-to-Redis traffic
  is not encrypted. Keep the data network private.
- Agents reach the dashboard and ingest endpoints over HTTPS on an app node, as in single.

## Known limits

- No HA: the `ha` topology is rejected.
- No VIP (R1, above).
- Elasticsearch, Postgres, Redis and MinIO TLS and authentication are wired in the
  compose files and playbooks but have never been run on a real cluster.
- `backup-upload` does not run on scale app nodes (its profile is `s3-backup`), so no
  backup dumps reach MinIO on scale.
- The MinIO service account the app uses inherits the root policy (no narrower policy).
- The Elasticsearch client role covers the index pattern `*`.
- Migrations run from server-api startup (first app node during upgrade); there is no
  separate migration step.
- Upgrade does not redeploy data-node config or the rendered compose (see Upgrade).
- The installer must run from a checkout or bundle directory under the current working
  directory; `--bundle` outside it is rejected.
- Rules and decoders are a seed set; see
  [multi-node-shared-files.md](multi-node-shared-files.md).

## Acceptance log

To be filled in by a person with three Linux VMs (one data, two app) installed from
the offline bundle with no internet on the VM network. Record the bundle version and
pass or fail per step; no hostnames.

| Step | Check | Result |
|------|-------|--------|
| 1 | `installer/adsiem preflight`, then `installer/adsiem install` with the scale example (1 data, 2 app). `status` shows all services healthy; the dashboard answers on an app node. | pending |
| 2 | Send agent events during ingest; stop one app node. No gap in the Elasticsearch index for the time it was down, once the agent buffer re-sends (`tests/evidence` scenarios). | pending |
| 3 | The archive chain verifies `ok` with workers on both app nodes (`/api/archive/verify`). | pending |
| 4 | `installer/adsiem upgrade` with a new bundle while agents are sending: no failed ingest batch beyond the one in flight on the node being restarted. | pending |
| 5 | Agent failover with multi-A DNS name: stop one app node, agent reconnects to another | pending |
| 6 | Results recorded here: bundle version, pass or fail per step. | pending |
