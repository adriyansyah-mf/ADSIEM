# Multi-node install (installer 1c)

**Status.** Installer 1c: built and unit-tested; not yet run end to end. Acceptance on
three VMs is pending (Acceptance log below).

The `./adsiem` installer deploys ADSIEM over SSH from one controller machine. It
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
`vip` field is ignored with a warning.

## Inventory

`./adsiem init` writes `inventory.yml` and `vault/` in the current directory. A scale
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
| `ssh_user` | `[a-z0-9][a-z0-9-]*`; `init` defaults it to `adsiem`; needs sudo on the nodes |
| `ssh_key` | optional path to a private key |
| `domain` | optional; the status command prints `https://<domain>` instead of the first app node |
| `bundle_tag` | written by the installer when you install from a bundle; do not edit |
| `storage` | optional mapping |
| `vip` | ignored in this release |

`ssh_user` and the key come from your own SSH setup: `~/.ssh` and `SSH_AUTH_SOCK` are
passed into the installer container.

## Commands

Run all of them from the checkout (or the unpacked bundle directory) that holds the
`adsiem` script. The installer works in the current directory, so `inventory.yml`,
`vault/` and any `--bundle` directory must be under it.

| Command | What it does |
|---------|--------------|
| `./adsiem init` | Asks for topology, SSH user and nodes, writes `inventory.yml`, and creates `vault/` (secrets, private CA, one TLS certificate per node). Refuses to overwrite an existing `inventory.yml`. |
| `./adsiem preflight` | Checks every node: supported OS, Docker, free app ports (443, 80) and data ports (5432, 6379, 9200, 9000), SSH reachability between nodes, and that the data ports are reachable from the app nodes. Changes nothing. |
| `./adsiem install [--bundle <dir>]` | Preflight, render, data node, app nodes, status. With `--bundle` the images are loaded from the verified bundle instead of pulled. |
| `./adsiem status` | Per-service state and health on every node, and the dashboard address. |
| `./adsiem add-node <name> <address> [--bundle <dir>]` | Adds one app node (scale only). Creates only the new node's certificate (the CA and secrets are never rewritten), records the node in `inventory.yml`, then installs on that node alone. If the install fails, the node stays recorded; finish with `./adsiem install`. |
| `./adsiem upgrade <bundle-dir> [--restart-data]` | Rolling upgrade from a verified bundle (scale only). See below. |

The installer image also has `validate` (inventory rules only), `render` and
`init-vault`; `./adsiem` calls them for you.

Set `ADSIEM_VERSION` or keep a `VERSION` file next to the script: it selects the
`adsiem-installer:<version>` image. Set `ADSIEM_ASK_BECOME=1` to be prompted for the
sudo password.

### Upgrade

- The bundle is verified first, before anything is touched.
- App nodes are upgraded one at a time. The next node starts only when every service
  on the current one is running and healthy.
- Migrations run once, from server-api startup: on the first app node, server-api is
  recreated alone and must be healthy (it holds a Postgres advisory lock while it
  migrates) before the other services or nodes move.
- The data node only loads the new images. Postgres, Redis, Elasticsearch and MinIO are
  not restarted unless you pass `--restart-data`; with it, a store whose image changed
  is recreated, one at a time, waiting for health.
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

- The installer creates a private CA and one certificate per node, named by the node
  address. Elasticsearch, Postgres, Redis and MinIO on the data node are configured for
  TLS and authentication, and the app nodes get the CA certificate and verify it (for
  example Postgres uses `sslmode=verify-full`). Passwords are per store and per client.
- Secrets are generated once and never rotated by the installer. They live in `vault/`
  next to `inventory.yml`: `vault/secrets.env`, `vault/ca/ca.key`, `vault/ca/ca.crt`
  and `vault/nodes/<name>/tls.{crt,key}`. They are never in the repo. Keep `vault/`
  private and back it up; losing the CA key means reissuing every node certificate.
- Rendered output (compose and `.env` per node) holds secrets; it is written to a
  scratch directory on the controller and cleared at the start of each run.
- Agents reach the dashboard and ingest endpoints over HTTPS on an app node, as in single.

## Known limits

- No HA: the `ha` topology is rejected.
- No VIP (R1, above).
- Elasticsearch, Postgres, Redis and MinIO TLS and authentication are wired in the
  compose files and playbooks but have never been run on a real cluster.
- App code does not yet use the ES CA or credentials. This is an open blocker: until it
  is fixed, a scale install with Elasticsearch authentication on will not have the app
  talking to Elasticsearch correctly.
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
| 1 | `./adsiem preflight`, then `./adsiem install` with the scale example (1 data, 2 app). `status` shows all services healthy; the dashboard answers on an app node. | pending |
| 2 | Send agent events during ingest; stop one app node. No gap in the Elasticsearch index for the time it was down, once the agent buffer re-sends (`tests/evidence` scenarios). | pending |
| 3 | The archive chain verifies `ok` with workers on both app nodes (`/api/archive/verify`). | pending |
| 4 | `./adsiem upgrade` with a new bundle while agents are sending: no failed ingest batch beyond the one in flight on the node being restarted. | pending |
| 5 | Results recorded here: bundle version, pass or fail per step. | pending |
