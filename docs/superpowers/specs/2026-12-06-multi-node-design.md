# Single-node or multi-node ADSIEM, with an installer

Status: draft for review, 2026-12-06.

## Why

ADSIEM is going to be sold on-prem to organisations with hundreds of endpoints and a 90-day
retention requirement. Today it runs as one Docker Compose project on one host. Two kinds of
buyer need more than that:

- **Capacity.** Log volume outgrows one server. More API, worker and ingest processes are
  needed than one host can carry.
- **Availability (HA).** Auditors at banks and government bodies ask that the SIEM keeps
  running when any one server dies.

The owner wants both, and wants the customer to choose at install time between **single node**
(what runs today) and **multi node**. A single-node customer must not pay for multi-node
complexity. Whatever the topology, the customer sees **one dashboard at one address**.

## Goals

- One codebase and one release for every topology. The topology is an install-time choice.
- An installer that takes a short inventory file (nodes, their roles, a virtual IP) and brings
  up single node, "1 data + N app" or the 3-node HA cluster, from the first node, over SSH.
- The same installer adds a node, upgrades the cluster one node at a time, and reports status.
- One URL for the dashboard and one address for agents, syslog and NetFlow, on a virtual IP
  (VIP) that moves to a live node when the node holding it dies.
- 3-node HA: losing any one node keeps the dashboard, the API and ingest running.
  Target: service back within 60 s, Postgres loses at most the last few seconds of writes
  (asynchronous replication), no log loss beyond what agents re-send from their buffer.
- Background jobs that must run once (archive, reports, feeds, ...) run exactly once across
  the whole cluster, not once per worker.
- The daily log archive keeps its sha256 chain intact when workers sit on different hosts.

## Non-goals

- Kubernetes, Helm or Docker Swarm. Each node runs Docker Compose, as today.
- Multi-tenancy (several customers in one installation).
- Geo-distributed clusters or clusters across a WAN. Nodes share one low-latency LAN.
- Two-node HA. Two nodes cannot hold a quorum; the supported HA size is 3 (or more).
- Automatic scale-out. Adding a node is an operator running the installer.
- Changing retention (`retention_archive_days`, `retention_alerts_days`): untouched.

## Anti-goals (would make this a failure even if it works)

- A single-node install that now needs MinIO, etcd, Sentinel or any other new moving part.
- A failover that needs a person to run a command at 3 a.m.
- An archive whose chain can be broken by two writers, or that can be silently overwritten.
- Data stores listening unauthenticated on the customer network (ES runs today with
  `xpack.security.enabled: "false"`; that is only acceptable on one host's private bridge).

## Approaches considered

1. **Docker Compose per role + installer (Ansible, run from a container). Chosen.**
   Single node stays the compose project that runs today. Multi node splits services by role.
   HA data stores are assembled from well-known parts (Patroni + etcd, ES cluster, Redis
   Sentinel, MinIO distributed, keepalived). Closest to production as it runs now; customer
   ops teams already know Docker. Cost: we assemble and test failover ourselves.
2. **Kubernetes (k3s/RKE2) + Helm + operators** (CloudNativePG, ECK, Redis, MinIO). Operators
   handle failover and rolling updates. Rejected: many on-prem customers have no Kubernetes
   skills, single node would need k3s too (or two install paths), and on-site debugging is
   harder.
3. **Docker Swarm.** Lighter than Kubernetes, gives an overlay network. Rejected: stateful HA
   still has to be assembled by hand as in 1, and the ecosystem is fading.

The owner picked 1 and asked for the installer to be part of the work.

## Topologies

| Topology | Nodes | What runs where | Survives losing |
|---|---|---|---|
| `single` | 1 | everything, as today | nothing (as today) |
| `scale` | 1 data + N app | data: Postgres, Redis, ES, MinIO. app: nginx, dashboard, server-api, worker, syslog, netflow | any app node |
| `ha` | 3 | every node runs every role (hyperconverged) | any one node |
| `ha` + app | 3 + N | 3 HA data nodes, extra app nodes | any one data node, any app node |

`scale` is phase 1 (capacity). `ha` is phase 2. The `scale` topology is a stepping stone and
stays supported: the installer can later convert `scale` to `ha` by adding two data nodes.

### 3-node HA layout

```
              VIP (keepalived, VRRP)  ← dashboard URL, agents, syslog 514, NetFlow 2055/4739
                     │  held by one node at a time, moves on failure
   ┌─────────────────┼─────────────────┐
 node1             node2             node3
 nginx             nginx             nginx           → upstreams: server-api + dashboard on all 3
 dashboard         dashboard         dashboard
 server-api        server-api        server-api
 worker            worker            worker          → one consumer group across all nodes
 syslog/netflow    syslog/netflow    syslog/netflow  (only the VIP holder receives)
 ES (master+data)  ES (master+data)  ES (master+data)  1 replica per index
 Postgres+Patroni  Postgres+Patroni  Postgres+Patroni  1 primary, 2 streaming replicas
 etcd              etcd              etcd              quorum for Patroni
 Redis+Sentinel    Redis+Sentinel    Redis+Sentinel    1 master, 2 replicas
 MinIO             MinIO             MinIO             distributed, erasure coded
```

"Dashboard in one place": the customer opens one URL (the VIP, or a DNS name on it). nginx on
whichever node holds the VIP serves the dashboard and balances `/api` across server-api on all
nodes. If that node dies, keepalived moves the VIP within seconds and the next node answers.

## Changes inside ADSIEM (needed for any multi-node topology)

### 1. Run-once background jobs (phase 0, also fixes single node)

`worker/worker/main.py` supervises ~35 loops in every worker replica. Only some take a lock
(agent_monitor, behavior, graph checkpoint, knowledge, lateral, malware_feed, sigma_engine,
tor_feed, ueba scorer, vuln_intel, vuln_scan, webblock_feeds). Production already runs 2
worker replicas, so every loop without a lock already runs twice today.

Each loop is classified as one of:

- **shard-safe:** work is split by the Redis consumer group or by row claims
  (`SELECT ... FOR UPDATE SKIP LOCKED`); runs in every replica.
- **idempotent:** running twice gives the same result and costs little; runs everywhere.
- **singleton:** must run once in the cluster. Takes a cluster-wide lease.

One helper replaces the ad-hoc locks: `singleton(name)`, a Postgres advisory lock held on a
dedicated connection for the life of the loop (lost connection = lost lock = the loop stops
and another replica takes over). Redis `SET NX` locks are not used for singletons, because a
Sentinel failover can lose a lock key and let two holders run.

The audit output is a table in the plan (loop, class, reason). Candidates to check first:
maintenance (archive, purges), report, hunt_scheduler, retro_hunt, evidence_retention,
es_index_tuning, audit_checkpoint, stream_maintenance, rag_index, ti_lookup, soar,
webhook_retry. A loop that sends something outward (reports, webhooks, SOAR actions) is a
singleton unless it already claims rows.

### 2. Archive storage backend

The archive is written by `worker/worker/maintenance.py` (chain, run, lock) into
`${BACKUP_DIR}/archive` and read by `server-api/app/services/log_archive.py` from a `:ro`
mount. Its lock (`worker/worker/archive/lock.py`) is an asyncio lock plus `flock` on the
local disk; on a second host it protects nothing.

- A storage interface with two backends: `local` (today's directory layout, unchanged) and
  `s3` (any S3 API; MinIO in the bundle, or the customer's own S3-compatible store).
  Same object keys as today's paths: `YYYY/Mon/<chain>-DD[.P].ndjson.gz` and `.sum`.
- `single` uses `local` by default, so nothing changes for single-node customers.
  `scale` and `ha` use `s3`.
- Writer exclusion moves from `flock` to `singleton("archive:<chain>")` (above). The chain
  writer also refuses to write `seq` N if an object for `seq` N already exists (conditional
  put / existence check), so a second writer that slips through cannot fork the chain.
- server-api lists, verifies and downloads through the same interface. Downloads stream from
  the backend instead of `FileResponse` on a path.
- Optional (setting, off by default): MinIO object lock (WORM, retention = archive retention)
  so even an admin cannot alter an archived day. Worth offering to regulated buyers.

### 3. Shared files

| Today | Multi node |
|---|---|
| `./rules`, `./decoders` (bind `:ro`) | shipped in the release bundle; the installer puts the same version on every node. Rules created in the UI live in Postgres (verify during planning; anything written to disk must move to Postgres or object storage). |
| `./mmdb` (geoip-init writes it) | each node runs geoip-init itself; files are identical downloads. |
| `agent_packages` volume (package-builder writes, server-api reads) | each app node builds its own at start from the same image. If builds are not byte-identical (signatures, timestamps), packages move to object storage instead. |
| `${BACKUP_DIR}/elasticsearch` snapshot repo (`fs`) | ES `s3` repository on MinIO; an `fs` repo needs a mount shared by all ES nodes. |
| `${BACKUP_DIR}` pg_dump (backup service) | runs on one node against the Postgres primary, writes to object storage (`s3`) or local dir (`single`). |

### 4. Connecting to data stores that move

- **Postgres:** a host list, `DATABASE_HOSTS` (`h1:5432,h2:5432`), is turned into asyncpg
  `connect_args` with `target_session_attrs=read-write`, so clients find the Patroni primary
  themselves. SQLAlchemy 2.x cannot parse a host list in `DATABASE_URL` (checked: `ValueError`),
  so the URL stays single-host and `DATABASE_HOSTS` is read in code. Unset means today's behaviour.
  No HAProxy in front of Postgres.
- **Elasticsearch:** a list of hosts; the client spreads requests and skips dead nodes.
- **Redis:** a Sentinel-aware client (redis-py `Sentinel`) when `REDIS_SENTINELS` is set,
  `REDIS_URL` otherwise. Known trade-off: Redis replication is asynchronous, so a failover can
  lose stream entries written in the last instant. Agents re-send from their local buffer
  (`agent/internal/buffer`) when a send is not acknowledged; syslog/NetFlow (UDP) may lose
  packets during the failover window, as they would on any UDP collector.
- Every app process must survive its data store failing over: reconnect, re-create consumer
  group if missing, retry. Today `pool_pre_ping=True` covers Postgres reconnects.

### 5. Security between nodes

- ES: security on, TLS on transport and HTTP, a service account per client.
- Postgres: replication and client connections over TLS, password auth.
- Redis and Sentinel: `requirepass`/ACL, TLS.
- MinIO: TLS, per-service access keys.
- The installer generates a private CA and per-node certificates, and every secret, into the
  inventory's vault on the first node. Nothing is stored in the repo.
- `single` may keep today's plain internal bridge network.

### 6. Updates

watchtower (with the docker socket) auto-updates containers on one host. In multi node it is
disabled: an uncoordinated restart of all nodes at once is an outage. Upgrades go through the
installer, one node at a time, with a health check between nodes.

## The installer

### Form

- A single entrypoint, `./adsiem` (bash), in a release bundle. It runs Ansible from a
  container image shipped in the bundle, so the customer installs nothing but Docker on the
  first node. All other nodes are reached over SSH (key or password, sudo).
- Offline (air-gapped) installs: the bundle can carry every image as a tarball and the
  installer loads them on each node instead of pulling. Many on-prem buyers have no internet
  on the SIEM network. Phase 1 supports it.

### Inventory

```yaml
topology: ha            # single | scale | ha
vip: <virtual IP>       # not used for single
domain: siem.example.local   # optional, for the TLS certificate
nodes:
  - name: node1
    address: <IP>
    roles: [data, app]  # derived from topology when omitted
  - name: node2
    address: <IP>
  - name: node3
    address: <IP>
storage:
  archive: s3           # local | s3 (default: local for single, s3 otherwise)
  s3: bundled           # bundled (MinIO) | external (endpoint + keys below)
```

`./adsiem init` writes this file interactively; `./adsiem install` applies it.

### Commands

| Command | Does |
|---|---|
| `init` | asks topology, nodes, VIP; writes the inventory |
| `preflight` | checks every node: OS, Docker, CPU/RAM/disk minimums, time sync (NTP), ports, `vm.max_map_count`, reachability between nodes, VIP free |
| `install` | generates secrets and certificates, renders compose + `.env` per node, starts data stores in order (etcd → Postgres/Patroni → Redis/Sentinel → ES → MinIO), then app services, then keepalived; runs migrations once; prints the dashboard URL and the first admin login |
| `status` | per node and per service health, who is Postgres primary, Redis master, VIP holder, ES cluster health |
| `add-node` | adds an app node (any topology but `single`) or converts `scale` to `ha` |
| `upgrade <bundle>` | rolling: one node at a time, waits for green health before the next; migrations run once before the first app restart |
| `backup` / `restore` | wraps the existing backup and adds the object-store data |

Single node uses the same installer (`topology: single`) and produces the compose project that
runs today. Existing installations keep working without the installer; migrating an existing
single node into `ha` is a documented procedure (phase 2), not an automatic command.

## Phases

0. **Run-once audit** (section 1). Ships alone; also fixes duplicate work on today's single
   node with 2 worker replicas.
1. **Capacity:** archive storage backend (2), shared files (3), multi-host/Sentinel-ready
   clients (4), the installer with `single` and `scale`, offline bundle, watchtower off in
   multi node.
2. **HA:** Patroni + etcd, ES 3-node with security/TLS, Redis Sentinel, MinIO distributed,
   keepalived VIP, installer `ha` and `add-node`, rolling upgrade, failover test suite.

## How we know it works

- Phase 0: two workers side by side; each singleton loop runs once (log/metric per run).
- Phase 1: `scale` on 3 VMs (1 data + 2 app); kill an app node during ingest; no gap in ES,
  archive chain verifies `ok` with workers on both app nodes.
- Phase 2: a scripted failover test on 3 VMs: under steady agent load, power off each node in
  turn (including the Postgres primary, the Redis master and the VIP holder). Each time the
  dashboard answers again within 60 s, ingest resumes, no alert is generated twice, the
  archive chain still verifies, and the node rejoins on boot without a manual step.
- Installer: `install` on fresh VMs from an offline bundle, `upgrade` with traffic flowing.

## Left to the builder

- Exact Patroni, etcd, Sentinel, keepalived and MinIO configuration (MinIO erasure-set sizing
  on 3 nodes: check MinIO's minimum drive count; plan on 2 drives per node if needed).
- Ansible role layout and how compose files per role are generated (one base file plus role
  overlays is the expected shape).
- Hardware minimums per topology, measured during phase 1 load tests and published in the
  installer's preflight.
- The classification of each worker loop, recorded in the phase 0 plan.
