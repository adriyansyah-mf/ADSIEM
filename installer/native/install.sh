#!/usr/bin/env bash
# ADSIEM native install (no Docker): every service as a systemd unit on this host.
#
#   sudo installer/native/install.sh                       # single node: data + app
#   sudo installer/native/install.sh --roles data --env node.env --tls-dir certs/   # scale data node
#   sudo installer/native/install.sh --roles app  --env node.env --tls-dir certs/   # scale app node
#
# Idempotent: running it again with a newer checkout is the upgrade. Secrets and
# data are never regenerated. Supported: Debian 12, Ubuntu 22.04/24.04,
# RHEL/Rocky/Alma 8 and 9, x86_64. Design: docs/superpowers/specs/2026-12-14-native-runtime-design.md
#
# Options:
#   --roles data,app|data|app   what this host runs (default data,app = single node)
#   --env FILE        environment for the services (scale: rendered by ./adsiem). Without
#                     it a single node keeps /etc/adsiem/adsiem.env, created on first run.
#   --tls-dir DIR     ca.crt, tls.crt, tls.key for this node (scale). Single: a self-signed
#                     certificate is generated on first run.
#   --server-name N   name/IP for the self-signed certificate (default: hostname + primary IP)
#   --with-9router    also install 9router (LLM router) from npm
#   --workers N       worker processes (default 2, max 9)
#   --api-workers N   uvicorn workers for server-api (default 2)
#   --skip-agent-packages   do not fetch/build the agent .deb/.rpm/.zip served to Deploy agent
#   --source DIR      repo checkout to install (default: the one holding this script)
set -euo pipefail

PREFIX=/opt/adsiem
APP=$PREFIX/app
VAR=/var/lib/adsiem
ETC=/etc/adsiem
ENV_FILE=$ETC/adsiem.env
ES_VERSION=8.15.3
PG_MAJOR=16
NODE_MAJOR=26
GO_MINOR=1.27
MINIO_RELEASE=RELEASE.2024-10-13T13-34-11Z
MC_RELEASE=RELEASE.2024-10-08T09-37-26Z

ROLES=data,app
ENV_SRC=""
TLS_SRC=""
SERVER_NAME=""
WITH_9ROUTER=0
WORKERS=2
API_WORKERS=2
SKIP_AGENT_PACKAGES=0
SOURCE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die() { printf '\033[1;31madsiem-native:\033[0m %s\n' "$*" >&2; exit 1; }

usage() { sed -n '2,25p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit "${1:-0}"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --roles) ROLES=${2:?}; shift 2 ;;
    --env) ENV_SRC=${2:?}; shift 2 ;;
    --tls-dir) TLS_SRC=${2:?}; shift 2 ;;
    --server-name) SERVER_NAME=${2:?}; shift 2 ;;
    --with-9router) WITH_9ROUTER=1; shift ;;
    --workers) WORKERS=${2:?}; shift 2 ;;
    --api-workers) API_WORKERS=${2:?}; shift 2 ;;
    --skip-agent-packages) SKIP_AGENT_PACKAGES=1; shift ;;
    --source) SOURCE=$(cd "${2:?}" && pwd); shift 2 ;;
    -h|--help) usage 0 ;;
    *) echo "unknown option $1" >&2; usage 2 ;;
  esac
done

case ",$ROLES," in
  ,data,app, | ,app,data, ) ROLES=data,app ;;
  ,data, | ,app, ) ;;
  *) die "--roles must be data, app or data,app" ;;
esac
has_role() { case ",$ROLES," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
SINGLE=0; [ "$ROLES" = data,app ] && [ -z "$ENV_SRC" ] && SINGLE=1
[[ "$WORKERS" =~ ^[1-9]$ ]] || die "--workers must be 1-9"
[[ "$API_WORKERS" =~ ^[1-9][0-9]*$ ]] || die "--api-workers must be a positive number"
[ "$SINGLE" = 1 ] || [ -n "$ENV_SRC" ] || die "--roles $ROLES needs --env (rendered by ./adsiem install)"
[ -z "$ENV_SRC" ] || [ -f "$ENV_SRC" ] || die "--env $ENV_SRC does not exist"
if [ "$SINGLE" = 0 ]; then
  [ -n "$TLS_SRC" ] || die "a scale node needs --tls-dir with ca.crt, tls.crt and tls.key"
  for f in ca.crt tls.crt tls.key; do [ -f "$TLS_SRC/$f" ] || die "$TLS_SRC/$f is missing"; done
fi
[ -f "$SOURCE/server-api/requirements.txt" ] && [ -f "$SOURCE/worker/requirements.txt" ] \
  || die "$SOURCE is not an ADSIEM checkout"

# ---------------------------------------------------------------- environment helpers

# Read KEY from an env file without evaluating it as shell (secrets may hold any character).
env_get() { # file key [default]
  local line
  line=$(grep -E "^$2=" "$1" 2>/dev/null | tail -n1 || true)
  if [ -n "$line" ]; then printf '%s' "${line#*=}"; else printf '%s' "${3:-}"; fi
}
cfg() { env_get "$ENV_FILE" "$1" "${2:-}"; }
rand() { openssl rand -hex "${1:-24}"; }
# Retries every failure, DNS included (plain --retry skips "could not resolve host", which a
# freshly booted host or VM hits for its first few seconds).
fetch() { curl -fsSL --retry 5 --retry-all-errors --retry-delay 3 --connect-timeout 20 "$@"; }

# ---------------------------------------------------------------- preflight

preflight() {
  [ "$(id -u)" = 0 ] || die "run as root (sudo)"
  [ -d /run/systemd/system ] || die "systemd is not running on this host"
  [ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported (found $(uname -m))"
  [ -r /etc/os-release ] || die "/etc/os-release is missing"
  # shellcheck disable=SC1091
  . /etc/os-release
  OS_VERSION=${VERSION_ID%%.*}
  OS_CODENAME=${VERSION_CODENAME:-}
  case " $ID ${ID_LIKE:-} " in
    *" debian "*|*" ubuntu "*) PKG=apt ;;
    *" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) PKG=dnf ;;
    *) die "unsupported OS $PRETTY_NAME (Debian/Ubuntu or RHEL/Rocky/Alma)" ;;
  esac
  if [ "$PKG" = dnf ] && [ "${OS_VERSION}" -lt 8 ]; then die "RHEL-family 8 or later is required"; fi
  local mem_mb
  mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
  [ "$mem_mb" -ge 7500 ] || warn "only ${mem_mb} MB RAM; 8 GB is the minimum for a single node"
  if docker_running; then
    warn "Docker containers of ADSIEM are running on this host; stop them first (ports 80/443/5432/6379/9200 would clash)"
  fi
  log "native install: roles=$ROLES os=$PRETTY_NAME pkg=$PKG source=$SOURCE"
}

docker_running() {
  command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null | grep -q 'siem-platform\|adsiem'
}

# ---------------------------------------------------------------- packages

pkg_install() {
  if [ "$PKG" = apt ]; then
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@"
  else
    dnf install -y "$@"
  fi
}

base_packages() {
  log "base packages"
  if [ "$PKG" = apt ]; then
    apt-get update -q
    pkg_install ca-certificates curl gnupg openssl tar gzip xz-utils rsync lsb-release procps libatomic1
  else
    pkg_install ca-certificates curl gnupg2 openssl tar gzip xz rsync procps-ng policycoreutils-python-utils libatomic
  fi
}

apt_repo() { # name key_url line
  install -d -m 0755 /etc/apt/keyrings
  local key; key=$(mktemp)
  fetch "$2" -o "$key" || die "could not download the $1 repository key from $2"
  gpg --dearmor --yes -o "/etc/apt/keyrings/$1.gpg" < "$key" || die "the $1 repository key is not a valid PGP key"
  rm -f "$key"
  echo "deb [signed-by=/etc/apt/keyrings/$1.gpg] $3" > "/etc/apt/sources.list.d/$1.list"
}

# ---------------------------------------------------------------- users and layout

layout() {
  log "user adsiem and directories"
  getent group adsiem >/dev/null || groupadd --system adsiem
  getent passwd adsiem >/dev/null || useradd --system --gid adsiem --home-dir $VAR --shell /usr/sbin/nologin adsiem
  install -d -m 0755 $PREFIX $PREFIX/bin $PREFIX/venv
  install -d -m 0750 -o root -g adsiem $ETC
  install -d -m 0755 -o adsiem -g adsiem $VAR $VAR/mmdb $VAR/packages $VAR/backups
  install -d -m 0750 -o adsiem -g adsiem $VAR/backups/archive
  install -d -m 0750 -o adsiem -g adsiem $VAR/malware-samples  # Malware Samples page, no quota; server-api writes it and the worker (same user) reads it for Central Intel upload, so no wider mode
  log "source -> $APP"
  if [ "$SOURCE" != "$APP" ]; then
    install -d -m 0755 $APP
    rsync -a --delete \
      --exclude .git --exclude node_modules --exclude '__pycache__' --exclude .venv \
      --exclude 'dashboard/dist' --exclude 'agent/dist' --exclude 'mmdb/*.mmdb' \
      --exclude backups --exclude .env --exclude 'nginx/certs' --exclude '.claude' \
      "$SOURCE/" "$APP/"
  fi
  chown -R root:root $APP
  chmod -R u=rwX,go=rX $APP
}

# The services' environment. Single: generated once (secrets kept on every re-run).
# Scale: the file ./adsiem rendered for this node replaces it.
write_env() {
  if [ -n "$ENV_SRC" ]; then
    install -m 0640 -o root -g adsiem "$ENV_SRC" $ENV_FILE
  elif [ ! -f $ENV_FILE ]; then
    log "generating $ENV_FILE (secrets: keep this file private)"
    local pg; pg=$(rand 24)
    umask 027
    cat > $ENV_FILE <<EOF
# ADSIEM native single node. Generated by installer/native/install.sh; secrets
# are created once and never rewritten. Edit, then: systemctl restart adsiem.target
ADSIEM_RUNTIME=native
POSTGRES_DB=soc_platform
POSTGRES_USER=soc
POSTGRES_PASSWORD=$pg
DATABASE_URL=postgresql+asyncpg://soc:$pg@127.0.0.1:5432/soc_platform
REDIS_URL=redis://127.0.0.1:6379/0
REDIS_MAXMEMORY=1536mb
ELASTICSEARCH_URL=http://127.0.0.1:9200
ES_HEAP=1g
JWT_SECRET=$(rand 32)
AGENT_ENROLLMENT_TOKEN=$(rand 24)
NINEROUTER_JWT_SECRET=$(rand 24)
NINEROUTER_INITIAL_PASSWORD=$(rand 12)
NINEROUTER_API_KEY_SECRET=$(rand 24)
EOF
    umask 022
  fi
  # Paths and tunables every install has; appended when missing, never overwritten.
  local k v
  while IFS='=' read -r k v; do
    grep -qE "^$k=" $ENV_FILE || echo "$k=$v" >> $ENV_FILE
  done <<EOF
ADSIEM_RUNTIME=native
LOG_LEVEL=info
API_WORKERS=$API_WORKERS
REDIS_STREAM_KEY=siem:logs
REDIS_CONSUMER_GROUP=siem-workers
GEOIP_DIR=$VAR/mmdb
PACKAGES_DIR=$VAR/packages
ARCHIVE_DIR=$VAR/backups/archive
ARCHIVE_STORE=local
MALWARE_SAMPLES_DIR=$VAR/malware-samples
DECODERS_DIR=$APP/decoders
RULES_DIR=$APP/rules
YARA_BUILTIN_DIR=$APP/yara/builtin
YARA_COMMUNITY_DIR=$APP/yara/community
AI_SKILLS_DIR=$APP/skills
YARACHECK_PATH=$PREFIX/bin/yaracheck
FASTEMBED_CACHE_PATH=$PREFIX/fastembed
NINEROUTER_BASE_URL=http://127.0.0.1:20128/v1
NINEROUTER_MODEL=combo
SEARXNG_URL=http://127.0.0.1:8080
EVIDENCE_INGEST_ENABLED=false
EVIDENCE_GROUP_BUDGET_BYTES=0
BACKUP_INTERVAL_HOURS=24
BACKUP_KEEP=14
SYSLOG_PORT=514
NETFLOW_HOST_PORT=2055
IPFIX_HOST_PORT=4739
HTTP_PORT=80
HTTPS_PORT=443
EOF
  sed -i "s/^API_WORKERS=.*/API_WORKERS=$API_WORKERS/" $ENV_FILE
  chown root:adsiem $ENV_FILE
  chmod 0640 $ENV_FILE
  # Per-service overrides (scale: each client's own Elasticsearch account).
  for svc in server-api worker; do
    if [ -n "$ENV_SRC" ] && [ -f "$(dirname "$ENV_SRC")/$svc.env" ]; then
      install -m 0640 -o root -g adsiem "$(dirname "$ENV_SRC")/$svc.env" "$ETC/$svc.env"
    fi
  done
}

# ---------------------------------------------------------------- TLS

tls() {
  install -d -m 0755 $ETC/tls
  if [ -n "$TLS_SRC" ]; then
    install -m 0644 "$TLS_SRC/ca.crt" $ETC/tls/ca.crt
    install -m 0644 "$TLS_SRC/tls.crt" $ETC/tls/tls.crt
    install -m 0600 "$TLS_SRC/tls.key" $ETC/tls/tls.key
    if [ -f "$TLS_SRC/archive-s3-ca.crt" ]; then
      install -m 0644 "$TLS_SRC/archive-s3-ca.crt" $ETC/tls/archive-s3-ca.crt
    fi
  elif [ ! -f $ETC/tls/tls.crt ]; then
    # Agents import this certificate as a trust anchor (/api/agents/platform-ca.pem), so it
    # needs a subjectAltName for every way they reach the server and CA:TRUE (README).
    local host ip san
    host=$(hostname -f 2>/dev/null || hostname)
    ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)
    san="DNS:$host,DNS:localhost,IP:127.0.0.1"
    [ -n "$ip" ] && san="$san,IP:$ip"
    if [ -n "$SERVER_NAME" ] && [ "$SERVER_NAME" != localhost ] && [ "$SERVER_NAME" != "$host" ] && [ "$SERVER_NAME" != "$ip" ]; then
      if [[ "$SERVER_NAME" =~ ^[0-9.]+$|: ]]; then san="$san,IP:$SERVER_NAME"; else san="$san,DNS:$SERVER_NAME"; fi
    fi
    log "self-signed certificate for $san"
    openssl req -x509 -nodes -days 825 -newkey rsa:2048 \
      -keyout $ETC/tls/tls.key -out $ETC/tls/tls.crt \
      -subj "/CN=${SERVER_NAME:-$host}" \
      -addext "subjectAltName=$san" \
      -addext "basicConstraints=critical,CA:TRUE" \
      -addext "keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign" 2>/dev/null
    chmod 0600 $ETC/tls/tls.key
    cp $ETC/tls/tls.crt $ETC/tls/ca.crt
  fi
}

# ---------------------------------------------------------------- data: PostgreSQL

pg_setup_repo() {
  if [ "$PKG" = apt ]; then
    apt_repo pgdg https://www.postgresql.org/media/keys/ACCC4CF8.asc \
      "https://apt.postgresql.org/pub/repos/apt ${OS_CODENAME}-pgdg main"
    apt-get update -q
    pkg_install postgresql-$PG_MAJOR postgresql-$PG_MAJOR-pgvector postgresql-client-$PG_MAJOR
    PG_SERVICE=postgresql
  else
    rpm -q pgdg-redhat-repo >/dev/null 2>&1 || dnf install -y \
      "https://download.postgresql.org/pub/repos/yum/reporpms/EL-${OS_VERSION}-x86_64/pgdg-redhat-repo-latest.noarch.rpm"
    dnf -qy module disable postgresql 2>/dev/null || true
    pkg_install postgresql$PG_MAJOR-server postgresql$PG_MAJOR pgvector_$PG_MAJOR
    if [ ! -f /var/lib/pgsql/$PG_MAJOR/data/PG_VERSION ]; then
      /usr/pgsql-$PG_MAJOR/bin/postgresql-$PG_MAJOR-setup initdb
    fi
    PG_SERVICE=postgresql-$PG_MAJOR
    export PATH=/usr/pgsql-$PG_MAJOR/bin:$PATH  # PGDG RPMs keep pg_isready and psql here
  fi
}

psql_admin() { (cd / && runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 "$@"); }

setup_postgres() {
  log "PostgreSQL $PG_MAJOR + pgvector"
  pg_setup_repo
  systemctl enable --now $PG_SERVICE
  wait_for "postgres" 60 sh -c "cd / && runuser -u postgres -- pg_isready -q"
  local conf_dir hba data
  conf_dir=$(dirname "$(psql_admin -Atc 'SHOW config_file')")
  hba=$(psql_admin -Atc 'SHOW hba_file')
  data=$(psql_admin -Atc 'SHOW data_directory')
  install -d -o postgres -g postgres -m 0755 "$conf_dir/conf.d"
  grep -qE "^include_dir *= *'conf.d'" "$conf_dir/postgresql.conf" \
    || echo "include_dir = 'conf.d'" >> "$conf_dir/postgresql.conf"
  local listen="localhost"
  [ "$SINGLE" = 1 ] || listen="*"
  {
    echo "# written by ADSIEM installer/native/install.sh"
    echo "listen_addresses = '$listen'"
    echo "password_encryption = scram-sha-256"
    echo "max_connections = 300"
    if [ "$SINGLE" = 0 ]; then
      install -d -o postgres -g postgres -m 0700 "$data/adsiem-tls"
      install -o postgres -g postgres -m 0600 $ETC/tls/tls.key "$data/adsiem-tls/tls.key"
      install -o postgres -g postgres -m 0644 $ETC/tls/tls.crt "$data/adsiem-tls/tls.crt"
      install -o postgres -g postgres -m 0644 $ETC/tls/ca.crt "$data/adsiem-tls/ca.crt"
      echo "ssl = on"
      echo "ssl_cert_file = '$data/adsiem-tls/tls.crt'"
      echo "ssl_key_file = '$data/adsiem-tls/tls.key'"
      echo "ssl_ca_file = '$data/adsiem-tls/ca.crt'"
    fi
  } > "$conf_dir/conf.d/adsiem.conf"
  # Local socket: peer. Loopback: SCRAM (backups, single-node apps). Scale: network
  # clients only over TLS with SCRAM, the same rules as postgres/pg_hba.conf.
  {
    echo "# written by ADSIEM installer/native/install.sh"
    echo "local   all         all                      peer"
    echo "host    all         all     127.0.0.1/32     scram-sha-256"
    echo "host    all         all     ::1/128          scram-sha-256"
    if [ "$SINGLE" = 0 ]; then
      echo "hostssl all         all     0.0.0.0/0        scram-sha-256"
      echo "hostssl all         all     ::/0             scram-sha-256"
      echo "hostssl replication all     0.0.0.0/0        scram-sha-256"
    fi
  } > "$hba"
  systemctl restart $PG_SERVICE
  wait_for "postgres" 60 sh -c "cd / && runuser -u postgres -- pg_isready -q"

  local db user pw fresh=0
  db=$(cfg POSTGRES_DB soc_platform); user=$(cfg POSTGRES_USER soc); pw=$(cfg POSTGRES_PASSWORD)
  [ -n "$pw" ] || die "POSTGRES_PASSWORD is empty in $ENV_FILE"
  # The application role owns its database but is not a superuser; the extensions it
  # needs are created here by postgres (CREATE EXTENSION IF NOT EXISTS is then a no-op).
  psql_admin -v user="$user" -v pw="$pw" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', :'user') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'user') \gexec
ALTER ROLE :"user" WITH LOGIN PASSWORD :'pw';
SQL
  if [ -z "$(psql_admin -Atc "SELECT 1 FROM pg_database WHERE datname = '$db'")" ]; then
    psql_admin -c "CREATE DATABASE \"$db\" OWNER \"$user\""
    fresh=1
  fi
  psql_admin -d "$db" -c 'CREATE EXTENSION IF NOT EXISTS pgcrypto' -c 'CREATE EXTENSION IF NOT EXISTS vector'
  if [ "$fresh" = 1 ]; then
    log "initial schema (db/init.sql)"
    PGPASSWORD="$pw" psql -X -q -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$user" -d "$db" -f $APP/db/init.sql
  fi
}

# ---------------------------------------------------------------- data: Redis

setup_redis() {
  log "Redis"
  if [ "$PKG" = apt ]; then
    apt_repo redis https://packages.redis.io/gpg "https://packages.redis.io/deb ${OS_CODENAME} main"
    apt-get update -q
    pkg_install redis-server redis-tools
    REDIS_SERVICE=redis-server
    REDIS_CONF=/etc/redis/redis.conf
  else
    dnf module enable -y redis:7 >/dev/null 2>&1 || true
    pkg_install redis
    REDIS_SERVICE=redis
    REDIS_CONF=/etc/redis/redis.conf
    [ -f $REDIS_CONF ] || REDIS_CONF=/etc/redis.conf
  fi
  local inc=/etc/redis/adsiem.conf pw
  install -d -m 0755 /etc/redis
  pw=$(cfg REDIS_PASSWORD)
  # Same persistence as redis/start.sh: AOF fsync every second, and noeviction so a full
  # Redis refuses writes (ingest answers 5xx, agents retry) instead of dropping queued logs.
  {
    echo "# written by ADSIEM installer/native/install.sh (included last by $REDIS_CONF)"
    if [ "$SINGLE" = 1 ]; then echo "bind 127.0.0.1 -::1"; else echo "bind 0.0.0.0 -::"; fi
    echo "appendonly yes"
    echo "appendfsync everysec"
    echo "maxmemory $(cfg REDIS_MAXMEMORY 1536mb)"
    echo "maxmemory-policy noeviction"
    if [ -n "$pw" ]; then echo "requirepass $pw"; fi
    if [ "$SINGLE" = 0 ]; then echo "protected-mode no"; fi
  } > $inc
  chown root:"$(stat -c %G $REDIS_CONF)" $inc
  chmod 0640 $inc
  grep -qxF "include $inc" $REDIS_CONF || echo "include $inc" >> $REDIS_CONF
  systemctl enable $REDIS_SERVICE
  systemctl restart $REDIS_SERVICE
  if [ -n "$pw" ]; then
    wait_for redis 60 sh -c "REDISCLI_AUTH='$pw' redis-cli ping | grep -q PONG"
  else
    wait_for redis 60 sh -c "redis-cli ping | grep -q PONG"
  fi
}

# ---------------------------------------------------------------- data: Elasticsearch

setup_elasticsearch() {
  log "Elasticsearch $ES_VERSION"
  if [ "$PKG" = apt ]; then
    apt_repo elastic https://artifacts.elastic.co/GPG-KEY-elasticsearch \
      "https://artifacts.elastic.co/packages/8.x/apt stable main"
    apt-get update -q
    apt-mark unhold elasticsearch >/dev/null 2>&1 || true
    pkg_install --allow-downgrades "elasticsearch=$ES_VERSION"
    apt-mark hold elasticsearch >/dev/null
  else
    rpm --import https://artifacts.elastic.co/GPG-KEY-elasticsearch
    cat > /etc/yum.repos.d/elasticsearch.repo <<'EOF'
[elasticsearch]
name=Elasticsearch 8.x
baseurl=https://artifacts.elastic.co/packages/8.x/yum
gpgcheck=1
gpgkey=https://artifacts.elastic.co/GPG-KEY-elasticsearch
enabled=1
# pinned by ADSIEM installer/native/install.sh; upgrade by re-running the installer
exclude=elasticsearch
EOF
    dnf install -y --disableexcludes=elasticsearch "elasticsearch-$ES_VERSION"
  fi
  echo "vm.max_map_count=262144" > /etc/sysctl.d/90-adsiem-elasticsearch.conf
  sysctl -q -w vm.max_map_count=262144 || warn "could not set vm.max_map_count (container host?)"

  local snap=$VAR/backups/elasticsearch conf=/etc/elasticsearch
  install -d -m 0770 -o elasticsearch -g elasticsearch $snap
  # The package's security auto-configuration is replaced by ours: drop its keystore passwords
  # for keystores we do not use, or the node refuses to start.
  local s
  for s in xpack.security.http.ssl.keystore.secure_password \
           xpack.security.transport.ssl.keystore.secure_password \
           xpack.security.transport.ssl.truststore.secure_password; do
    if /usr/share/elasticsearch/bin/elasticsearch-keystore list 2>/dev/null | grep -qx "$s"; then
      /usr/share/elasticsearch/bin/elasticsearch-keystore remove "$s"
    fi
  done
  {
    echo "# written by ADSIEM installer/native/install.sh"
    echo "cluster.name: adsiem"
    echo "node.name: $(hostname -s)"
    echo "path.data: /var/lib/elasticsearch"
    echo "path.logs: /var/log/elasticsearch"
    echo "path.repo: [\"$snap\"]"
    echo "discovery.type: single-node"
    echo "http.port: 9200"
    echo "xpack.security.enrollment.enabled: false"
    if [ "$SINGLE" = 1 ]; then
      echo "network.host: 127.0.0.1"
      echo "xpack.security.enabled: false"
    else
      echo "network.host: 0.0.0.0"
      echo "xpack.security.enabled: true"
      echo "xpack.security.http.ssl.enabled: true"
      echo "xpack.security.http.ssl.key: certs/adsiem/tls.key"
      echo "xpack.security.http.ssl.certificate: certs/adsiem/tls.crt"
      echo "xpack.security.http.ssl.certificate_authorities: certs/adsiem/ca.crt"
      echo "xpack.security.transport.ssl.enabled: true"
      echo "xpack.security.transport.ssl.verification_mode: certificate"
      echo "xpack.security.transport.ssl.key: certs/adsiem/tls.key"
      echo "xpack.security.transport.ssl.certificate: certs/adsiem/tls.crt"
      echo "xpack.security.transport.ssl.certificate_authorities: certs/adsiem/ca.crt"
    fi
  } > $conf/elasticsearch.yml
  chown root:elasticsearch $conf/elasticsearch.yml
  chmod 0660 $conf/elasticsearch.yml
  if [ "$SINGLE" = 0 ]; then
    install -d -m 0750 -o root -g elasticsearch $conf/certs/adsiem
    install -m 0640 -o root -g elasticsearch $ETC/tls/tls.key $conf/certs/adsiem/tls.key
    install -m 0644 $ETC/tls/tls.crt $conf/certs/adsiem/tls.crt
    install -m 0644 $ETC/tls/ca.crt $conf/certs/adsiem/ca.crt
    # elastic superuser password: bootstrap.password is honoured until the security index exists
    printf '%s' "$(cfg ELASTIC_PASSWORD)" \
      | /usr/share/elasticsearch/bin/elasticsearch-keystore add -x -f bootstrap.password
  fi
  local heap; heap=$(cfg ES_HEAP 1g)
  printf -- '-Xms%s\n-Xmx%s\n' "$heap" "$heap" > $conf/jvm.options.d/adsiem.options
  systemctl daemon-reload
  systemctl enable elasticsearch
  systemctl restart elasticsearch
  if [ "$SINGLE" = 1 ]; then
    wait_for elasticsearch 180 curl -sf http://127.0.0.1:9200/_cluster/health
  else
    es_users
  fi
}

# Scale: the per-client accounts (server-api, worker); the elastic superuser is used only here.
es_users() {
  local node c
  node=$(cfg ADSIEM_NODE "$(hostname -s)")
  c=(curl -sf --cacert "$ETC/tls/ca.crt" --resolve "$node:9200:127.0.0.1" -u "elastic:$(cfg ELASTIC_PASSWORD)" -H Content-Type:application/json)
  wait_for elasticsearch 180 "${c[@]}" "https://$node:9200/_cluster/health"
  "${c[@]}" -X PUT "https://$node:9200/_security/role/adsiem_client" -o /dev/null \
    -d '{"cluster":["monitor","manage_index_templates"],"indices":[{"names":["*"],"privileges":["read","write","create_index","view_index_metadata"]}]}'
  "${c[@]}" -X PUT "https://$node:9200/_security/user/server-api" -o /dev/null \
    -d "{\"password\":\"$(cfg ES_SERVER_API_PASSWORD)\",\"roles\":[\"adsiem_client\"]}"
  "${c[@]}" -X PUT "https://$node:9200/_security/user/worker" -o /dev/null \
    -d "{\"password\":\"$(cfg ES_WORKER_PASSWORD)\",\"roles\":[\"adsiem_client\"]}"
}

# ---------------------------------------------------------------- data: MinIO (scale)

setup_minio() {
  [ -n "$(cfg MINIO_ROOT_PASSWORD)" ] || return 0  # archive.s3: the customer's own store
  log "MinIO $MINIO_RELEASE"
  getent passwd minio >/dev/null || useradd --system --home-dir $VAR/minio --shell /usr/sbin/nologin minio
  fetch_verified "https://dl.min.io/server/minio/release/linux-amd64/archive/minio.$MINIO_RELEASE" $PREFIX/bin/minio
  fetch_verified "https://dl.min.io/client/mc/release/linux-amd64/archive/mc.$MC_RELEASE" $PREFIX/bin/mc
  install -d -m 0750 -o minio -g minio $VAR/minio
  install -d -m 0750 -o root -g minio $ETC/minio-certs $ETC/minio-certs/CAs
  install -m 0644 $ETC/tls/tls.crt $ETC/minio-certs/public.crt
  install -m 0640 -o root -g minio $ETC/tls/tls.key $ETC/minio-certs/private.key
  install -m 0644 $ETC/tls/ca.crt $ETC/minio-certs/CAs/ca.crt
  install_unit adsiem-minio.service
  systemctl enable adsiem-minio
  systemctl restart adsiem-minio
  local host; host=$(cfg DATA_HOST)
  export MC_CONFIG_DIR=/root/.mc
  install -d -m 0700 $MC_CONFIG_DIR/certs/CAs
  install -m 0644 $ETC/tls/ca.crt $MC_CONFIG_DIR/certs/CAs/adsiem-ca.crt
  wait_for minio 60 $PREFIX/bin/mc alias set adsiem "https://$host:9000" "$(cfg MINIO_ROOT_USER)" "$(cfg MINIO_ROOT_PASSWORD)"
  $PREFIX/bin/mc mb --ignore-existing adsiem/adsiem-archive >/dev/null
  $PREFIX/bin/mc admin user svcacct info adsiem "$(cfg ARCHIVE_S3_ACCESS_KEY)" >/dev/null 2>&1 \
    || $PREFIX/bin/mc admin user svcacct add --access-key "$(cfg ARCHIVE_S3_ACCESS_KEY)" \
         --secret-key "$(cfg ARCHIVE_S3_SECRET_KEY)" adsiem "$(cfg MINIO_ROOT_USER)" >/dev/null
}

# ---------------------------------------------------------------- app: toolchains and builds

fetch_verified() { # url dest  (url.sha256sum holds "<sha>  name")
  local tmp; tmp=$(mktemp)
  fetch "$1" -o "$tmp"
  local want; want=$(fetch "$1.sha256sum" | awk '{print $1}')
  echo "$want  $tmp" | sha256sum -c --quiet - || die "checksum mismatch for $1"
  install -m 0755 "$tmp" "$2"
  rm -f "$tmp"
}

setup_toolchains() {
  log "toolchains: uv + Python 3.12, Node.js $NODE_MAJOR, Go $GO_MINOR"
  local tmp; tmp=$(mktemp -d)
  # uv: Python 3.12 regardless of the distro's own Python
  if [ ! -x $PREFIX/bin/uv ]; then
    local uvt=uv-x86_64-unknown-linux-gnu.tar.gz
    fetch "https://github.com/astral-sh/uv/releases/latest/download/$uvt" -o "$tmp/$uvt"
    fetch "https://github.com/astral-sh/uv/releases/latest/download/$uvt.sha256" -o "$tmp/$uvt.sha256"
    (cd "$tmp" && sha256sum -c --quiet "$uvt.sha256") || die "uv checksum mismatch"
    tar -xzf "$tmp/$uvt" -C "$tmp"
    install -m 0755 "$tmp"/uv-x86_64-unknown-linux-gnu/uv "$tmp"/uv-x86_64-unknown-linux-gnu/uvx $PREFIX/bin/
  fi
  export UV_PYTHON_INSTALL_DIR=$PREFIX/python UV_CACHE_DIR=/var/cache/adsiem/uv UV_PYTHON_PREFERENCE=only-managed
  $PREFIX/bin/uv python install 3.12

  # Node.js: dashboard build, and 9router at runtime
  local base="https://nodejs.org/dist/latest-v${NODE_MAJOR}.x" name
  name=$(fetch "$base/SHASUMS256.txt" | awk '/linux-x64.tar.xz$/ {print $2}')
  if [ ! -x $PREFIX/node/bin/node ] || [ "$($PREFIX/node/bin/node --version 2>/dev/null)" != "$(echo "$name" | sed 's/node-\(v[0-9.]*\)-.*/\1/')" ]; then
    fetch "$base/$name" -o "$tmp/$name"
    (cd "$tmp" && fetch "$base/SHASUMS256.txt" | grep " $name\$" | sha256sum -c --quiet -) || die "node checksum mismatch"
    rm -rf $PREFIX/node.new && mkdir -p $PREFIX/node.new
    tar -xJf "$tmp/$name" -C $PREFIX/node.new --strip-components=1
    # keep globally installed packages (9router) across a Node upgrade
    [ -d $PREFIX/node/lib/node_modules/9router ] && cp -a $PREFIX/node/lib/node_modules/9router $PREFIX/node.new/lib/node_modules/
    rm -rf $PREFIX/node && mv $PREFIX/node.new $PREFIX/node
  fi

  # Go: yaracheck, and the agent packages when no release can be fetched
  local gover gosha
  read -r gover gosha < <(fetch 'https://go.dev/dl/?mode=json&include=all' | "$($PREFIX/bin/uv python find 3.12)" -c "
import json,sys
for r in json.load(sys.stdin):
    if r['stable'] and (r['version']+'.').startswith('go$GO_MINOR.'):
        f=[f for f in r['files'] if f['os']=='linux' and f['arch']=='amd64' and f['kind']=='archive'][0]
        print(r['version'], f['sha256']); break")
  [ -n "${gover:-}" ] || die "could not find a Go $GO_MINOR release on go.dev"
  if [ "$($PREFIX/go/bin/go env GOVERSION 2>/dev/null)" != "$gover" ]; then
    fetch "https://go.dev/dl/$gover.linux-amd64.tar.gz" -o "$tmp/go.tgz"
    echo "$gosha  $tmp/go.tgz" | sha256sum -c --quiet - || die "go checksum mismatch"
    rm -rf $PREFIX/go && tar -xzf "$tmp/go.tgz" -C $PREFIX
  fi
  rm -rf "$tmp"
}

setup_venvs() {
  log "Python environments"
  local svc
  for svc in server-api worker; do
    if [ ! -x $PREFIX/venv/$svc/bin/python ]; then
      $PREFIX/bin/uv venv --python 3.12 $PREFIX/venv/$svc
    fi
    $PREFIX/bin/uv pip install --python $PREFIX/venv/$svc/bin/python -q -r $APP/$svc/requirements.txt
  done
  if [ ! -d $PREFIX/fastembed ] || [ -z "$(ls -A $PREFIX/fastembed 2>/dev/null)" ]; then
    log "embedding model (RAG / semantic SOP search)"
    $PREFIX/venv/worker/bin/python $APP/worker/bake_embedding_model.py $PREFIX/fastembed || true
    chmod -R a+rX $PREFIX/fastembed 2>/dev/null || true
  fi
}

go_env() { export PATH=$PREFIX/go/bin:$PATH GOPATH=/var/cache/adsiem/go GOCACHE=/var/cache/adsiem/go-build GOTOOLCHAIN=local; }

build_yaracheck() {
  log "yaracheck (rule validation with the agents' YARA engine)"
  go_env
  (cd $APP/agent && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $PREFIX/bin/yaracheck ./cmd/yaracheck)
}

build_dashboard() {
  log "dashboard build"
  local work=/var/cache/adsiem/dashboard
  rm -rf $work && mkdir -p $work
  rsync -a --exclude node_modules --exclude dist $APP/dashboard/ $work/
  (cd $work && PATH=$PREFIX/node/bin:$PATH npm ci --no-audit --no-fund --loglevel=error \
     && PATH=$PREFIX/node/bin:$PATH VITE_API_URL="" npm run build)
  rm -rf $PREFIX/dashboard.new && cp -a $work/dist $PREFIX/dashboard.new
  rm -rf $PREFIX/dashboard && mv $PREFIX/dashboard.new $PREFIX/dashboard
  chmod -R a+rX $PREFIX/dashboard
}

build_agent_packages() {
  [ "$SKIP_AGENT_PACKAGES" = 0 ] || { log "agent packages skipped (--skip-agent-packages)"; return 0; }
  log "agent packages (release first, local build as fallback)"
  local work=/var/cache/adsiem/agent
  rm -rf $work && mkdir -p $work && rsync -a --exclude dist $APP/agent/ $work/
  go_env
  if [ "$PKG" = apt ]; then pkg_install clang llvm rpm zip >/dev/null || true
  else pkg_install clang llvm rpm-build zip dpkg >/dev/null 2>&1 || pkg_install clang llvm rpm-build zip >/dev/null || true; fi
  # MinGW-w64 gcc for the AMSI provider DLL in the Windows build (build-windows.sh
  # stops without it). On its own line: RHEL has mingw64-gcc only with EPEL, and
  # its absence must not cost the deb/rpm tools above.
  if [ "$PKG" = apt ]; then pkg_install gcc-mingw-w64-x86-64 >/dev/null 2>&1 || true
  else pkg_install mingw64-gcc >/dev/null 2>&1 || true; fi
  if (cd $work && sh packaging/build-packages.sh && OUTPUT_DIR=$VAR/packages sh packaging/publish-packages.sh); then
    chown -R adsiem:adsiem $VAR/packages
  else
    warn "agent packages could not be fetched or built; Agents -> Deploy agent has nothing to offer until: sudo $0 --roles $ROLES ${ENV_SRC:+--env $ENV_SRC}"
  fi
}

setup_9router() {
  [ "$WITH_9ROUTER" = 1 ] || return 0
  log "9router (npm)"
  PATH=$PREFIX/node/bin:$PATH npm install -g --no-audit --no-fund --loglevel=error 9router@latest
  install -d -m 0750 -o adsiem -g adsiem $VAR/9router $VAR/9router/data
}

# ---------------------------------------------------------------- app: nginx

nginx_setup() {
  log "nginx"
  pkg_install nginx
  local user=www-data
  [ "$PKG" = dnf ] && user=nginx
  install -d -m 0755 /etc/nginx/adsiem
  install -m 0644 $ETC/tls/tls.crt /etc/nginx/adsiem/cert.pem
  install -m 0600 $ETC/tls/tls.key /etc/nginx/adsiem/key.pem
  # Same locations as the container stack: adsiem-https.conf with the upstreams on loopback,
  # and the dashboard's own SPA server (dashboard/nginx-spa.conf) on 127.0.0.1:8088.
  sed -e 's#^set \$server_api .*#set $server_api 127.0.0.1:8000;#' \
      -e 's#^set \$dashboard_app .*#set $dashboard_app 127.0.0.1:8088;#' \
      -e 's#/etc/nginx/certs/cert.pem#/etc/nginx/adsiem/cert.pem#' \
      $APP/nginx/adsiem-https.conf > /etc/nginx/adsiem/https.conf
  sed -e 's#^\( *\)listen 80;#\1listen 127.0.0.1:8088;#' \
      -e 's#root /usr/share/nginx/html;#root /opt/adsiem/dashboard;#' \
      $APP/dashboard/nginx-spa.conf > /etc/nginx/adsiem/dashboard.conf
  local http https redirect='return 301 https://$host$request_uri;'
  http=$(cfg HTTP_PORT 80); https=$(cfg HTTPS_PORT 443)
  [ "$https" = 443 ] || redirect="return 301 https://\$host:$https\$request_uri;"
  [ -f /etc/nginx/nginx.conf.orig ] || cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.orig
  cat > /etc/nginx/nginx.conf <<EOF
# written by ADSIEM installer/native/install.sh (the distro original: nginx.conf.orig)
user $user;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
events { worker_connections 2048; }

http {
    include       /etc/nginx/mime.types;
    default_type  application/octet-stream;
    access_log    /var/log/nginx/access.log;
    sendfile      on;
    keepalive_timeout 65;
    client_max_body_size 10m;
    server_tokens off;

    gzip on;
    gzip_comp_level 6;
    gzip_vary on;
    gzip_types text/plain text/css application/json application/javascript image/svg+xml;
    gzip_min_length 1000;

    server {
        listen $http default_server;
        server_name _;
        set \$server_api 127.0.0.1:8000;
        location ^~ /.well-known/acme-challenge/ {
            root /var/www/certbot;
            default_type text/plain;
        }
        location = /health { proxy_pass http://\$server_api; }
        location / { $redirect }
    }

    server {
        listen $https ssl default_server;
        server_name _;
        ssl_certificate     /etc/nginx/adsiem/cert.pem;
        ssl_certificate_key /etc/nginx/adsiem/key.pem;
        include /etc/nginx/adsiem/https.conf;
    }

    include /etc/nginx/adsiem/dashboard.conf;
}
EOF
  nginx -t -q || die "nginx configuration test failed"
  systemctl enable nginx
  systemctl restart nginx
}

# ---------------------------------------------------------------- systemd, firewall, SELinux

install_unit() { install -m 0644 "$APP/installer/native/systemd/$1" "/etc/systemd/system/$1"; }

setup_selinux() {
  command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled || return 0
  log "SELinux contexts"
  has_role app && setsebool -P httpd_can_network_connect 1
  if has_role app; then
    semanage fcontext -a -t httpd_sys_content_t '/opt/adsiem/dashboard(/.*)?' 2>/dev/null || true
    semanage fcontext -a -t cert_t '/etc/nginx/adsiem(/.*)?' 2>/dev/null || true
    restorecon -R /opt/adsiem/dashboard /etc/nginx/adsiem
    local p
    for p in "$(cfg HTTP_PORT 80)" "$(cfg HTTPS_PORT 443)" 8088; do
      semanage port -a -t http_port_t -p tcp "$p" 2>/dev/null || true
    done
  fi
}

setup_firewall() {
  local ports=()
  if has_role app; then
    ports+=("$(cfg HTTP_PORT 80)/tcp" "$(cfg HTTPS_PORT 443)/tcp" "$(cfg SYSLOG_PORT 514)/udp" "$(cfg SYSLOG_PORT 514)/tcp"
            "$(cfg NETFLOW_HOST_PORT 2055)/udp" "$(cfg IPFIX_HOST_PORT 4739)/udp")
  fi
  if has_role data && [ "$SINGLE" = 0 ]; then
    ports+=(5432/tcp 6379/tcp 9200/tcp)
    [ -z "$(cfg MINIO_ROOT_PASSWORD)" ] || ports+=(9000/tcp)
  fi
  local p
  if systemctl is-active -q firewalld 2>/dev/null; then
    log "firewalld: opening ${ports[*]}"
    for p in "${ports[@]}"; do firewall-cmd -q --permanent --add-port="$p"; done
    firewall-cmd -q --reload
  elif command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
    log "ufw: opening ${ports[*]}"
    for p in "${ports[@]}"; do ufw allow "$p" >/dev/null; done
  fi
}

wait_for() { # name seconds cmd...
  local name=$1 secs=$2 i; shift 2
  for ((i = 0; i < secs; i += 2)); do
    if "$@" >/dev/null 2>&1; then return 0; fi
    sleep 2
  done
  die "$name did not become ready in ${secs}s (journalctl -u <service> for details)"
}

app_services() {
  log "systemd units"
  local u
  for u in adsiem.target adsiem-server-api.service adsiem-worker@.service adsiem-syslog.service \
           adsiem-netflow.service adsiem-geoip.service adsiem-geoip.timer adsiem-9router.service; do
    install_unit "$u"
  done
  systemctl daemon-reload
  systemctl enable -q --now adsiem.target adsiem-geoip.timer
  systemctl start adsiem-geoip.service || warn "GeoIP download failed; the weekly timer retries"
  if [ "$WITH_9ROUTER" = 1 ]; then
    systemctl enable -q adsiem-9router
    systemctl restart adsiem-9router
  fi
  # server-api first: it applies the schema migrations at startup.
  systemctl enable -q adsiem-server-api
  systemctl restart adsiem-server-api
  wait_for server-api 300 curl -sf http://127.0.0.1:8000/health
  local i
  for i in $(seq 1 9); do
    if [ "$i" -le "$WORKERS" ]; then
      systemctl enable -q "adsiem-worker@$i"
      systemctl restart "adsiem-worker@$i"
    else
      systemctl disable -q --now "adsiem-worker@$i" 2>/dev/null || true
    fi
  done
  systemctl enable -q adsiem-syslog adsiem-netflow
  systemctl restart adsiem-syslog adsiem-netflow
  for i in $(seq 1 "$WORKERS"); do
    wait_for "worker@$i" 180 curl -sf "http://127.0.0.1:1800$i/health"
  done
}

data_services() {
  install_unit adsiem.target
  install_unit adsiem-backup.service
  systemctl daemon-reload
  systemctl enable -q --now adsiem.target
  systemctl enable -q adsiem-backup
  systemctl restart adsiem-backup
}

summary() {
  echo
  log "done"
  if has_role app; then
    local ip; ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)
    echo "  Dashboard: https://${SERVER_NAME:-${ip:-<this-host>}}$( [ "$(cfg HTTPS_PORT 443)" = 443 ] || echo ":$(cfg HTTPS_PORT)")  (admin / admin123: change it now)"
  fi
  echo "  Status:    systemctl list-units 'adsiem*' postgresql* redis* elasticsearch* nginx*"
  echo "  Logs:      journalctl -u adsiem-server-api -u 'adsiem-worker@*' -f"
  echo "  Config:    $ENV_FILE  (then: systemctl restart adsiem.target)"
}

main() {
  preflight
  base_packages
  layout
  write_env
  tls
  if has_role data; then
    setup_postgres
    setup_redis
    setup_elasticsearch
    [ "$SINGLE" = 1 ] || setup_minio
    data_services
  fi
  if has_role app; then
    setup_toolchains
    setup_venvs
    build_yaracheck
    build_dashboard
    build_agent_packages
    setup_9router
    nginx_setup
    setup_selinux
    app_services
  fi
  setup_firewall
  summary
}

main "$@"
