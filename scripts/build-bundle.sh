#!/bin/sh
# Build the offline install bundle: every image the compose files name (pulled), every build-only
# service (built from source and tagged adsiem-<service>:<version>), the installer image, the
# compose/ tree, rules, decoders, and a manifest.json with the sha256 and size of every file.
# The image set is derived from the compose files; nothing is hardcoded here.
#
# Usage: scripts/build-bundle.sh [--version X] [--out DIR] [--external-s3]
# --external-s3: leave the bundled MinIO images out (inventory archive.s3 is the customer's own S3).
# The version is --version, else the top-level VERSION file; with neither the script refuses.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=""
EXTERNAL_S3=0
OUT="$ROOT/dist"
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION=${2:-}; shift 2 ;;
    --out) OUT=${2:-}; shift 2 ;;
    --external-s3) EXTERNAL_S3=1; shift ;;
    *) echo "build-bundle: unknown argument $1" >&2; exit 2 ;;
  esac
done
if [ -z "$VERSION" ] && [ -f "$ROOT/VERSION" ]; then
  VERSION=$(tr -d ' \t\r\n' < "$ROOT/VERSION")
fi
if [ -z "$VERSION" ]; then
  echo "build-bundle: no version: pass --version or add a top-level VERSION file" >&2
  exit 2
fi
case "$VERSION" in
  *[!A-Za-z0-9._-]*) echo "build-bundle: version must match [A-Za-z0-9._-]+" >&2; exit 2 ;;
esac
if [ -z "$OUT" ]; then
  echo "build-bundle: --out must not be empty" >&2
  exit 2
fi
if [ ! -f "$ROOT/installer/Dockerfile" ]; then
  echo "build-bundle: installer/Dockerfile not found" >&2
  exit 2
fi
PY=python3
"$PY" -c '' >/dev/null 2>&1 || PY=python

DEST="$OUT/adsiem-bundle-$VERSION"

# Lines: "mount<TAB>path" (host-side bind-mount source), "image<TAB>ref" or "build<TAB>tag<TAB>context<TAB>dockerfile" (build-only services).
PLAN=$(ROOT="$ROOT" VERSION="$VERSION" EXTERNAL_S3="$EXTERNAL_S3" "$PY" - <<'PYEOF'
import os, sys, yaml
sys.stdout.reconfigure(newline="\n")
root, ver = os.environ["ROOT"], os.environ["VERSION"]
skip = {"minio", "minio-keys"} if os.environ.get("EXTERNAL_S3") == "1" else set()
files = ["compose/base.yml", "compose/role-data.yml", "compose/role-app.yml", "compose/single.yml",
         "docker-compose.yml", "docker-compose.prod.yml"]
images, builds = [], {}
for f in files:
    p = os.path.join(root, f)
    if not os.path.exists(p):
        continue
    for name, svc in ((yaml.safe_load(open(p)) or {}).get("services") or {}).items():
        if name in skip:
            continue
        if svc.get("image"):
            if svc["image"] not in images:
                images.append(svc["image"])
        elif svc.get("build") and name not in builds:
            b = svc["build"]
            ctx, df = (b, "Dockerfile") if isinstance(b, str) else (b.get("context", "."), b.get("dockerfile", "Dockerfile"))
            extra = {} if isinstance(b, str) else (b.get("additional_contexts") or {})
            if isinstance(extra, list):
                extra = dict(e.split("=", 1) for e in extra)
            # named contexts (e.g. agent=./agent for the worker's yaracheck), relative to the repo root
            extra = ",".join(f"{k}={v}" for k, v in extra.items())
            builds[name] = (f"adsiem-{name}:{ver}", ctx, df, extra)
mounts = []
def add_mount(src):
    if isinstance(src, str) and (src.startswith("./") or src.startswith("../")):
        src = os.path.normpath(src).replace(os.sep, "/")
        if src not in mounts:
            mounts.append(src)
for f in files:
    p = os.path.join(root, f)
    if not os.path.exists(p):
        continue
    for svc in ((yaml.safe_load(open(p)) or {}).get("services") or {}).values():
        for v in svc.get("volumes") or []:
            if isinstance(v, str):
                if ":" in v:
                    add_mount(v.split(":")[0])
            elif isinstance(v, dict) and v.get("type") == "bind":
                add_mount(v.get("source"))
for m in mounts:
    print(f"mount\t{m}")
for i in images:
    print(f"image\t{i}")
for t, c, d, e in builds.values():
    print(f"build\t{t}\t{c}\t{d}\t{e}")
PYEOF
)

# Bind-mount sources must exist in the repo. The three below are created at run time on the
# host (GeoIP database, TLS certs, ACME webroot), so the bundle ships them empty.
RUNTIME_DIRS="mmdb nginx/certs nginx/acme"
MOUNTS=""
TAB=$(printf '	')
while IFS="$TAB" read -r kind a b c; do
  [ "$kind" = mount ] || continue
  case "$a" in
    ..|../*|/*) echo "build-bundle: bind mount source outside the repo: $a" >&2; exit 2 ;;
  esac
  case " $RUNTIME_DIRS " in
    *" $a "*) MOUNTS="$MOUNTS $a"; continue ;;
  esac
  if [ ! -e "$ROOT/$a" ]; then
    echo "build-bundle: bind mount source not found in the repo: $a" >&2
    exit 2
  fi
  MOUNTS="$MOUNTS $a"
done <<EOF3
$PLAN
EOF3

rm -rf "$DEST"
mkdir -p "$DEST/images"

TAGS=""
TAB=$(printf '\t')
while IFS="$TAB" read -r kind a b c d; do
  [ -n "$kind" ] || continue
  [ "$kind" = mount ] && continue
  if [ "$kind" = image ]; then
    docker pull "$a" </dev/null
    TAGS="$TAGS $a"
  else
    set --
    OLDIFS=$IFS; IFS=,
    for nc in $d; do
      [ -n "$nc" ] && set -- "$@" --build-context "${nc%%=*}=$ROOT/${nc#*=}"
    done
    IFS=$OLDIFS
    docker build "$@" -t "$a" -f "$ROOT/$b/$c" "$ROOT/$b" </dev/null
    TAGS="$TAGS $a"
  fi
done <<EOF2
$PLAN
EOF2

docker build -t "adsiem-installer:$VERSION" -f "$ROOT/installer/Dockerfile" "$ROOT"
TAGS="$TAGS adsiem-installer:$VERSION"

# shellcheck disable=SC2086
docker save -o "$DEST/images/images.tar" $TAGS

cp -R "$ROOT/compose" "$DEST/compose"
cp -R "$ROOT/rules" "$DEST/rules"
cp -R "$ROOT/decoders" "$DEST/decoders"
for m in $MOUNTS; do
  case " $RUNTIME_DIRS " in
    *" $m "*) mkdir -p "$DEST/$m"; continue ;;  # never copy: may hold keys, certs, GeoIP data
  esac
  [ -e "$DEST/$m" ] && continue
  if [ -e "$ROOT/$m" ]; then
    mkdir -p "$DEST/$(dirname "$m")"
    cp -R "$ROOT/$m" "$DEST/$m"
  else
    mkdir -p "$DEST/$m"
  fi
done

DEST="$DEST" VERSION="$VERSION" "$PY" - <<'PYEOF'
import hashlib, json, os
dest, ver = os.environ["DEST"], os.environ["VERSION"]
entries = []
for d, _, names in os.walk(dest):
    for n in names:
        p = os.path.join(d, n)
        rel = os.path.relpath(p, dest).replace(os.sep, "/")
        if rel == "manifest.json":
            continue
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        entries.append({"path": rel, "sha256": h.hexdigest(), "size": os.path.getsize(p)})
entries.sort(key=lambda e: e["path"])
with open(os.path.join(dest, "manifest.json"), "w") as f:
    json.dump({"version": ver, "files": entries}, f, indent=2)
PYEOF
echo "bundle written to $DEST"
