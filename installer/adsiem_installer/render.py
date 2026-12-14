"""Render an inventory into one compose project and .env per node.

The service definitions live once in compose/base.yml. Each topology/role adds an
overlay (compose/single.yml, role-data.yml, role-app.yml) that names the services a
node runs (``x-adsiem.services``) and any overrides. The overlays are deep-merged
with PyYAML; there are no per-node copies.

Only paths of the vault are used here. Secrets are written by the secrets step, so
every secret variable in the rendered .env is an empty placeholder.
"""
from __future__ import annotations

import copy
from pathlib import Path
from typing import Iterable

import yaml

from .inventory import Inventory, Node, validate
from .secrets import SECRET_NAMES

COMPOSE_DIR = Path(__file__).resolve().parents[2] / "compose"
OPTIONAL_APP_SERVICES = ("searxng", "9router")
PG_PORT, REDIS_PORT, ES_PORT, S3_PORT = 5432, 6379, 9200, 9000
ARCHIVE_BUCKET = "adsiem-archive"
NODE_TLS_DIR = "/etc/adsiem/tls"
META_KEY = "x-adsiem"
BUNDLED_S3_SERVICES = ("minio", "minio-keys")
EXTERNAL_S3_CA = "archive-s3-ca.crt"  # the customer's CA, a vault file copied next to ca.crt
# nginx.prod.conf is the hosted site's config too: besides the default server (this node's
# own certificate, nginx/certs/cert.pem) it has a server block for the public domain that
# loads a Let's Encrypt certificate no installed node has. Installed nodes start nginx
# from a copy without that block; with a non-default https port the copy's HTTP redirect
# also names that port.
HTTPS_REDIRECT = "return 301 https://$host$request_uri;"
NGINX_CONF, NGINX_PORT_CONF = "/etc/nginx/nginx.conf", "/etc/nginx/nginx.adsiem.conf"


def _merge(base: dict, over: dict) -> dict:
    """Deep merge; dicts merge, anything else is replaced, except that lists under a
    ``volumes`` key are appended (so an overlay adds a mount without restating the
    base mounts). A None in the overlay deletes the key."""
    out = copy.deepcopy(base)
    for key, val in over.items():
        if val is None:
            out.pop(key, None)
        elif isinstance(val, dict) and isinstance(out.get(key), dict):
            out[key] = _merge(out[key], val)
        elif key == "volumes" and isinstance(val, list) and isinstance(out.get(key), list):
            out[key] = out[key] + [v for v in copy.deepcopy(val) if v not in out[key]]
        else:
            out[key] = copy.deepcopy(val)
    return out


def _load(name: str) -> dict:
    return yaml.safe_load((COMPOSE_DIR / name).read_text(encoding="utf-8")) or {}


def _node_overlays(inv: Inventory, node: Node) -> list[str]:
    if inv.topology == "single":
        return ["single.yml"]
    return [f"role-{r}.yml" for r in ("data", "app") if r in node.roles]


def _compose_for(inv: Inventory, node: Node, optional: Iterable[str]) -> dict:
    project = _load("base.yml")
    wanted: list[str] = []
    for overlay_name in _node_overlays(inv, node):
        overlay = _load(overlay_name)
        meta = overlay.pop(META_KEY, {})
        wanted += meta.get("services", [])
        wanted += [s for s in meta.get("optional", []) if s in optional]
        if inv.archive_s3:  # the customer's own S3: no bundled MinIO on the data node
            wanted = [s for s in wanted if s not in BUNDLED_S3_SERVICES]
        project = _merge(project, overlay)

    keep = set(wanted)
    services = {n: s for n, s in project["services"].items() if n in keep}
    for svc in services.values():
        dep = svc.get("depends_on")
        if isinstance(dep, list):
            dep = [d for d in dep if d in keep]
        elif isinstance(dep, dict):
            dep = {d: v for d, v in dep.items() if d in keep}
        if dep:
            svc["depends_on"] = dep
        else:
            svc.pop("depends_on", None)
        if svc.get("labels") == {}:
            del svc["labels"]
    project["services"] = services
    if inv.archive_s3 and "app" in node.roles:
        _use_external_s3_ca(services, inv.archive_s3)
    if "nginx" in services:
        https = 443
        if inv.topology == "scale":
            _publish_web_ports(services["nginx"], inv.ports)
            https = inv.ports["https"]
        _start_nginx_from_installed_copy(services["nginx"], https)

    def used(vol: str) -> bool:
        return any(
            isinstance(v, str) and v.split(":")[0] == vol
            for s in services.values() for v in s.get("volumes", [])
        )

    project["volumes"] = {v: (c or {}) for v, c in project.get("volumes", {}).items() if used(v)}
    if not project["volumes"]:
        del project["volumes"]
    return project


def _use_external_s3_ca(services: dict, cfg: dict) -> None:
    """Archive to the customer's S3: the private CA does not sign it. Trust the
    customer's CA when archive.s3.ca_file is set, otherwise the image's system roots."""
    for svc in services.values():
        env = svc.get("environment")
        if not isinstance(env, dict) or "ARCHIVE_S3_CA_BUNDLE" not in env:
            continue
        if cfg.get("ca_file"):
            env["ARCHIVE_S3_CA_BUNDLE"] = f"/tls/{EXTERNAL_S3_CA}"
            svc.setdefault("volumes", []).append(
                f"${{ADSIEM_TLS_DIR:?ADSIEM_TLS_DIR is unset}}/{EXTERNAL_S3_CA}:/tls/{EXTERNAL_S3_CA}:ro")
        else:
            del env["ARCHIVE_S3_CA_BUNDLE"]


def _publish_web_ports(nginx: dict, ports: dict) -> None:
    """Publish nginx's 80 and 443 on the inventory's host ports (default 80 and 443)."""
    nginx["ports"] = [f"{ports['http']}:80", f"{ports['https']}:443"]


# Drops every top-level server block (4-space indent in nginx.prod.conf) that names letsencrypt.
DROP_PUBLIC_DOMAIN = (
    r"awk '/^    server \{/{b=$0;inb=1;next} "
    r"inb{b=b ORS $0; if ($0 ~ /^    \}/){inb=0; if (b !~ /letsencrypt/) print b}; next} "
    r"{print}'"
)


def _start_nginx_from_installed_copy(nginx: dict, https: int) -> None:
    script = f"{DROP_PUBLIC_DOMAIN} {NGINX_CONF}"
    if https != 443:
        redirect = HTTPS_REDIRECT.replace("$host", f"$host:{https}")
        script += f" | sed 's#{HTTPS_REDIRECT}#{redirect}#'"
    script += f" > {NGINX_PORT_CONF} && exec nginx -c {NGINX_PORT_CONF} -g 'daemon off;'"
    nginx["command"] = ["sh", "-c", script.replace("$", "$$")]


def _use_bundle_images(project: dict, tag: str) -> None:
    """Offline bundle: build-only services run the image the bundle loaded, never a build."""
    for name, svc in project["services"].items():
        if "build" in svc:
            del svc["build"]
            svc["image"] = f"adsiem-{name}:{tag}"


def _archive_s3_lines(inv: Inventory, data: str) -> list[str]:
    cfg = inv.archive_s3
    if not cfg:
        return [f"ARCHIVE_S3_ENDPOINT=https://{data}:{S3_PORT}", f"ARCHIVE_S3_BUCKET={ARCHIVE_BUCKET}"]
    lines = [f"ARCHIVE_S3_ENDPOINT={cfg['endpoint']}", f"ARCHIVE_S3_BUCKET={cfg['bucket']}"]
    if cfg.get("region"):
        lines.append(f"ARCHIVE_S3_REGION={cfg['region']}")
    if cfg.get("prefix"):
        lines.append(f"ARCHIVE_S3_PREFIX={cfg['prefix']}")
    return lines


def _env_for(inv: Inventory, node: Node, vault: Path, compose: dict) -> str:
    lines = [
        "# Rendered by adsiem installer. Secret values are filled in by the secrets step.",
        f"ADSIEM_NODE={node.name}",
    ]
    if inv.topology == "single":
        lines += ["ARCHIVE_STORE=local", "ARCHIVE_BACKEND=local"]
    else:
        data = next(n for n in inv.nodes if "data" in n.roles).address
        lines += [
            f"DATABASE_HOSTS={data}:{PG_PORT}",
            f"DATABASE_HOST={data}",
            f"REDIS_URL=redis://{data}:{REDIS_PORT}/0",
            f"DATA_HOST={data}",
            f"ELASTICSEARCH_URL=https://{data}:{ES_PORT}",
            f"ELASTICSEARCH_HOSTS=https://{data}:{ES_PORT}",
            "ARCHIVE_STORE=s3",
            "ARCHIVE_BACKEND=s3",
            *_archive_s3_lines(inv, data),
            # node-local: the deploy step copies this node's vault files here
            f"ADSIEM_TLS_DIR={NODE_TLS_DIR}",
            f"ADSIEM_CA_FILE={NODE_TLS_DIR}/ca.crt",
        ]
        # Empty placeholders, only for the secrets this node's compose file requires
        # (an app node never holds the ES superuser or MinIO root credentials).
        text = yaml.safe_dump(compose)
        lines += [f"{n}=" for n in SECRET_NAMES if f"${{{n}:?" in text]
    return "\n".join(lines) + "\n"


def render(
    inv: Inventory,
    vault: Path,
    out: Path,
    *,
    optional: Iterable[str] = (),
    bundle_tag: str | None = None,
) -> dict[str, Path]:
    """Write ``<out>/<node>/docker-compose.yml`` and ``.env`` for every node.

    ``optional`` names the opt-in app services (searxng, 9router) to include on
    app nodes; both are off by default. ``bundle_tag`` (set when installing from an
    offline bundle) swaps every ``build:`` for the bundle's adsiem-<service>:<tag> image.
    """
    errors = validate(inv)
    if errors:
        raise ValueError("invalid inventory: " + "; ".join(errors))
    optional = tuple(optional)
    unknown = set(optional) - set(OPTIONAL_APP_SERVICES)
    if unknown:
        raise ValueError(f"not optional services: {', '.join(sorted(unknown))}")

    result: dict[str, Path] = {}
    for node in inv.nodes:
        d = Path(out) / node.name
        d.mkdir(parents=True, exist_ok=True)
        compose = _compose_for(inv, node, optional)
        if bundle_tag:
            _use_bundle_images(compose, bundle_tag)
        (d / "docker-compose.yml").write_text(
            yaml.safe_dump(compose, sort_keys=False, width=1000), encoding="utf-8"
        )
        (d / ".env").write_text(_env_for(inv, node, Path(vault), compose), encoding="utf-8")
        result[node.name] = d
    return result
