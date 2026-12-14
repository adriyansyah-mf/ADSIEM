"""Render a scale inventory into the native (systemd) environment of every node.

The Docker renderer (render.py) writes a compose project per node; the native one
writes what installer/native/install.sh reads instead:

    <out>/<node>/adsiem.env       shared by every ADSIEM unit on the node
    <out>/<node>/server-api.env   app nodes: server-api's own Elasticsearch account
    <out>/<node>/worker.env       app nodes: the worker's (also syslog/netflow)

Like render.py, no secret value is written here: a secret appears as ``${NAME}``
and the deploy step (roles/native) substitutes the vault value on the way to the
node. systemd's EnvironmentFile does no interpolation, so a URL that embeds a
password carries the placeholder inside it.
"""
from __future__ import annotations

from pathlib import Path

from .inventory import Inventory, Node, validate
from .render import ARCHIVE_BUCKET, ES_PORT, PG_PORT, REDIS_PORT, S3_PORT

TLS_DIR = "/etc/adsiem/tls"
CA = f"{TLS_DIR}/ca.crt"
EXTERNAL_S3_CA = f"{TLS_DIR}/archive-s3-ca.crt"


def _ph(name: str) -> str:
    return "${" + name + "}"


def _data_lines(inv: Inventory, node: Node, data: str) -> list[str]:
    lines = [
        "POSTGRES_DB=soc_platform",
        "POSTGRES_USER=soc",
        f"POSTGRES_PASSWORD={_ph('POSTGRES_PASSWORD')}",
        f"REDIS_PASSWORD={_ph('REDIS_PASSWORD')}",
        "REDIS_MAXMEMORY=1536mb",
        f"ELASTIC_PASSWORD={_ph('ELASTIC_PASSWORD')}",
        f"ES_SERVER_API_PASSWORD={_ph('ES_SERVER_API_PASSWORD')}",
        f"ES_WORKER_PASSWORD={_ph('ES_WORKER_PASSWORD')}",
        "ES_HEAP=1g",
        f"DATA_HOST={data}",
    ]
    if not inv.archive_s3:  # the bundled MinIO and the app nodes' access key
        lines += [
            f"MINIO_ROOT_USER={_ph('MINIO_ROOT_USER')}",
            f"MINIO_ROOT_PASSWORD={_ph('MINIO_ROOT_PASSWORD')}",
            f"ARCHIVE_S3_ACCESS_KEY={_ph('ARCHIVE_S3_ACCESS_KEY')}",
            f"ARCHIVE_S3_SECRET_KEY={_ph('ARCHIVE_S3_SECRET_KEY')}",
        ]
    return lines


def _archive_lines(inv: Inventory, data: str) -> list[str]:
    cfg = inv.archive_s3
    lines = ["ARCHIVE_STORE=s3", "ARCHIVE_BACKEND=s3"]
    if cfg:
        lines += [f"ARCHIVE_S3_ENDPOINT={cfg['endpoint']}", f"ARCHIVE_S3_BUCKET={cfg['bucket']}"]
        if cfg.get("region"):
            lines.append(f"ARCHIVE_S3_REGION={cfg['region']}")
        if cfg.get("prefix"):
            lines.append(f"ARCHIVE_S3_PREFIX={cfg['prefix']}")
        if cfg.get("ca_file"):
            lines.append(f"ARCHIVE_S3_CA_BUNDLE={EXTERNAL_S3_CA}")
    else:
        lines += [f"ARCHIVE_S3_ENDPOINT=https://{data}:{S3_PORT}", f"ARCHIVE_S3_BUCKET={ARCHIVE_BUCKET}",
                  f"ARCHIVE_S3_CA_BUNDLE={CA}"]
    return lines + [f"ARCHIVE_S3_ACCESS_KEY={_ph('ARCHIVE_S3_ACCESS_KEY')}",
                    f"ARCHIVE_S3_SECRET_KEY={_ph('ARCHIVE_S3_SECRET_KEY')}"]


def _app_lines(inv: Inventory, data: str) -> list[str]:
    return [
        "POSTGRES_DB=soc_platform",
        "POSTGRES_USER=soc",
        f"DATABASE_URL=postgresql+asyncpg://soc:{_ph('POSTGRES_PASSWORD')}@{data}:{PG_PORT}/"
        "soc_platform?sslmode=verify-full",
        f"DATABASE_HOSTS={data}:{PG_PORT}",
        f"PGSSLROOTCERT={CA}",
        f"REDIS_URL=redis://:{_ph('REDIS_PASSWORD')}@{data}:{REDIS_PORT}/0",
        f"ELASTICSEARCH_URL=https://{data}:{ES_PORT}",
        f"ELASTICSEARCH_HOSTS=https://{data}:{ES_PORT}",
        f"ELASTICSEARCH_CA_CERTS={CA}",
        *_archive_lines(inv, data),
        f"JWT_SECRET={_ph('JWT_SECRET')}",
        f"AGENT_ENROLLMENT_TOKEN={_ph('AGENT_ENROLLMENT_TOKEN')}",
        f"NINEROUTER_JWT_SECRET={_ph('NINEROUTER_JWT_SECRET')}",
        f"NINEROUTER_INITIAL_PASSWORD={_ph('NINEROUTER_INITIAL_PASSWORD')}",
        f"NINEROUTER_API_KEY_SECRET={_ph('NINEROUTER_API_KEY_SECRET')}",
        f"HTTP_PORT={inv.ports['http']}",
        f"HTTPS_PORT={inv.ports['https']}",
    ]


def _client_env(user: str, vault_key: str) -> str:
    # Only a placeholder is written; the value comes from the vault at install time.
    return f"ELASTICSEARCH_USERNAME={user}\nELASTICSEARCH_PASSWORD={_ph(vault_key)}\n"


def render_native(inv: Inventory, out: Path) -> dict[str, Path]:
    """Write the native env files of every node of a scale inventory under ``out``."""
    errors = validate(inv)
    if errors:
        raise ValueError("invalid inventory: " + "; ".join(errors))
    if inv.topology != "scale":
        raise ValueError("render_native is for topology scale; a single node runs "
                         "installer/native/install.sh, which writes its own environment")
    data = next(n for n in inv.nodes if "data" in n.roles).address
    result: dict[str, Path] = {}
    for node in inv.nodes:
        d = Path(out) / node.name
        d.mkdir(parents=True, exist_ok=True)
        lines = ["# Rendered by adsiem installer (runtime native). ${NAME} is filled from the vault.",
                 "ADSIEM_RUNTIME=native", f"ADSIEM_NODE={node.name}"]
        if "data" in node.roles:
            lines += _data_lines(inv, node, data)
        if "app" in node.roles:
            lines += [ln for ln in _app_lines(inv, data) if ln.split("=", 1)[0] not in
                      {x.split("=", 1)[0] for x in lines}]
            (d / "server-api.env").write_text(_client_env("server-api", "ES_SERVER_API_PASSWORD"), encoding="utf-8")
            (d / "worker.env").write_text(_client_env("worker", "ES_WORKER_PASSWORD"), encoding="utf-8")
        (d / "adsiem.env").write_text("\n".join(lines) + "\n", encoding="utf-8")
        result[node.name] = d
    return result
