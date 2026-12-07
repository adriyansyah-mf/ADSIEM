from pathlib import Path

import pytest
import yaml

from adsiem_installer.inventory import Inventory, Node, validate
from adsiem_installer.render import render

GOLDEN = Path(__file__).parent / "golden" / "single-services.yml"
DATA_SET = {"postgres", "redis", "elasticsearch", "minio", "es-users", "minio-keys"}
APP_SET = {
    "nginx", "dashboard", "server-api", "worker", "syslog-receiver",
    "netflow-collector", "geoip-init", "package-builder", "backup-upload",
}
ONE_SHOT = {"geoip-init", "package-builder", "es-users", "minio-keys"}  # restart "no": others wait on service_completed_successfully


def single_inv():
    return Inventory("single", [Node("node1", "192.0.2.10", frozenset({"data", "app"}))])


def scale_inv(app_nodes=1):
    nodes = [Node("node1", "192.0.2.10", frozenset({"data"}))]
    for i in range(app_nodes):
        nodes.append(Node(f"node{i + 2}", f"192.0.2.{20 + i}", frozenset({"app"})))
    return Inventory("scale", nodes)


def services(path):
    return yaml.safe_load((path / "docker-compose.yml").read_text())["services"]


def env_file(path):
    out = {}
    for line in (path / ".env").read_text().splitlines():
        if line and not line.startswith("#"):
            k, _, v = line.partition("=")
            out[k] = v
    return out


def normalize(svc):
    n = {}
    for key in ("image", "build", "restart", "healthcheck", "profiles"):
        if key in svc:
            n[key] = svc[key]
    for key in ("command", "entrypoint", "deploy", "labels", "networks", "user",
                "cap_add", "hostname", "environment"):
        if key in svc:
            n[key] = svc[key]
    for key in ("ports", "volumes"):
        if key in svc:
            n[key] = sorted(svc[key])
    if "depends_on" in svc:
        dep = svc["depends_on"]
        n["depends_on"] = (
            {d: "service_started" for d in dep} if isinstance(dep, list)
            else {d: (v if isinstance(v, str) else v["condition"]) for d, v in dep.items()}
        )
    return n


def test_inventories_are_valid():
    assert validate(single_inv()) == []
    assert validate(scale_inv()) == []


def test_single_matches_golden_service_map(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    got = {name: normalize(s) for name, s in services(out["node1"]).items()}
    want = {name: normalize(s) for name, s in yaml.safe_load(GOLDEN.read_text()).items()}
    assert set(got) == set(want)
    for name in want:
        assert got[name] == want[name], name


def test_single_has_no_minio_or_sentinel(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    text = (out["node1"] / "docker-compose.yml").read_text().lower()
    assert "minio" not in text and "sentinel" not in text


def test_watchtower_present_in_single(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    assert "watchtower" in (out["node1"] / "docker-compose.yml").read_text()


@pytest.mark.parametrize("optional", [(), ("searxng", "9router")])
def test_watchtower_absent_from_every_scale_file(tmp_path, optional):
    out = render(scale_inv(2), Path("/v"), tmp_path / "out", optional=optional)
    for d in out.values():
        for f in d.iterdir():
            assert "watchtower" not in f.read_text().lower(), f


def test_scale_data_node_services(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out")
    assert set(services(out["node1"])) == DATA_SET


def test_scale_app_node_services_default(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out")
    assert set(services(out["node2"])) == APP_SET


def test_scale_app_node_optional_services(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out", optional=("searxng", "9router"))
    assert set(services(out["node2"])) == APP_SET | {"searxng", "9router"}


def test_unknown_optional_service_rejected(tmp_path):
    with pytest.raises(ValueError):
        render(scale_inv(), tmp_path / "vault", tmp_path / "out", optional=("redis",))


def test_scale_env_uses_data_node_address(tmp_path):
    out = render(scale_inv(2), tmp_path / "vault", tmp_path / "out")
    for name in ("node2", "node3"):
        env = env_file(out[name])
        assert env["DATABASE_HOSTS"] == "192.0.2.10:5432"
        assert env["REDIS_URL"].startswith("redis://192.0.2.10:6379")
        assert env["ELASTICSEARCH_HOSTS"] == "https://192.0.2.10:9200"
        assert env["ARCHIVE_STORE"] == "s3"
        assert "192.0.2.10" in env["ARCHIVE_S3_ENDPOINT"]
    assert env_file(out["node1"])["ARCHIVE_STORE"] == "s3"


def test_scale_app_services_receive_data_hosts(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out", optional=("searxng", "9router"))
    svcs = services(out["node2"])
    for name in ("server-api", "worker", "syslog-receiver", "netflow-collector"):
        env = svcs[name]["environment"]
        assert "${DATABASE_HOSTS" in env["DATABASE_HOSTS"], name
        assert "@postgres" not in env["DATABASE_URL"], name
    for name in ("server-api", "worker"):
        assert "${ELASTICSEARCH_HOSTS" in svcs[name]["environment"]["ELASTICSEARCH_HOSTS"], name
    import re
    for d in out.values():
        text = (d / "docker-compose.yml").read_text() + (d / ".env").read_text()
        assert not re.search(r"@postgres[:/]", text), d


def test_env_has_no_vault_path(tmp_path):
    out = render(scale_inv(), Path("/v"), tmp_path / "out")
    for d in out.values():
        assert "VAULT" not in (d / ".env").read_text()


def test_single_env_archive_local(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    env = env_file(out["node1"])
    assert env["ARCHIVE_STORE"] == "local"
    assert env["ARCHIVE_BACKEND"] == "local"


def test_env_holds_no_secret_values(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out")
    for d in out.values():
        for line in (d / ".env").read_text().splitlines():
            key = line.partition("=")[0]
            if any(w in key for w in ("PASSWORD", "SECRET", "_KEY", "TOKEN")):
                assert line.partition("=")[2] == "", line


def test_render_does_not_need_vault_contents(tmp_path):
    vault = tmp_path / "does-not-exist"
    render(scale_inv(), vault, tmp_path / "out")
    assert not vault.exists()


@pytest.mark.parametrize("inv", [single_inv(), scale_inv(2)], ids=["single", "scale"])
def test_restart_and_depends_on_stay_on_node(tmp_path, inv):
    out = render(inv, tmp_path / "vault", tmp_path / "out", optional=("searxng", "9router"))
    for name, d in out.items():
        svcs = services(d)
        for sname, svc in svcs.items():
            want = "no" if sname in ONE_SHOT else "unless-stopped"
            assert svc.get("restart") == want, (name, sname)
            for dep in normalize(svc).get("depends_on", {}):
                assert dep in svcs, (name, sname, dep)


def test_top_level_volumes_only_those_used(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out")
    data = yaml.safe_load((out["node1"] / "docker-compose.yml").read_text())
    assert set(data["volumes"]) == {"postgres_data", "redis_data", "es_data", "minio_data"}
    app = yaml.safe_load((out["node2"] / "docker-compose.yml").read_text())
    assert set(app["volumes"]) == {"agent_packages"}
    assert "x-adsiem" not in app


def test_node_with_both_roles_in_scale(tmp_path):
    inv = Inventory("scale", [
        Node("node1", "192.0.2.10", frozenset({"data", "app"})),
        Node("node2", "192.0.2.11", frozenset({"app"})),
    ])
    out = render(inv, tmp_path / "vault", tmp_path / "out")
    assert set(services(out["node1"])) == DATA_SET | APP_SET


def test_invalid_inventory_refused(tmp_path):
    bad = Inventory("scale", [Node("node1", "192.0.2.10", frozenset({"app"}))])
    with pytest.raises(ValueError):
        render(bad, tmp_path / "vault", tmp_path / "out")


def _build_only(path):
    return {n for n, s in services(path).items() if s.get("build")}


def test_bundle_tag_replaces_build_with_bundle_image(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out", bundle_tag="1.2.3")
    svcs = services(out["node1"])
    assert not any("build" in s for s in svcs.values())
    for name in ("server-api", "worker", "dashboard", "package-builder", "syslog-receiver"):
        assert svcs[name]["image"] == f"adsiem-{name}:1.2.3"


def test_bundle_tag_keeps_declared_images_and_covers_scale(tmp_path):
    out = render(scale_inv(), tmp_path / "vault", tmp_path / "out", bundle_tag="1.2.3")
    for node in out.values():
        svcs = services(node)
        assert not any("build" in s for s in svcs.values())
    assert services(out["node1"])["postgres"]["image"] == "pgvector/pgvector:pg16"


def test_without_bundle_tag_build_is_kept(tmp_path):
    out = render(single_inv(), tmp_path / "vault", tmp_path / "out")
    assert "server-api" in _build_only(out["node1"])
