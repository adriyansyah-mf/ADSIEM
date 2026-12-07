import json
import re
from pathlib import Path

import yaml

from adsiem_installer import cli as cli_mod
from test_cli import GOOD, _bundle, write_inv

UP = Path(__file__).resolve().parents[2] / "installer" / "ansible" / "upgrade.yml"


def plays():
    return yaml.safe_load(UP.read_text(encoding="utf-8"))


def play(name_part):
    return next(p for p in plays() if name_part in p["name"].lower())


def test_parses_and_app_play_is_serial_one():
    app = play("app nodes")
    assert app["hosts"] == "app" and app["serial"] == 1
    assert app.get("any_errors_fatal") is True


def test_waits_for_healthy_before_next_host():
    t = UP.read_text()
    assert re.search(r"until: >-\n\s+node_ps\.stdout \| trim != ''", t)
    assert "difference(['healthy', ''])" in t
    assert "retries: 60" in t
    app = play("app nodes")
    tasks = yaml.dump(app["tasks"])
    assert "until" in tasks  # the wait lives inside the serial play, so it gates the next host


def test_migrations_only_on_first_app_node_before_restart():
    t = UP.read_text()
    assert t.count("inventory_hostname == groups['app'][0]") >= 1
    first = t.index("inventory_hostname == groups['app'][0]")
    assert first < t.index("Start the remaining app services")
    assert "up -d server-api" in t


def test_data_play_conditional_on_image_change():
    t = UP.read_text()
    assert "data_images_changed | bool" in t
    assert t.index("Data node") < t.index("App nodes")
    names = [p["name"].lower() for p in plays()]
    assert [n for n in names if "data" in n or "app" in n][:2] == [
        next(n for n in names if "data" in n), next(n for n in names if "app nodes" in n)]


def test_data_play_restarts_one_store_at_a_time():
    t = UP.read_text()
    assert "store.yml" in t and "loop: \"{{ stores }}\"" in t


def test_upgrade_verifies_bundle_before_runner(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    inv = write_inv(tmp_path, {"topology": "scale", "nodes": [
        {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
        {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]})
    rc = cli_mod.main(["upgrade", str(_bundle(tmp_path, tamper=True)),
                       "--inventory", str(inv), "--vault", str(tmp_path / "v")])
    assert rc == 1 and not calls


def test_upgrade_runs_upgrade_playbook_with_tag(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    inv = _scale_inv(tmp_path)
    rc = cli_mod.main(["upgrade", str(_bundle(tmp_path)),
                       "--inventory", str(inv), "--vault", str(tmp_path / "v")])
    assert rc == 0
    argv = calls[0]
    assert argv[-1].endswith("upgrade.yml")
    assert json.loads(argv[argv.index("-e") + 1])["bundle_tag"] == "1.2.3"


# ---- review round 1 ----
def _scale_inv(tmp_path):
    return write_inv(tmp_path, {"topology": "scale", "nodes": [
        {"name": "node1", "address": "192.0.2.10", "roles": ["data"]},
        {"name": "node2", "address": "192.0.2.11", "roles": ["app"]}]})


def test_data_restart_requires_restart_data_var():
    t = UP.read_text()
    assert re.search(r"when: \(?restart_data \| default\(false\) \| bool\)? and data_images_changed \| bool", t) \
        or re.search(r"restart_data \| default\(false\) \| bool", t)
    assert "data stores not restarted; use --restart-data to apply store image changes" in t


def test_upgrade_default_does_not_pass_restart_data(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    inv = _scale_inv(tmp_path)
    assert cli_mod.main(["upgrade", str(_bundle(tmp_path)), "--inventory", str(inv),
                         "--vault", str(tmp_path / "v")]) == 0
    extra = json.loads(calls[0][calls[0].index("-e") + 1])
    assert extra.get("restart_data") is not True


def test_upgrade_flag_passes_restart_data(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a[0]) or 0)
    inv = _scale_inv(tmp_path)
    assert cli_mod.main(["upgrade", str(_bundle(tmp_path)), "--restart-data", "--inventory", str(inv),
                         "--vault", str(tmp_path / "v")]) == 0
    extra = json.loads(calls[0][calls[0].index("-e") + 1])
    assert extra["restart_data"] is True


def test_upgrade_refuses_single(tmp_path, monkeypatch, capsys):
    calls = []
    monkeypatch.setattr(cli_mod.subprocess, "call", lambda *a, **k: calls.append(a) or 0)
    inv = write_inv(tmp_path, GOOD)
    rc = cli_mod.main(["upgrade", str(_bundle(tmp_path)), "--inventory", str(inv),
                       "--vault", str(tmp_path / "v")])
    assert rc == 1 and not calls
    assert "upgrade needs topology scale" in capsys.readouterr().err
