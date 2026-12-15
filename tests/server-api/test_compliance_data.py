import json
from pathlib import Path

import pytest

DATA = Path(__file__).resolve().parents[2] / "server-api/app/core/compliance"
FILES = ("controls.json", "nist_to_iso27001.json", "nist_to_pci.json")


def _load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", FILES)
def test_meta_present(name):
    meta = _load(name)["_meta"]
    for key in ("source", "version", "license", "retrieved"):
        assert meta.get(key), f"{name} _meta missing {key}"


@pytest.mark.parametrize("name,fw", [("nist_to_iso27001.json", "iso27001"), ("nist_to_pci.json", "pci_dss")])
def test_targets_exist(name, fw):
    controls = _load("controls.json")
    mp = _load(name)["map"]
    nist = controls["nist_800_53"]["controls"]
    targets = controls[fw]["controls"]
    for k, vals in mp.items():
        assert k in nist, f"{name}: unknown NIST key {k}"
        assert vals == sorted(set(vals)), f"{name}: {k} not sorted/deduped"
        for v in vals:
            assert v in targets, f"{name}: {k} -> unknown {v}"


def test_groups_exist():
    controls = _load("controls.json")
    for fw in ("pci_dss", "iso27001", "nist_800_53"):
        gids = {g["id"] for g in controls[fw]["groups"]}
        for cid, c in controls[fw]["controls"].items():
            assert c["group"] in gids, f"{fw} {cid} group {c['group']}"


def test_iso_annex_a_complete():
    assert len(_load("controls.json")["iso27001"]["controls"]) == 93
