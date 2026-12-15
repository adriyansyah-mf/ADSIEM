import re
from app.core.compliance.mapping import (
    FRAMEWORKS,
    catalog,
    controls_for_alert,
    derived_controls,
    explicit_controls,
    normalize_nist,
)


def test_normalize_nist():
    assert normalize_nist("ac-2(4)") == "AC-2"
    assert normalize_nist("AU-9") == "AU-9"
    assert normalize_nist("") is None and normalize_nist("xx") is None


def test_explicit_tags_parsed_case_insensitive():
    got = explicit_controls(["attack.t1070", "PCI_DSS.10.2.1.2", "iso27001.a.8.15", "nist.au-9"])
    assert got["pci_dss"] == {"10.2.1.2"} and got["iso27001"] == {"A.8.15"} and got["nist_800_53"] == {"AU-9"}


def test_unknown_explicit_ids_dropped():
    got = explicit_controls(["pci_dss.99.9", "nist.", "iso27001.a.99.1"])
    assert all(not s for s in got.values())


def test_subtechnique_falls_back_to_parent():
    # a sub-technique with no CTID row of its own falls back to its parent
    assert derived_controls(["T1059.099"])["nist_800_53"] == derived_controls(["T1059"])["nist_800_53"] != set()
    # one with its own row uses the exact row
    assert derived_controls(["T1059.001"])["nist_800_53"] != set()


def test_derived_reaches_all_frameworks():
    got = derived_controls(["T1110"])
    assert "AC-7" in got["nist_800_53"] and got["iso27001"] and "8.3.4" in got["pci_dss"]


def test_technique_shapes():
    base = derived_controls(["T1110"])
    assert derived_controls(["T1110 - Brute Force"]) == base
    assert derived_controls([{"id": "t1110", "name": "x"}]) == base
    assert derived_controls([{"name": "no id"}, "garbage", 5]) == derived_controls([])


def test_explicit_wins():
    got = controls_for_alert(["T1110"], ["pci_dss.8.3.4"])
    assert got["pci_dss"]["8.3.4"] == "explicit"


def test_no_input():
    assert controls_for_alert(None, None) == {"pci_dss": {}, "iso27001": {}, "nist_800_53": {}}


def test_frameworks_and_catalog():
    assert FRAMEWORKS["pci_dss"] == {"name": "PCI DSS", "version": "4.0.1"}
    assert FRAMEWORKS["nist_800_53"]["version"] == "Rev. 5"
    assert "controls" in catalog("iso27001")


def test_ctid_targets_in_catalog():
    import json
    from pathlib import Path

    p = Path(__file__).resolve().parents[2] / "server-api/app/core/compliance/attack_to_nist.json"
    mp = json.loads(p.read_text(encoding="utf-8"))["map"]
    nist = catalog("nist_800_53")["controls"]
    assert mp and all(n in nist for v in mp.values() for n in v)


def test_alert_detail_schema_has_compliance():
    from app.schemas.schemas import AlertDetailOut

    assert AlertDetailOut.model_fields["compliance"].default == {}


def test_controls_for_alert_keys_sorted_naturally():
    res = controls_for_alert([{"id": "T1110"}, {"id": "T1078"}], ["nist.ac-2", "nist.ac-10", "nist.ac-3"])
    keys = list(res["nist_800_53"])
    assert keys == sorted(keys, key=lambda c: [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", c) if p])
    assert keys.index("AC-2") < keys.index("AC-10")
