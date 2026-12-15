from datetime import datetime, timedelta, timezone

import pytest

from app.core.compliance.mapping import catalog
from app.services.compliance import AlertRow, RuleRow, control_detail, summarize

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _alert(i="a1", techniques=None, rule_id=None, created=NOW):
    return AlertRow(id=i, title=f"t{i}", severity="high", created_at=created,
                    mitre_techniques=techniques or [], rule_id=rule_id)


def _rule(i="r1", tags=None, mitre=None, enabled=True):
    return RuleRow(id=i, title=f"rule {i}", source="sigma", is_enabled=enabled,
                   tags=tags or [], mitre_tags=mitre or [])


def _ctl(summary, cid):
    for g in summary["groups"]:
        for c in g["controls"]:
            if c["id"] == cid:
                return c
    raise AssertionError(cid)


def test_summary_lists_all_catalog_controls():
    s = summarize("pci_dss", [], [], 30)
    assert s["totals"]["controls_total"] == len(catalog("pci_dss")["controls"])
    assert s["totals"]["controls_with_activity"] == 0
    assert s["name"] == "PCI DSS" and s["version"] == "4.0.1"
    assert _ctl(s, "8.3.4")["basis"] is None


def test_alert_without_rule_maps_via_techniques():
    s = summarize("pci_dss", [_alert(techniques=["T1110"])], [], 30)
    c = _ctl(s, "8.3.4")
    assert c["alerts"] == 1 and c["basis"] == "derived"
    assert s["totals"]["alerts_mapped"] == 1


def test_technique_entry_shapes():
    for t in (["T1110 - Brute Force"], [{"id": "T1110"}]):
        s = summarize("nist_800_53", [_alert(techniques=t)], [], 30)
        assert _ctl(s, "AC-7")["alerts"] == 1


def test_explicit_and_derived_become_both():
    rule = _rule("r1", tags=["pci_dss.8.3.4"], enabled=False)
    a = _alert("a", rule_id="r1")
    b = _alert("b", techniques=["T1110"])
    s = summarize("pci_dss", [a, b], [rule], 30)
    c = _ctl(s, "8.3.4")
    assert c["alerts"] == 2 and c["basis"] == "both"


def test_disabled_rules_not_counted():
    s = summarize("pci_dss", [], [_rule(tags=["pci_dss.8.3.4"], enabled=False)], 30)
    assert _ctl(s, "8.3.4")["rules"] == 0
    s = summarize("pci_dss", [], [_rule(tags=["pci_dss.8.3.4"])], 30)
    c = _ctl(s, "8.3.4")
    assert c["rules"] == 1 and c["basis"] == "explicit"
    assert s["totals"]["controls_with_rules"] >= 1


def test_detail_newest_first_and_limit():
    alerts = [_alert(f"a{i}", ["T1110"], created=NOW + timedelta(minutes=i)) for i in range(60)]
    d = control_detail("pci_dss", "8.3.4", alerts, [])
    assert len(d["alerts"]) == 50
    assert d["alerts"][0]["id"] == "a59"
    assert d["control"]["id"] == "8.3.4"


def test_unknown_framework_and_control_raise_keyerror():
    with pytest.raises(KeyError):
        summarize("nope", [], [], 30)
    with pytest.raises(KeyError):
        control_detail("nope", "x", [], [])
    with pytest.raises(KeyError):
        control_detail("pci_dss", "99.99.99", [], [])
