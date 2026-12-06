# tests/worker/test_cpe_match.py
"""Name-to-CPE matching, version comparison and overrides (pure functions)."""
import os

from worker.cpe_match import (
    CpeRow,
    apply_override,
    load_overrides,
    match_software,
    normalise,
    version_in_range,
    version_key,
)

OVERRIDES = os.path.join(os.path.dirname(__file__), "../../worker/worker/cpe_overrides.yaml")


def row(vendor, product, version="*", update="*", si=None, se=None, ei=None, ee=None, cve="CVE-1"):
    return CpeRow(vendor, product, version, update, si, se, ei, ee, cve)


def index_of(*rows):
    idx = {}
    for r in rows:
        idx.setdefault((r.vendor, r.product), []).append(r)
    return idx


# --- normalise -----------------------------------------------------------

def test_normalise_drops_arch_and_version():
    toks = normalise("7-Zip 23.01 (x64)")
    assert toks == ["7", "zip"]


def test_normalise_noise():
    assert normalise("Mozilla Firefox 120.0 (x64 en-US)") == ["mozilla", "firefox"]
    assert normalise("Foo Bar 64-bit") == ["foo", "bar"]
    assert normalise("Foo x86_64") == ["foo"]


# --- version_key ---------------------------------------------------------

def test_version_key_epoch_orders_above():
    assert version_key("1:2.3-4") > version_key("2.3")


def test_version_key_prerelease_below_release():
    assert version_key("2.0b1") < version_key("2.0")
    assert version_key("2.0") < version_key("2.0.1")
    assert version_key("1.10") > version_key("1.9")
    assert version_key("2.0") == version_key("2.0.0")


def test_version_key_garbage():
    assert version_key("garbage!!") is None
    assert version_key("") is None


def test_version_in_range_unparseable_host():
    assert version_in_range("garbage!!", row("a", "b", "*")) is False


def test_version_in_range_bounds():
    r = row("a", "b", si="1.0", ee="2.0")
    assert version_in_range("1.5", r)
    assert version_in_range("1.0", r)
    assert not version_in_range("2.0", r)
    assert not version_in_range("0.9", r)
    assert version_in_range("5", row("a", "b"))  # no bounds: every version
    assert not version_in_range("1.0", row("a", "b", se="1.0"))
    assert version_in_range("1.0", row("a", "b", ei="1.0"))


def test_version_in_range_exact_and_update():
    assert version_in_range("8.8.15", row("z", "p", "8.8.15"))
    assert not version_in_range("8.8.16", row("z", "p", "8.8.15"))
    r = row("z", "p", "8.8.15", update="p45")
    assert version_in_range("8.8.15", r, host_update="p45")
    assert not version_in_range("8.8.15", r, host_update="p44")
    assert not version_in_range("8.8.15", r)


# --- match_software ------------------------------------------------------

def test_chrome_high():
    idx = index_of(row("google", "chrome", ee="131.0", cve="CVE-C"))
    m = match_software("Google Chrome", "130.0.6723.70", idx)
    assert [(x.cve_id, x.confidence, x.fixed) for x in m] == [("CVE-C", "high", "131.0")]


def test_fixed_none_for_exact_match():
    idx = index_of(row("google", "chrome", version="130.0.6723.70", cve="CVE-E"))
    m = match_software("Google Chrome", "130.0.6723.70", idx)
    assert [(x.cve_id, x.fixed) for x in m] == [("CVE-E", None)]


def test_low_without_vendor_when_long_and_single_vendor():
    idx = index_of(row("igor_pavlov", "7-zip", ee="24.0", cve="CVE-7"))
    m = match_software("7-Zip 23.01 (x64)", "23.01", idx)
    assert [(x.cve_id, x.confidence) for x in m] == [("CVE-7", "low")]


def test_short_product_not_matched():
    idx = index_of(row("acme", "tool", ee="9"))  # 4 chars
    assert match_software("Some Tool", "1.0", idx) == []


def test_generic_client_not_matched():
    # "client" is long enough, but is shared by many vendors in the real index
    idx = index_of(row("acme", "client", ee="9"), row("other", "client", ee="9"))
    assert match_software("Cool Client", "1.0", idx) == []


def test_product_shared_by_vendors_without_evidence_not_matched():
    idx = index_of(row("acme", "toolbox", ee="9"), row("other", "toolbox", ee="9"))
    assert match_software("Toolbox", "1.0", idx) == []


def test_shared_product_with_vendor_evidence_is_high():
    idx = index_of(row("acme", "toolbox", ee="9", cve="CVE-A"), row("other", "toolbox", ee="9", cve="CVE-O"))
    m = match_software("Acme Toolbox", "1.0", idx)
    assert [(x.cve_id, x.confidence) for x in m] == [("CVE-A", "high")]


def test_longest_product_wins():
    idx = index_of(
        row("acme", "studio", ee="9", cve="CVE-S"),
        row("acme", "studio_code", ee="9", cve="CVE-SC"),
    )
    m = match_software("Acme Studio Code", "1.0", idx)
    assert [x.cve_id for x in m] == ["CVE-SC"]


def test_out_of_range_version_not_matched():
    idx = index_of(row("google", "chrome", ee="131.0"))
    assert match_software("Google Chrome", "132.0", idx) == []


# --- overrides -----------------------------------------------------------

def test_override_zimbra_patch():
    rules = load_overrides(OVERRIDES)
    o = apply_override(rules, "zimbra-patch", "8.8.15.1701429424.p45-1.r8")
    assert o.ignore is False
    assert o.version == "8.8.15"
    assert o.update == "p45"
    assert o.cpes == [
        ("zimbra", "collaboration"),
        ("synacor", "zimbra_collaboration_suite"),
        ("zimbra", "zimbra"),
    ]


def test_override_zimbra_core_no_update():
    o = apply_override(load_overrides(OVERRIDES), "zimbra-core", "8.8.15.1701429424.p45-1.r8")
    assert o.version == "8.8.15"
    assert o.update is None
    assert len(o.cpes) == 3


def test_override_zimbra_other_ignored():
    o = apply_override(load_overrides(OVERRIDES), "zimbra-foo", "1.2.3")
    assert o.ignore is True
    assert apply_override(load_overrides(OVERRIDES), "openssl", "1.1.1") is None


def test_match_software_via_override_dedups_and_is_high():
    idx = index_of(
        row("zimbra", "collaboration", "8.8.15", "p45", cve="CVE-Z"),
        row("synacor", "zimbra_collaboration_suite", "8.8.15", "p45", cve="CVE-Z"),
        row("zimbra", "zimbra", "8.8.15", "p44", cve="CVE-OLD"),
    )
    m = match_software("zimbra-patch", "8.8.15.1701429424.p45-1.r8", idx)
    assert [(x.cve_id, x.confidence) for x in m] == [("CVE-Z", "high")]
    assert match_software("zimbra-foo", "8.8.15", idx) == []


def test_single_vendor_generic_product_never_matched():
    for prod in ("client", "server", "library", "plugin"):
        idx = index_of(row("acme", prod, ee="9"))
        assert match_software("Acme " + prod.title(), "1.0", idx) == []
