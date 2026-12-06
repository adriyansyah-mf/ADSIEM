"""NVD side of the vulnerability scan without a database: which installed
software is looked up, the Zimbra core/patch rule, and the KEV filter."""
from types import SimpleNamespace

from worker import vuln_scan
from worker.cpe_match import CpeRow


def _index(*rows):
    out = {}
    for r in rows:
        out.setdefault((r.vendor, r.product), []).append(r)
    return out


def _snap(os_name, packages):
    return SimpleNamespace(os_name=os_name, packages=packages)


CHROME = CpeRow("google", "chrome", "*", "*", end_excl="131.0", cve_id="CVE-1")
ZIMBRA = CpeRow("zimbra", "collaboration", "8.8.15", "p45", cve_id="CVE-2")
ZIMBRA_CORE = CpeRow("zimbra", "collaboration", "8.8.15", "*", cve_id="CVE-3")
OPENSSL = CpeRow("openssl", "openssl", "*", "*", end_excl="1.1.1l", cve_id="CVE-4")


def test_windows_programs_with_a_version_are_matched():
    snap = _snap("Windows 11 Pro", [
        {"name": "Google Chrome", "version": "130.0.6723.70", "source": "windows"},
        {"name": "Google Chrome Beta", "version": "", "source": "windows"},
    ])
    hits = vuln_scan.nvd_matches(snap, _index(CHROME), [])
    assert [(n, v, m.cve_id, m.confidence, m.fixed) for n, v, m in hits] == [
        ("Google Chrome", "130.0.6723.70", "CVE-1", "high", "131.0")]


def test_linux_only_override_packages_are_matched():
    snap = _snap("Rocky Linux", [
        {"name": "openssl", "version": "1.1.1k", "source": "rpm"},
        {"name": "zimbra-patch", "version": "8.8.15.1701429424.p45-1.r8", "source": "rpm"},
        {"name": "zimbra-core", "version": "8.8.15_GA_4570-1.r8", "source": "rpm"},
        {"name": "zimbra-store", "version": "8.8.15.1701429424.p45-1.r8", "source": "rpm"},
    ])
    hits = vuln_scan.nvd_matches(snap, _index(OPENSSL, ZIMBRA, ZIMBRA_CORE))
    assert {n for n, v, m in hits} == {"zimbra-patch"}  # no openssl, no zimbra-core, no zimbra-store
    assert {m.cve_id for n, v, m in hits} == {"CVE-2", "CVE-3"}


def test_zimbra_core_counts_when_the_patch_package_is_absent():
    snap = _snap("Rocky Linux", [{"name": "zimbra-core", "version": "8.8.15_GA_4570-1.r8", "source": "rpm"}])
    hits = vuln_scan.nvd_matches(snap, _index(ZIMBRA, ZIMBRA_CORE))
    assert [(n, m.cve_id) for n, v, m in hits] == [("zimbra-core", "CVE-3")]


def test_kev_alerts_skip_low_confidence_nvd_rows_only():
    found = {
        ("CVE-A", "x"): {"source": "nvd", "confidence": "low"},
        ("CVE-B", "y"): {"source": "nvd", "confidence": "high"},
        ("CVE-C", "z"): {"source": "osv"},
        ("CVE-D", "w"): {"source": "nvd", "confidence": "low"},
        ("CVE-D", "v"): {"source": "osv"},
    }
    assert vuln_scan.alertable(found, ["CVE-A", "CVE-B", "CVE-C", "CVE-D", "CVE-E"]) == ["CVE-B", "CVE-C", "CVE-D"]


def test_is_third_party_follows_the_vendor():
    assert vuln_scan.is_third_party({"vendor": "Zimbra Collaboration Suite"}) is True
    assert vuln_scan.is_third_party({"vendor": "Rocky Enterprise Software Foundation"}) is False
    assert vuln_scan.is_third_party({"vendor": "Red Hat, Inc."}) is False
    assert vuln_scan.is_third_party({"vendor": "Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>"}) is False
    assert vuln_scan.is_third_party({"vendor": "Alpine Linux"}) is False
    assert vuln_scan.is_third_party({"vendor": "fedora project"}) is False
    assert vuln_scan.is_third_party({"vendor": ""}) is False
    assert vuln_scan.is_third_party({"vendor": None}) is False
    assert vuln_scan.is_third_party({}) is False  # old agent: override-only


def test_linux_third_party_packages_are_matched_without_an_override():
    snap = _snap("Rocky Linux", [
        {"name": "openssl", "version": "1.1.1k", "source": "rpm", "vendor": "Rocky Enterprise Software Foundation"},
        {"name": "openssl", "version": "1.1.1k", "source": "rpm"},
        {"name": "chrome", "version": "1.0", "source": "rpm", "vendor": "Some Vendor"},
    ])
    third = [{"name": "openssl", "version": "1.1.1k", "source": "rpm", "vendor": "Acme Corp"}]
    assert vuln_scan.nvd_matches(snap, _index(OPENSSL), []) == []
    hits = vuln_scan.nvd_matches(_snap("Rocky Linux", third), _index(OPENSSL), [])
    assert [(n, m.cve_id) for n, v, m in hits] == [("openssl", "CVE-4")]
