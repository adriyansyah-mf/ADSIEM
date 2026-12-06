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


def test_is_third_party_follows_the_rpm_vendor():
    def rpm(vendor):
        return vuln_scan.is_third_party({"vendor": vendor, "source": "rpm"})
    assert rpm("Zimbra Collaboration Suite") is True
    assert rpm("Rocky Enterprise Software Foundation") is False
    assert rpm("Red Hat, Inc.") is False
    assert rpm("fedora project") is False
    assert rpm("SUSE LLC <https://www.suse.com/>") is False
    assert rpm("openSUSE") is False
    assert rpm("Amazon Linux") is False
    assert rpm("") is False
    assert rpm(None) is False
    assert vuln_scan.is_third_party({"source": "rpm"}) is False  # old agent: override-only
    assert vuln_scan.is_third_party({"vendor": "Zimbra Collaboration Suite"}) is False  # no source: not rpm


def test_dpkg_and_apk_maintainers_are_never_third_party():
    """On dpkg/apk the vendor is the maintainer, often a person: not a sign of origin."""
    for source, vendor in (("apk", "Pat Maintainer <pat@example.org>"), ("apk", "Alpine Linux"),
                           ("dpkg", "Jane Doe <jane@example.org>"), ("dpkg", "Acme Corp")):
        assert vuln_scan.is_third_party({"vendor": vendor, "source": source}) is False


def test_alpine_package_with_a_personal_maintainer_is_not_matched():
    nginx = CpeRow("nginx", "nginx", "*", "*", end_excl="1.25.0", cve_id="CVE-5")
    snap = _snap("Alpine Linux", [
        {"name": "openssl", "version": "1.1.1k", "source": "apk", "vendor": "Pat Maintainer <pat@example.org>"},
        {"name": "nginx", "version": "1.24.0", "source": "apk", "vendor": "Pat Maintainer <pat@example.org>"},
    ])
    assert vuln_scan.nvd_matches(snap, _index(OPENSSL, nginx), []) == []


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


def test_merge_prefers_the_distro_row_over_nvd_on_a_collision():
    osv = {("CVE-1", "openssl"): {"source": "osv", "cvss": 5.0, "fixed_version": "1.1.1k-9.el8"}}
    nvd = {("CVE-1", "openssl"): {"source": "nvd", "cvss": 9.8, "confidence": "low", "fixed_version": "1.1.1l"}}
    assert vuln_scan.merge_findings(osv, nvd)[("CVE-1", "openssl")]["source"] == "osv"
    assert vuln_scan.merge_findings(nvd, osv)[("CVE-1", "openssl")]["source"] == "osv"
    msrc = {("CVE-2", "Windows"): {"source": "msrc", "cvss": None}}
    nvd2 = {("CVE-2", "Windows"): {"source": "nvd", "cvss": 7.0, "confidence": "high"}}
    assert vuln_scan.merge_findings(msrc, nvd2)[("CVE-2", "Windows")]["source"] == "msrc"
    a = {("CVE-3", "x"): {"source": "osv", "cvss": 4.0}}
    b = {("CVE-3", "x"): {"source": "osv", "cvss": 6.0}}
    assert vuln_scan.merge_findings(a, b)[("CVE-3", "x")]["cvss"] == 6.0  # same kind: higher CVSS


# ─── the product index: keys for the whole mirror, rows only for what hosts hit ───

def _fetching_index(*rows):
    """An NvdIndex over these rows that records which keys it fetched rows for."""
    full = _index(*rows)
    asked = []

    async def fetch(db, keys):
        asked.append(set(keys))
        return [r for k in keys for r in full.get(k, [])]
    return vuln_scan.NvdIndex(full.keys(), fetch=fetch), asked


async def test_index_fetches_rows_only_for_candidate_keys_once_per_scan(monkeypatch):
    other = CpeRow("acme", "rocketlauncher", "*", "*", end_excl="9.0", cve_id="CVE-9")
    index, asked = _fetching_index(CHROME, OPENSSL, ZIMBRA, other)
    assert len(index) == 4 and set(index) == {("google", "chrome"), ("openssl", "openssl"),
                                              ("zimbra", "collaboration"), ("acme", "rocketlauncher")}
    snap = _snap("Windows 11 Pro", [{"name": "Google Chrome", "version": "130.0.6723.70", "source": "windows"},
                                    {"name": "Notepad Thing", "version": "1.0", "source": "windows"}])

    async def no_cves(db, ids):
        return {}
    monkeypatch.setattr(vuln_scan, "_nvd_cves", no_cves)
    found = await vuln_scan.nvd_findings(None, snap, index)
    assert list(found) == [("CVE-1", "Google Chrome")]
    assert asked == [{("google", "chrome")}]  # not the whole table
    await vuln_scan.nvd_findings(None, snap, index)  # the next host with the same software
    assert asked == [{("google", "chrome")}]


async def test_scan_releases_the_derived_index(monkeypatch):
    from worker import cpe_match
    index, _ = _fetching_index(CHROME)
    cpe_match._derive(index)
    assert cpe_match._derived_cache["index"] is index

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    class Redis:
        async def hset(self, key, mapping):
            pass

    async def no_snaps(db):
        return []

    async def load(db):
        return index
    monkeypatch.setattr(vuln_scan, "AsyncSessionLocal", Session)
    monkeypatch.setattr(vuln_scan, "latest_snapshots", no_snaps)
    monkeypatch.setattr(vuln_scan, "load_nvd_index", load)
    await vuln_scan.scan_once(Redis())
    assert cpe_match._derived_cache["index"] is None


async def test_a_failed_row_fetch_is_not_cached_and_is_retried():
    """A fetch that raises must not leave its keys cached as "no rows": later
    hosts would then resolve their open findings."""
    full = _index(CHROME)
    calls = []

    async def fetch(db, keys):
        calls.append(set(keys))
        if len(calls) == 1:
            raise ConnectionError("db dropped")
        return [r for k in keys for r in full.get(k, [])]
    index = vuln_scan.NvdIndex(full.keys(), fetch=fetch)
    try:
        await index.load_rows(None, {("google", "chrome")})
    except ConnectionError:
        pass
    else:
        raise AssertionError("the fetch error must propagate to the per-host handler")
    assert index.get(("google", "chrome")) is None
    await index.load_rows(None, {("google", "chrome")})
    assert len(calls) == 2 and index.get(("google", "chrome")) == [CHROME]
