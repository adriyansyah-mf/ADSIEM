"""Posture's per-host vulnerabilities come from host_vulnerabilities (the
scheduled scan, worker/vuln_scan.py), mapped onto the snapshot's packages."""
from types import SimpleNamespace

from app.api.routes.hygiene import vuln_report


def _row(cve, package, cvss=None, severity=None, title=None, installed="1", source="osv"):
    return SimpleNamespace(cve_id=cve, package=package, cvss=cvss, severity=severity, title=title,
                           installed_version=installed, source=source)


def test_binary_package_flagged_through_its_source_package():
    packages = [{"name": "libssl3", "version": "3.0.2-0ubuntu1.9", "source": "dpkg", "source_name": "openssl"},
                {"name": "bash", "version": "5.1", "source": "dpkg"}]
    out = vuln_report(packages, [_row("CVE-2026-1", "openssl", cvss=9.8, severity="critical", title="x" * 300)])
    assert out == [{"package": {"name": "libssl3", "version": "3.0.2-0ubuntu1.9", "source": "dpkg"},
                    "vulns": [{"id": "CVE-2026-1", "summary": "x" * 200, "severity": "CRITICAL"}],
                    "vuln_count": 1}]


def test_five_worst_cves_kept_with_full_count():
    rows = [_row(f"CVE-2026-{i}", "nginx", cvss=float(i)) for i in range(1, 7)] + [_row("CVE-2026-0", "nginx")]
    out = vuln_report([{"name": "nginx", "version": "1.22", "source": "dpkg"}], rows)
    assert [v["id"] for v in out[0]["vulns"]] == ["CVE-2026-6", "CVE-2026-5", "CVE-2026-4", "CVE-2026-3", "CVE-2026-2"]
    assert out[0]["vuln_count"] == 7
    assert out[0]["vulns"][0]["severity"] == "UNKNOWN"  # no severity stored


def test_finding_without_a_listed_package_comes_first():
    rows = [_row("CVE-2026-9", "Windows", cvss=7.8, severity="high", installed="10.0.26100.9711", source="msrc"),
            _row("CVE-2026-1", "openssl", cvss=5.0)]
    out = vuln_report([{"name": "openssl", "version": "3", "source": "dpkg"}], rows)
    assert [e["package"] for e in out] == [{"name": "Windows", "version": "10.0.26100.9711", "source": "msrc"},
                                           {"name": "openssl", "version": "3", "source": "dpkg"}]


def test_no_findings():
    assert vuln_report([{"name": "bash", "version": "5.1", "source": "dpkg"}], []) == []
    assert vuln_report([], []) == []


def test_startup_adds_the_confidence_column():
    """create_all never adds a column to an existing table: the lifespan must."""
    import inspect

    import app.main as main
    assert "ADD COLUMN IF NOT EXISTS confidence" in inspect.getsource(main._migrate_host_vuln_confidence)
    assert "await _migrate_host_vuln_confidence()" in inspect.getsource(main.lifespan)
