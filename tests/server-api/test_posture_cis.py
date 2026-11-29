"""CIS-aligned controls from hygiene issues (services/posture_cis.py), using
the messages the Linux agent writes (agent/internal/hygiene/linux_posture.go)."""
from app.services import posture_cis

ISSUES = [
    {"severity": "high", "category": "firewall", "message": "No host firewall filters inbound traffic (ufw, firewalld, nftables and iptables all accept by default)"},
    {"severity": "high", "category": "ssh", "message": "SSH allows root to log in with a password (PermitRootLogin yes, PasswordAuthentication yes)"},
    {"severity": "medium", "category": "patch", "message": "12 security updates are waiting"},
    {"severity": "high", "category": "port", "message": "Port 5432/tcp (postgres) reachable from the network: 0.0.0.0"},
    {"severity": "medium", "category": "disk", "message": "/var is 91% full"},
]


def status(results):
    return {r["id"]: r["status"] for r in results}


def test_issues_fail_their_controls_and_the_rest_pass():
    got = status(posture_cis.evaluate("Ubuntu", ISSUES))
    assert got["fw-inbound"] == got["ssh-root"] == got["ssh-passwords"] == got["patches"] == "fail"
    assert got["exposed-services"] == "fail"
    assert got["auto-updates"] == got["sudo-nopasswd"] == got["uid0"] == got["empty-password"] == got["mac"] == "pass"


def test_root_without_password_auth_only_fails_the_root_control():
    got = status(posture_cis.evaluate("Rocky Linux", [{"category": "ssh", "message": "SSH allows root to log in (PermitRootLogin yes)"}]))
    assert got["ssh-root"] == "fail" and got["ssh-passwords"] == "pass"


def test_automatic_updates_off_is_not_a_missing_patch():
    got = status(posture_cis.evaluate("Debian GNU/Linux", [
        {"category": "patch", "message": "Automatic security updates are off (unattended-upgrades / dnf-automatic)"}]))
    assert got["auto-updates"] == "fail" and got["patches"] == "pass"


def test_windows_and_unknown_hosts_are_not_assessed():
    for name in ("Windows 11 Pro", "Windows Server 2022 Datacenter", None, ""):
        assert set(status(posture_cis.evaluate(name, ISSUES)).values()) == {"not_assessed"}


def test_evidence_keeps_the_agent_message():
    fw = next(r for r in posture_cis.evaluate("Ubuntu", ISSUES) if r["id"] == "fw-inbound")
    assert fw["evidence"] == [ISSUES[0]["message"]]


def test_summary_counts_and_pass_rate_ignore_unassessed_hosts():
    hosts = [{"controls": posture_cis.evaluate("Ubuntu", ISSUES)}, {"controls": posture_cis.evaluate("Windows 11", [])},
             {"controls": posture_cis.evaluate("Ubuntu", [])}]
    s = posture_cis.summarise(hosts)
    assert s["controls"]["fw-inbound"] == {"pass": 1, "fail": 1, "not_assessed": 1}
    total = len(posture_cis.CONTROLS)
    assert s["pass_rate"] == round((2 * total - 5) / (2 * total) * 100, 1)
    assert posture_cis.summarise([])["pass_rate"] is None
