"""CIS-aligned posture controls from the agents' hygiene snapshots.

The Linux agent checks a set of hardening settings on every hygiene report
(agent/internal/hygiene/linux_posture.go) and reports what fails as issues.
Each control below maps those issues to the area of the CIS Linux
benchmarks it belongs to. Section names are given rather than control
numbers, which differ between benchmark versions and distributions.

A control passes when the snapshot comes from a Linux agent and has no
issue for it; Windows agents do not run these checks yet, so their controls
are "not assessed" rather than passed.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    section: str
    category: str                 # the issue category the agent reports
    needle: str | None = None     # a phrase the issue message must contain
    exclude: str | None = None    # ... and must not contain


CONTROLS: tuple[Control, ...] = (
    Control("fw-inbound", "A host firewall filters inbound traffic", "Network configuration · host firewall", "firewall"),
    Control("ssh-root", "SSH does not allow root to log in", "Access control · SSH server", "ssh", needle="root"),
    Control("ssh-passwords", "SSH does not accept passwords", "Access control · SSH server", "ssh", needle="password"),
    Control("sudo-nopasswd", "sudo asks for a password", "Access control · privilege escalation", "privilege"),
    Control("uid0", "root is the only account with UID 0", "User accounts and environment", "user", needle="UID 0"),
    Control("empty-password", "No account logs in without a password", "User accounts and environment", "user",
            needle="without a password"),
    Control("patches", "Security updates are installed", "Initial setup · software updates", "patch", exclude="Automatic"),
    Control("auto-updates", "Security updates install automatically", "Initial setup · software updates", "patch",
            needle="Automatic"),
    Control("mac", "Mandatory access control (AppArmor or SELinux) enforces", "Initial setup · mandatory access control",
            "protection", needle="mandatory access control"),
    Control("exposed-services", "No unneeded service is reachable from the network", "Services · minimise exposed services",
            "port", needle="reachable from the network"),
)


def _matches(control: Control, issue: dict) -> bool:
    if issue.get("category") != control.category:
        return False
    message = str(issue.get("message") or "")
    lowered = message.lower()
    if control.needle and control.needle.lower() not in lowered:
        return False
    if control.exclude and control.exclude.lower() in lowered:
        return False
    return True


def assessed(os_name: str | None) -> bool:
    """The Linux agent reports the distribution's NAME ("Ubuntu", "Rocky
    Linux") or "linux"; Windows reports its product name."""
    name = (os_name or "").strip().lower()
    return bool(name) and not any(other in name for other in ("windows", "darwin", "macos", "mac os"))


def evaluate(os_name: str | None, issues: list[dict] | None) -> list[dict]:
    """Each control's status for one snapshot: pass, fail or not_assessed,
    with the agent's messages as evidence for a failure."""
    issues = [i for i in (issues or []) if isinstance(i, dict)]
    out = []
    for control in CONTROLS:
        if not assessed(os_name):
            out.append({"id": control.id, "status": "not_assessed", "evidence": []})
            continue
        evidence = [str(i.get("message")) for i in issues if _matches(control, i)]
        out.append({"id": control.id, "status": "fail" if evidence else "pass", "evidence": evidence[:5]})
    return out


def summarise(rows: list[dict]) -> dict:
    """Fleet totals from per-host results: {control id: {pass, fail, not_assessed}}
    and an overall pass rate over the assessed checks."""
    totals = {c.id: {"pass": 0, "fail": 0, "not_assessed": 0} for c in CONTROLS}
    for row in rows:
        for result in row["controls"]:
            totals[result["id"]][result["status"]] += 1
    passed = sum(t["pass"] for t in totals.values())
    failed = sum(t["fail"] for t in totals.values())
    return {"controls": totals, "pass_rate": round(passed / (passed + failed) * 100, 1) if passed + failed else None}


def catalog() -> list[dict]:
    return [{"id": c.id, "title": c.title, "section": c.section} for c in CONTROLS]
