"""Per-framework control summary and drill-down. Pure functions; callers supply rows."""
from dataclasses import dataclass, field
from datetime import datetime

from app.core.compliance.mapping import (
    FRAMEWORKS,
    catalog,
    _natural_key,
    derived_controls,
    explicit_controls,
)


@dataclass
class AlertRow:
    id: str
    title: str
    severity: str
    created_at: datetime
    mitre_techniques: list = field(default_factory=list)
    rule_id: str | None = None


@dataclass
class RuleRow:
    id: str
    title: str
    source: str
    is_enabled: bool
    tags: list[str] = field(default_factory=list)
    mitre_tags: list[str] = field(default_factory=list)


def _basis(framework: str, techniques: list, explicit: set[str]) -> dict[str, str]:
    basis = {c: "derived" for c in derived_controls(techniques)[framework]}
    basis.update({c: "explicit" for c in explicit})
    return {c: basis[c] for c in sorted(basis, key=_natural_key)}


def _rule_controls(framework: str, rule: RuleRow) -> dict[str, str]:
    return _basis(framework, rule.mitre_tags, explicit_controls(rule.tags)[framework])


def _explicit_by_rule(framework: str, rules: list[RuleRow]) -> dict[str, set[str]]:
    """Parse each rule's explicit tags once, for the requested framework only."""
    return {r.id: explicit_controls(r.tags)[framework] for r in rules}


def _alert_controls(framework: str, alert: AlertRow, explicit_by_rule: dict) -> dict[str, str]:
    explicit = explicit_by_rule.get(alert.rule_id, set()) if alert.rule_id else set()
    return _basis(framework, alert.mitre_techniques, explicit)


def _merge(kinds: set[str]) -> str | None:
    if not kinds:
        return None
    return "both" if len(kinds) > 1 else next(iter(kinds))


def summarize(
    framework: str, alerts: list[AlertRow], rules: list[RuleRow], period_days: int, truncated: bool = False
) -> dict:
    cat = catalog(framework)
    meta = FRAMEWORKS[framework]
    explicit_by_rule = _explicit_by_rule(framework, rules)
    alert_n: dict[str, int] = {}
    rule_n: dict[str, int] = {}
    kinds: dict[str, set[str]] = {}
    mapped = 0
    for a in alerts:
        ctrls = _alert_controls(framework, a, explicit_by_rule)
        if ctrls:
            mapped += 1
        for cid, b in ctrls.items():
            alert_n[cid] = alert_n.get(cid, 0) + 1
            kinds.setdefault(cid, set()).add(b)
    for r in rules:
        if not r.is_enabled:
            continue
        for cid, b in _rule_controls(framework, r).items():
            rule_n[cid] = rule_n.get(cid, 0) + 1
            kinds.setdefault(cid, set()).add(b)

    groups = []
    for g in cat["groups"]:
        rows = [
            {"id": cid, "name": c["name"], "alerts": alert_n.get(cid, 0),
             "rules": rule_n.get(cid, 0), "basis": _merge(kinds.get(cid, set()))}
            for cid, c in cat["controls"].items() if c["group"] == g["id"]
        ]
        rows.sort(key=lambda x: (-x["alerts"], -x["rules"], x["id"]))
        groups.append({"group": g["id"], "name": g["name"], "controls": rows})

    return {
        "framework": framework,
        "name": meta["name"],
        "version": meta["version"],
        "period_days": period_days,
        "totals": {
            "controls_total": len(cat["controls"]),
            "controls_with_activity": sum(1 for c in cat["controls"] if alert_n.get(c)),
            "controls_with_rules": sum(1 for c in cat["controls"] if rule_n.get(c)),
            "alerts_mapped": mapped,
        },
        "groups": groups,
        "truncated": truncated,
    }


def control_detail(
    framework: str, control_id: str, alerts: list[AlertRow], rules: list[RuleRow], limit: int = 50
) -> dict:
    cat = catalog(framework)
    ctl = cat["controls"].get(control_id)
    if ctl is None:
        raise KeyError(control_id)
    explicit_by_rule = _explicit_by_rule(framework, rules)
    out_alerts = []
    for a in alerts:
        b = _alert_controls(framework, a, explicit_by_rule).get(control_id)
        if b:
            out_alerts.append({"id": a.id, "title": a.title, "severity": a.severity,
                               "created_at": a.created_at, "basis": b})
    out_alerts.sort(key=lambda x: x["created_at"], reverse=True)
    out_rules = []
    for r in rules:
        if not r.is_enabled:
            continue
        b = _rule_controls(framework, r).get(control_id)
        if b:
            out_rules.append({"id": r.id, "title": r.title, "source": r.source, "basis": b})
    return {
        "framework": framework,
        "control": {"id": control_id, "name": ctl["name"], "group": ctl["group"]},
        "alerts": out_alerts[:limit],
        "rules": out_rules,
    }
