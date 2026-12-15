from pathlib import Path

import yaml

from app.core.compliance.mapping import explicit_controls

RULES = Path(__file__).resolve().parents[2] / "rules"
PREFIXES = ("pci_dss.", "iso27001.", "nist.")


def _tags(path):
    tags = []
    for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
        if isinstance(doc, dict):
            tags += [str(t) for t in (doc.get("tags") or [])]
    return tags


def test_rule_compliance_tags_known():
    bad = []
    for p in sorted(RULES.glob("*.yaml")):
        for t in _tags(p):
            if t.lower().startswith(PREFIXES) and not any(explicit_controls([t]).values()):
                bad.append((p.name, t))
    assert not bad, bad


def test_seed_rules_tagged():
    n = 0
    for p in RULES.glob("*.yaml"):
        tags = [t.lower() for t in _tags(p)]
        if all(any(t.startswith(pre) for t in tags) for pre in PREFIXES):
            n += 1
    assert n >= 20, n
