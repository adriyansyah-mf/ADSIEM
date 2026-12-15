"""Map alerts to PCI DSS / ISO 27001 / NIST 800-53 controls.

Explicit rule tags (pci_dss.<id>, iso27001.<id>, nist.<id>) win over controls derived
from MITRE techniques (ATT&CK -> NIST -> ISO/PCI). Data is static JSON, loaded once.
"""
import json
import re
from functools import cache
from pathlib import Path

_DIR = Path(__file__).parent

FRAMEWORKS: dict[str, dict] = {
    "pci_dss": {"name": "PCI DSS", "version": "4.0.1"},
    "iso27001": {"name": "ISO/IEC 27001", "version": "2022"},
    "nist_800_53": {"name": "NIST SP 800-53", "version": "Rev. 5"},
}

_TAG_PREFIX = {"pci_dss.": "pci_dss", "iso27001.": "iso27001", "nist.": "nist_800_53"}
_TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?", re.IGNORECASE)
_NIST_RE = re.compile(r"^([A-Z]{2})-(\d+)(?:\(\d+\))?$")


@cache
def _load(name: str) -> dict:
    return json.loads((_DIR / name).read_text(encoding="utf-8"))


def catalog(framework: str) -> dict:
    if framework not in FRAMEWORKS:
        raise KeyError(framework)
    return _load("controls.json")[framework]


def normalize_nist(raw: str) -> str | None:
    m = _NIST_RE.match((raw or "").strip().upper())
    return f"{m.group(1)}-{int(m.group(2))}" if m else None


def _empty() -> dict[str, set[str]]:
    return {fw: set() for fw in FRAMEWORKS}


def explicit_controls(tags: list[str] | None) -> dict[str, set[str]]:
    out = _empty()
    for tag in tags or []:
        if not isinstance(tag, str):
            continue
        t = tag.strip().lower()
        for prefix, fw in _TAG_PREFIX.items():
            if not t.startswith(prefix):
                continue
            raw = t[len(prefix):].strip()
            cid = normalize_nist(raw) if fw == "nist_800_53" else raw.upper()
            if cid and cid in catalog(fw)["controls"]:
                out[fw].add(cid)
            break
    return out


def _technique_codes(techniques: list | None) -> list[str]:
    codes: list[str] = []
    for entry in techniques or []:
        if isinstance(entry, str):
            text = entry
        elif isinstance(entry, dict) and isinstance(entry.get("id"), str):
            text = entry["id"]
        else:
            continue
        m = _TECH_RE.search(text)
        if m:
            codes.append(m.group(0).upper())
    return codes


def derived_controls(techniques: list) -> dict[str, set[str]]:
    attack = _load("attack_to_nist.json")["map"]
    nist: set[str] = set()
    for code in _technique_codes(techniques):
        rows = attack.get(code)
        if not rows and "." in code:
            rows = attack.get(code.split(".")[0])
        nist.update(rows or [])
    out = _empty()
    out["nist_800_53"] = nist
    iso_map = _load("nist_to_iso27001.json")["map"]
    pci_map = _load("nist_to_pci.json")["map"]
    for n in nist:
        out["iso27001"].update(iso_map.get(n, []))
        out["pci_dss"].update(pci_map.get(n, []))
    return out


def _natural_key(cid: str) -> list:
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.split(r"(\d+)", cid) if p]


def controls_for_alert(
    mitre_techniques: list | None, rule_tags: list[str] | None
) -> dict[str, dict[str, str]]:
    derived = derived_controls(mitre_techniques or [])
    explicit = explicit_controls(rule_tags)
    result: dict[str, dict[str, str]] = {}
    for fw in FRAMEWORKS:
        basis = {c: "derived" for c in derived[fw]}
        basis.update({c: "explicit" for c in explicit[fw]})
        result[fw] = {c: basis[c] for c in sorted(basis, key=_natural_key)}
    return result
