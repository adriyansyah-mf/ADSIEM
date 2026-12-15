"""Build app/core/compliance/attack_to_nist.json from the CTID Mappings Explorer.

Run once by hand (needs network); the output is committed. No runtime network use.
Source: Center for Threat-Informed Defense, Mappings Explorer, NIST SP 800-53 Rev.5
to ATT&CK enterprise mappings (Apache-2.0).
"""
import json
import re
import sys
import urllib.request
from datetime import date
from pathlib import Path

ATTACK = "16.1"
URL = (
    "https://raw.githubusercontent.com/center-for-threat-informed-defense/"
    "mappings-explorer/main/mappings/nist_800_53/attack-{v}/nist_800_53-rev5/"
    "enterprise/nist_800_53-rev5_attack-{v}-enterprise.json"
).format(v=ATTACK)
OUT = Path(__file__).resolve().parent.parent / "app/core/compliance/attack_to_nist.json"
BASE = re.compile(r"^([A-Z]{2}-\d+)")
TECH = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def main(src: str | None = None) -> None:
    if src:
        data = json.loads(Path(src).read_text(encoding="utf-8"))
    else:
        with urllib.request.urlopen(URL, timeout=60) as r:
            data = json.load(r)
    out: dict[str, set[str]] = {}
    for row in data["mapping_objects"]:
        if row.get("mapping_type") != "mitigates" or row.get("status") == "non_mappable":
            continue
        m = BASE.match((row.get("capability_id") or "").upper())
        t = (row.get("attack_object_id") or "").upper()
        if m and TECH.match(t):
            fam, num = m.group(1).split("-")
            out.setdefault(t, set()).add(f"{fam}-{int(num)}")  # CTID zero-pads: AC-07 -> AC-7
    meta = data.get("metadata", {})
    doc = {
        "_meta": {
            "source": "CTID Mappings Explorer, NIST SP 800-53 Rev.5 to ATT&CK (enterprise); "
            "https://github.com/center-for-threat-informed-defense/mappings-explorer",
            "version": f"ATT&CK {meta.get('attack_version', ATTACK)}; CTID mappings last_update "
            f"{meta.get('last_update')}; mappings_explorer main",
            "license": "Apache-2.0 (Center for Threat-Informed Defense)",
            "retrieved": date.today().isoformat(),
        },
        "map": {k: sorted(out[k]) for k in sorted(out)},
    }
    OUT.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT}: {len(doc['map'])} techniques, {sum(map(len, doc['map'].values()))} pairs")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
