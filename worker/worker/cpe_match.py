"""Map installed software (name, version) to NVD CPE matches.

Pure functions: no database, no network. The caller passes a product index
built from nvd_cpe_matches: {(vendor, product): [CpeRow, ...]}, or any object
that iterates the (vendor, product) keys and answers .get(key) with the rows
(vuln_scan.NvdIndex: every key, rows only for the keys candidate_keys names).
"""
import os
import re
from dataclasses import dataclass, field
from typing import Optional

import yaml

DEFAULT_OVERRIDES = os.path.join(os.path.dirname(__file__), "cpe_overrides.yaml")
MIN_PRODUCT_LEN = 5
# Products made only of these tokens are too generic to identify software.
GENERIC_TOKENS = frozenset(
    "client server update updater tools tool library service services driver drivers "
    "agent plugin plugins common core".split()
)

_LOCALES = (
    "en|de|fr|es|it|ja|ko|zh|pt|ru|nl|sv|pl|tr|cs|da|fi|nb|hu|ar|he|el|uk|ro|bg|sk|sl|hr|th|vi|id"
)
_NOISE = re.compile(
    "|".join(
        [
            r"\([^)]*\)",  # any parenthesised group: (x64), (en-US), ...
            r"\[[^\]]*\]",
            r"\b(?:" + _LOCALES + r")-[a-z]{2,4}\b",  # locale tags
            r"\b(?:64|32)-?bit\b",
            r"\b(?:x86[_-]64|x64|x86|amd64|win64|win32|ia32)\b",
        ]
    )
)
_TRAILING_VERSION = re.compile(r"[\s_-]+v?\d+(?:\.\d+)+\S*$")
_SPLIT = re.compile(r"[^a-z0-9]+")


def _tokens(s: str) -> list[str]:
    return [t for t in _SPLIT.split(s) if t]


def normalise(name: str) -> list[str]:
    """Lowercase tokens of a software name without arch/locale/version noise."""
    s = name.lower()
    prev = None
    while prev != s:
        prev = s
        s = _NOISE.sub(" ", s).strip()
        s = _TRAILING_VERSION.sub("", s).strip()
    return _tokens(s)


# --- versions ------------------------------------------------------------

_VER_OK = re.compile(r"^v?\d[0-9A-Za-z.+~_-]*$")
_EPOCH = re.compile(r"^(\d+):(.*)$")
_RUN = re.compile(r"\d+|[A-Za-z]+")
# piece kinds: alpha (pre-release tag) < end of version < number, so that
# 2.0b1 < 2.0 < 2.0.1
_ALPHA, _END, _NUM = 0, 1, 2


def version_key(v: str) -> Optional[tuple]:
    """Orderable key for a version string, or None if it cannot be parsed."""
    if not v:
        return None
    v = v.strip()
    epoch = 0
    m = _EPOCH.match(v)
    if m:
        epoch, v = int(m.group(1)), m.group(2)
    if not _VER_OK.match(v):
        return None
    pieces = []
    for r in _RUN.findall(v):
        pieces.append((_NUM, int(r)) if r.isdigit() else (_ALPHA, r.lower()))
    # a leading "v" is not a pre-release tag
    if pieces and pieces[0] == (_ALPHA, "v"):
        pieces.pop(0)
    pieces.append((_END, 0))
    # numeric zeros before a tag or the end carry no order: 2.0 == 2.0.0,
    # and 2.0b1 must compare as 2b1 (below 2)
    for i in range(len(pieces) - 2, -1, -1):
        if pieces[i] == (_NUM, 0) and pieces[i + 1][0] != _NUM:
            del pieces[i]
    return (epoch, tuple(pieces))


@dataclass
class CpeRow:
    vendor: str
    product: str
    version: str
    update: Optional[str]
    start_incl: Optional[str] = None
    start_excl: Optional[str] = None
    end_incl: Optional[str] = None
    end_excl: Optional[str] = None
    cve_id: str = ""  # trailing so the documented positional order is intact


@dataclass
class Match:
    cve_id: str
    confidence: str  # "high" | "low"
    fixed: Optional[str]


def _concrete(x: Optional[str]) -> bool:
    return bool(x) and x not in ("*", "-")


def version_in_range(host: str, m: CpeRow, host_update: Optional[str] = None) -> bool:
    """Does the host version fall inside the CPE row's version criteria?

    host_update is only known for override matches (e.g. Zimbra p45). A row
    with a concrete update requires the host update to equal it.
    """
    hk = version_key(host)
    if hk is None:
        return False
    if m.version == "-":
        return False
    if _concrete(m.version):
        ck = version_key(m.version)
        if ck is None or ck != hk:
            return False
        if _concrete(m.update) and (host_update or "").lower() != m.update.lower():
            return False
        return True
    # "*": bounds, none meaning every version
    for bound, ok in (
        (m.start_incl, lambda a, b: a >= b),
        (m.start_excl, lambda a, b: a > b),
        (m.end_incl, lambda a, b: a <= b),
        (m.end_excl, lambda a, b: a < b),
    ):
        if not bound:
            continue
        bk = version_key(bound)
        if bk is None or not ok(hk, bk):
            return False
    return True


# --- overrides -----------------------------------------------------------

@dataclass
class Rule:
    name: "re.Pattern"
    cpes: list = field(default_factory=list)
    version_from: Optional["re.Pattern"] = None
    ignore: bool = False


@dataclass
class Override:
    ignore: bool
    version: str = ""
    update: Optional[str] = None
    cpes: list = field(default_factory=list)


def load_overrides(path=DEFAULT_OVERRIDES) -> list[Rule]:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or []
    rules = []
    for e in raw:
        rules.append(
            Rule(
                name=re.compile(e["name"]),
                cpes=[(v, p) for v, p in e.get("cpes", [])],
                version_from=re.compile(e["version_from"]) if e.get("version_from") else None,
                ignore=bool(e.get("ignore", False)),
            )
        )
    return rules


def apply_override(rules: list[Rule], name: str, version: str) -> Optional[Override]:
    """First matching rule for a package name, or None. A rule whose
    version_from does not match the version yields None-version: the
    package is then skipped (ignore=True) rather than guessed."""
    for r in rules:
        if not r.name.search(name):
            continue
        if r.ignore:
            return Override(ignore=True)
        v, upd = version, None
        if r.version_from:
            m = r.version_from.search(version or "")
            if not m:
                return Override(ignore=True)
            g = m.groupdict()
            v, upd = g.get("version") or version, g.get("update")
        return Override(ignore=False, version=v, update=upd, cpes=list(r.cpes))
    return None


# --- matching ------------------------------------------------------------

_derived_cache: dict = {"index": None, "n": -1, "by_tokens": None, "vendors": None}


def _derive(index):
    """tokens-of-product -> [(vendor, product)] and product -> {vendors}.
    Cached for the last index object, since the index is large."""
    c = _derived_cache
    if c["index"] is index and c["n"] == len(index):
        return c["by_tokens"], c["vendors"]
    by_tokens: dict = {}
    vendors: dict = {}
    for vendor, product in index:
        toks = tuple(_tokens(product.lower()))
        if not toks or all(t in GENERIC_TOKENS for t in toks):
            continue
        by_tokens.setdefault(toks, []).append((vendor, product))
        vendors.setdefault(product, set()).add(vendor)
    c.update(index=index, n=len(index), by_tokens=by_tokens, vendors=vendors)
    return by_tokens, vendors


def clear_derived() -> None:
    """Drop the derived maps and the index they point to (end of a scan)."""
    _derived_cache.update(index=None, n=-1, by_tokens=None, vendors=None)


def _contains(tokens: list[str], sub: tuple) -> bool:
    n = len(sub)
    return n > 0 and any(tuple(tokens[i:i + n]) == sub for i in range(len(tokens) - n + 1))


def _rows_to_matches(keys, host_version, host_update, index, confidence_of, out: dict):
    for key in keys:
        conf = confidence_of(key)
        for r in index.get(key, []):
            if not version_in_range(host_version, r, host_update):
                continue
            fixed = r.end_excl if r.version == "*" and r.end_excl else None
            prev = out.get(r.cve_id)
            if prev is None or (prev.confidence == "low" and conf == "high"):
                out[r.cve_id] = Match(r.cve_id, conf, fixed)


def _select(name: str, version: str, index, rules: list[Rule]):
    """({(vendor, product): confidence}, version, update) for one installed
    package, or None. Uses only the index keys, never its rows."""
    ov = apply_override(rules, name, version)
    if ov is not None:
        if ov.ignore:
            return None
        return {k: "high" for k in ov.cpes}, ov.version, ov.update

    tokens = normalise(name)
    if not tokens:
        return None
    by_tokens, vendors = _derive(index)

    def vendor_evidence(vendor: str) -> bool:
        return _contains(tokens, tuple(_tokens(vendor.lower())))

    for n in range(len(tokens), 0, -1):
        accepted: dict = {}
        for i in range(len(tokens) - n + 1):
            for key in by_tokens.get(tuple(tokens[i:i + n]), ()):
                vendor, product = key
                if vendor_evidence(vendor):
                    accepted[key] = "high"
                elif (
                    len(product) >= MIN_PRODUCT_LEN
                    and len(vendors.get(product, ())) == 1
                ):
                    accepted.setdefault(key, "low")
        if accepted:
            return accepted, version, None
    return None


def candidate_keys(name: str, version: str, index, rules: Optional[list[Rule]] = None) -> list:
    """The (vendor, product) keys whose rows match_software would read."""
    sel = _select(name, version, index, _default_rules() if rules is None else rules)
    return list(sel[0]) if sel else []


def match_software(name: str, version: str, index, rules: Optional[list[Rule]] = None) -> list[Match]:
    """CVE matches for one installed package. Overrides (default file unless
    rules is given) always yield high confidence; otherwise the longest
    product found contiguously in the normalised name is used."""
    sel = _select(name, version, index, _default_rules() if rules is None else rules)
    if sel is None:
        return []
    keys, host_version, host_update = sel
    out: dict = {}
    _rows_to_matches(list(keys), host_version, host_update, index, keys.get, out)
    return list(out.values())


_rules_cache: Optional[list[Rule]] = None


def _default_rules() -> list[Rule]:
    global _rules_cache
    if _rules_cache is None:
        _rules_cache = load_overrides(DEFAULT_OVERRIDES)
    return _rules_cache
