# tests/worker/test_cip_collect_map.py
"""Pure mapping rules of the Central Intel IOC collector (no database)."""
import json
from datetime import datetime, timezone

import pytest

from worker import cip_collect as cc


def test_allowlist_not_denylist():
    assert cc.kind_for("ip_block_entries", "newfeed") is None
    assert cc.kind_for("ip_block_entries", "feed") is None
    assert cc.kind_for("ip_block_entries", "community") is None
    assert cc.kind_for("web_block_entries", "urlhaus") is None
    assert cc.kind_for("malware_hashes", "malwarebazaar") is None
    assert cc.kind_for("malware_hashes", "loldrivers") is None
    assert cc.kind_for("unknown_table", "manual") is None
    assert cc.kind_for("ip_block_entries", "manual") == "analyst"
    assert cc.kind_for("ip_block_entries", "soar") == "automatic"
    assert cc.kind_for("malware_hashes", "yara") == "alert"
    assert cc.kind_for("malware_sample_sightings", "ml_detection") == "automatic"
    assert cc.ALLOWED_SOURCES == {
        "ip_block_entries": {"manual": "analyst", "alert": "alert", "soar": "automatic"},
        "web_block_entries": {"manual": "analyst", "alert": "alert"},
        "malware_hashes": {"analyst": "analyst", "yara": "alert"},
        "malware_sample_sightings": {"known_malware": "alert", "yara_match": "alert", "ml_detection": "automatic"},
    }


@pytest.mark.parametrize("techniques,category", [
    (["T1110"], "bruteforce"),
    (["T1110.003"], "bruteforce"),
    (["T1071.001"], "c2"),
    (["T1090"], "c2"), (["T1095"], "c2"), (["T1572"], "c2"), (["T1573.002"], "c2"), (["T1219"], "c2"),
    (["T1190"], "exploit"), (["T1203"], "exploit"), (["T1210"], "exploit"), (["T1211"], "exploit"),
    (["T1212"], "exploit"), (["T1068"], "exploit"),
    (["T1566.002"], "phishing"),
    (["T1595.001"], "scanning"), (["T1046"], "scanning"),
    (["T1059"], "other"), ([], "other"),
    (["T11100"], "other"),  # a different technique, not a sub-technique of T1110
    (["t1110.001"], "bruteforce"),
    ([{"id": "T1071"}], "c2"),
    (["T1059", "T1046"], "scanning"),
    (["T1046", "T1110"], "bruteforce"),  # fixed priority, not list order
    # ADSIEM stores "<id>: <name>" (worker/ai_analyst.py, worker/ti/mitre.py)
    (["T1110: Brute Force"], "bruteforce"),
    (["T1110.001: Password Guessing"], "bruteforce"),
    (["  t1071.001: Web Protocols"], "c2"),
    (["T1059: Command and Scripting Interpreter", "T1190: Exploit Public-Facing Application"], "exploit"),
    (["Brute Force T1110"], "other"),  # the id must lead
    (["T1110.0011"], "other"),
    (["T1110x"], "bruteforce"),
])
def test_category_from_mitre(techniques, category):
    assert cc.category_from_mitre(techniques) == category


def test_category_from_mitre_ignores_junk():
    assert cc.category_from_mitre(None) == "other"
    assert cc.category_from_mitre([None, 5, ""]) == "other"


def test_safe_family_only_public_names():
    public = frozenset({"emotet", "win32.agent-tesla_v2", "x" * 64})
    assert cc.safe_family("Emotet", public) == "Emotet"
    assert cc.safe_family("Win32.Agent-Tesla_v2", public) == "Win32.Agent-Tesla_v2"
    assert cc.safe_family("x" * 64, public) == "x" * 64
    assert cc.safe_family("invoice_alice.exe", public) is None
    assert cc.safe_family("AcmeCorp-incident42", public) is None
    assert cc.safe_family("Acme_Internal_Dropper", public) is None
    assert cc.safe_family("a b/c", public) is None
    assert cc.safe_family("", public) is None
    assert cc.safe_family(None, public) is None
    assert cc.safe_family("x" * 65, public) is None
    assert cc.safe_family("host1:/home/alice", public) is None


@pytest.mark.parametrize("cidr,ok", [
    ("10.1.2.3/32", False),
    ("100.64.0.1/32", False),
    ("192.168.0.0/24", False),
    ("185.220.0.0/16", False),
    ("185.220.101.1/32", True),
    ("185.220.101.0/24", True),
    ("185.220.101.1", True),
    ("127.0.0.1/32", False),
    ("169.254.1.1/32", False),
    ("224.0.0.1/32", False),
    ("0.0.0.0/32", False),
    ("255.255.255.255/32", False),
    ("192.0.0.0/24", False),        # IETF protocol assignments
    ("192.0.0.8/32", False),
    ("::1/128", False),
    ("fd00::1/128", False),
    ("fe80::1/128", False),
    ("::ffff:10.0.0.1/128", False),
    ("2001:db8::1/128", False),     # documentation
    ("2a01:4f8::/48", True),
    ("2a01:4f8::1/128", True),
    ("2a01::/32", False),           # wider than /48
    ("not-an-ip", False),
    ("", False),
])
def test_is_shareable_ip(cidr, ok):
    assert cc.is_shareable_ip(cidr) is ok


def test_report_to_json_has_exactly_the_protocol_fields():
    ts = datetime(2026, 12, 1, 8, 30, tzinfo=timezone.utc)
    r = cc.Report(type="ip", value="185.220.101.1/32", kind="analyst", category="other", family=None,
                  severity="high", first_seen=ts, last_seen=ts, count=1, md5=None, sha1=None)
    body = r.to_json()
    assert set(body) == {"type", "value", "kind", "category", "family", "severity", "first_seen",
                         "last_seen", "count", "md5", "sha1"}
    assert body["first_seen"] == "2026-12-01T08:30:00Z"
    json.dumps(body)


def test_weight_follows_b3():
    assert cc.weight("analyst", "ip", "low", "other") == 40
    assert cc.weight("alert", "ip", "high", "bruteforce") == 30
    assert cc.weight("alert", "ip", "critical", "c2") == 30
    assert cc.weight("alert", "ip", "medium", "bruteforce") == 15
    assert cc.weight("alert", "ip", "high", "phishing") == 15
    assert cc.weight("alert", "hash", "medium", "malware") == 30
    assert cc.weight("automatic", "hash", "critical", "malware") == 15


def test_dedupe_keeps_highest_weight_and_merges_times():
    t1 = datetime(2026, 12, 1, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 5, tzinfo=timezone.utc)
    auto = cc.Report("ip", "185.220.101.1/32", "automatic", "other", None, "medium", t1, t1, 1)
    analyst = cc.Report("ip", "185.220.101.1/32", "analyst", "other", None, "high", t2, t2, 1)
    other = cc.Report("ip", "45.33.32.156/32", "alert", "c2", None, "high", t1, t2, 1)
    out = cc.dedupe([auto, other, analyst])
    assert [r.value for r in out] == ["185.220.101.1/32", "45.33.32.156/32"]
    assert out[0].kind == "analyst" and out[0].severity == "high"
    assert out[0].first_seen == t1 and out[0].last_seen == t2 and out[0].count == 2


def test_dedupe_tie_is_deterministic():
    t = datetime(2026, 12, 1, tzinfo=timezone.utc)
    a = cc.Report("ip", "185.220.101.1/32", "alert", "phishing", None, "medium", t, t, 1)
    b = cc.Report("ip", "185.220.101.1/32", "automatic", "other", None, "medium", t, t, 1)
    assert cc.dedupe([a, b])[0].kind == cc.dedupe([b, a])[0].kind == "alert"
    c = cc.Report("ip", "185.220.101.1/32", "alert", "phishing", None, "high", t, t, 1)
    assert cc.dedupe([a, c])[0].severity == cc.dedupe([c, a])[0].severity == "high"


def test_url_report_guard():
    assert cc.shareable_url("http://example.com/payload.exe") == "http://example.com/payload.exe"
    assert cc.shareable_url("ftp://example.com/x") is None
    assert cc.shareable_url("http://user:pw@example.com/x") is None
    assert cc.shareable_url("http://example.com/?to=alice@example.com") == "http://example.com/"
    assert cc.shareable_url("http://example.com") == "http://example.com"
    assert cc.shareable_url("HTTPS://Login.Example.COM:8443/a/B?x=1#y") == "https://login.example.com:8443/a/B"


@pytest.mark.parametrize("url,expected", [
    ("https://login.example.com/?u=alice%40corp.com", "https://login.example.com/"),
    ("https://login.example.com/verify?u=alice%2540corp.com&t=1", "https://login.example.com/verify"),
    ("https://login.example.com/verify#alice@corp.com", "https://login.example.com/verify"),
    ("https://login.example.com/verify#YWxpY2VAY29ycC5jb20=", "https://login.example.com/verify"),
    ("https://login.example.com/o365/login.php?" + "&".join(f"k{i}=alice-corp.com-{i}" for i in range(200)),
     "https://login.example.com/o365/login.php"),
    ("https://login.example.com/u/alice%2540corp.com/login", None),     # double-encoded in the path
    ("https://login.example.com/u/alice%252540corp.com", None),        # triple-encoded
    ("https://login.example.com/u/alice%40corp.com", None),
    ("https://login.example.com/u/alice(at)corp.com", None),
    ("https://login.example.com/u/alice%20%5Bat%5D%20corp.com", None),
    ("https://alice%40corp.com@login.example.com/x", None),            # userinfo
    ("https://login.example.com/" + "%25" * 12 + "40", None),           # never settles: dropped
    ("https://login.example.com/x/YWxpY2VAY29ycC5jb20=", None),        # base64 address in a path segment
    ("https://login.example.com/x/YWxpY2VAY29ycC5jb20", None),         # unpadded
    ("https://login.example.com/r/%s=/go" % "YT8-Yj4_QGNvcnAuZXhhbXBsZQ==", None),      # urlsafe base64
    ("https://login.example.com/x/dGhpcyBpcyBhIGxvbmcgdG9rZW4=", "https://login.example.com/x/dGhpcyBpcyBhIGxvbmcgdG9rZW4="),
    ("https://login.example.com/x/aGVsbG8=", "https://login.example.com/x/aGVsbG8="),  # short: not decoded
])
def test_url_query_and_fragment_stripped_and_encoded_addresses_dropped(url, expected):
    out = cc.shareable_url(url)
    assert out == expected
    if out is not None:
        for secret in ("alice", "corp.com", "YWxp"):
            assert secret not in out
    assert cc.shareable_url("http://10.0.0.5/x") is None
    assert cc.shareable_url("http://185.220.101.1/x") == "http://185.220.101.1/x"
    assert cc.shareable_url("http://intranet.corp/x") is None
    assert cc.shareable_url("") is None
    assert cc.shareable_url(None) is None


def test_shareable_domain_rejects_internal_names():
    assert cc.shareable_domain("c2.example.com") == "c2.example.com"
    assert cc.shareable_domain("C2.Example.COM.") == "c2.example.com"
    assert cc.shareable_domain("fileserver.local") is None
    assert cc.shareable_domain("db.internal") is None
    assert cc.shareable_domain("1.0.0.10.in-addr.arpa") is None
    assert cc.shareable_domain("host.test") is None
    assert cc.shareable_domain("intranet") is None


def test_alert_severity_normalised():
    assert cc.alert_severity("critical") == "critical"
    assert cc.alert_severity("Medium") == "medium"
    assert cc.alert_severity("info") == "low"
    assert cc.alert_severity(None) == "high"
    assert cc.alert_severity("weird") == "high"


def test_limit_below_two_is_refused():
    import asyncio
    with pytest.raises(ValueError):
        asyncio.run(cc.collect(None, limit=1))
