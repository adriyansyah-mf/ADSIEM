# tests/worker/test_ioc_whitelist.py
"""IoC whitelist matching shared by the worker and server-api (pure functions)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402

from worker.ioc_whitelist import Entry, WhitelistError, match, normalize_entry  # noqa: E402

HASH = "A" * 64


def e(ioc_type, value, mode="protect"):
    return Entry("id-" + value, ioc_type, value, mode, "test")


@pytest.mark.parametrize("ioc_type,value,want", [
    ("ip", "103.204.15.5", ("ip", "103.204.15.5")),
    ("cidr", "103.204.15.5/32", ("ip", "103.204.15.5")),
    ("ip", "::ffff:1.2.3.4", ("ip", "1.2.3.4")),
    ("cidr", "103.204.15.77/24", ("cidr", "103.204.15.0/24")),
    ("ip", "10.0.0.0/8", ("cidr", "10.0.0.0/8")),
    ("domain", "Mail.Example.COM.", ("domain", "mail.example.com")),
    ("sha256", HASH, ("sha256", "a" * 64)),
])
def test_normalize_entry_canonicalises(ioc_type, value, want):
    assert normalize_entry(ioc_type, value) == want


@pytest.mark.parametrize("ioc_type,value", [
    ("cidr", "0.0.0.0/0"),
    ("cidr", "::/0"),
    ("cidr", "10.0.0.0/7"),
    ("cidr", "2001:db8::/31"),
    ("ip", "not-an-ip"),
    ("sha256", "a" * 63),
    ("md5", "abc"),
    ("domain", ""),
])
def test_normalize_entry_rejects(ioc_type, value):
    with pytest.raises(WhitelistError):
        normalize_entry(ioc_type, value)


def test_match_ip_cidr_overlap():
    host, net = e("ip", "103.204.15.5"), e("cidr", "103.204.15.0/24")
    for probe in ("103.204.15.5", "103.204.15.0/24", "103.204.0.0/16"):
        assert match(probe, [host]) is host
    assert match("103.204.15.250", [net]) is net
    assert match("103.204.15.5/32", [net]) is net
    assert match("103.204.16.1", [host, net]) is None
    assert match("::ffff:103.204.15.250", [net]) is net


def test_match_domain_parent():
    d = e("domain", "example.com")
    assert match("mail.example.com", [d]) is d
    assert match("example.com", [d]) is d
    assert match("notexample.com", [d]) is None
    assert match("https://MAIL.example.com/x", [d]) is d


def test_match_hash_case_insensitive():
    h = e("sha256", "a" * 64)
    assert match(HASH, [h]) is h
    assert match("b" * 64, [h]) is None


def test_match_ignores_garbage_and_wrong_kind():
    assert match("", [e("ip", "1.2.3.4")]) is None
    assert match("%%%", [e("ip", "1.2.3.4"), e("domain", "example.com")]) is None
    assert match("1.2.3.4", [e("domain", "example.com")]) is None


def test_match_returns_first_by_input_order():
    first, second = e("cidr", "10.0.0.0/8", "silence"), e("ip", "10.1.1.1", "protect")
    assert match("10.1.1.1", [first, second]) is first


def test_match_looks_at_the_host_of_a_url_for_ip_entries():
    host = e("ip", "103.204.15.5")
    assert match("http://103.204.15.5/login", [host]) is host
    assert match("https://103.204.15.5:8443/x", [host]) is host
    assert match("http://103.204.15.6/login", [host]) is None
