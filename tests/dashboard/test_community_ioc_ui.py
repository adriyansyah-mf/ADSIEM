"""Community IOC sharing UI with isolated API fixtures; never writes to a real backend.

Start Vite, then run DASHBOARD_TEST_URL=http://127.0.0.1:5173 pytest
tests/dashboard/test_community_ioc_ui.py. Requires Playwright Chromium.
"""
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

BASE_URL = os.environ.get("DASHBOARD_TEST_URL", "http://localhost:5173")
SUPER = {"id": "admin-fixture", "username": "alex.morgan", "email": "alex@example.test",
         "role": "superadmin", "group_id": None, "is_active": True}
SCOPED = {**SUPER, "id": "analyst-fixture", "username": "sam.lee", "role": "admin", "group_id": "g1"}
CONNECTED = {"status": "connected", "cip_url": "https://cip.example.com",
             "installation_id": "9c1d0000-0000-4000-8000-000000000001",
             "org_id": "3f2a0000-0000-4000-8000-000000000002", "consent_version": 2,
             "enrolled_at": "2026-12-21T07:00:00Z", "last_sync_at": "2026-12-21T07:30:00Z",
             "last_ok_at": "2026-12-21T07:30:00Z", "last_error": None, "sharing_stale": False,
             "community_cursor": 5, "last_upload_ok_at": "2026-12-21T07:30:00Z"}
IP = "198.51.100.7"
DOMAIN = "bad.example.com"
SHA = "a" * 64


def hours_ago(n):
    return (datetime.now(timezone.utc) - timedelta(hours=n)).isoformat()


def community(**kw):
    return {"org_count": 3, "others": 3, "category": "bruteforce", "family": None, "score": 80,
            "last_seen": hours_ago(2), "expires_at": None, **kw}


def ip_row(id_, cidr, source, community=None, group="*"):
    return {"id": id_, "cidr": cidr, "group_id": group, "source": source, "status": "active", "reason": "r",
            "alert_id": None, "created_at": None, "expires_at": None, "community": community}


def web_row(id_, domain, source, community=None, group="*"):
    return {"id": id_, "domain": domain, "group_id": group, "source": source, "status": "active",
            "reason": "r", "sample_url": None, "alert_id": None, "created_at": None, "expires_at": None,
            "community": community}


def hash_row(sha, source, community=None, status="active"):
    return {"sha256": sha, "source": source, "label": "Emotet", "file_type": "exe", "reference": "",
            "status": status, "added_by": None, "first_seen": hours_ago(5), "added_at": hours_ago(5),
            "last_seen": hours_ago(1), "community": community}


@pytest.fixture
def env(page):
    from playwright.sync_api import expect

    state = {"user": SUPER, "connection": dict(CONNECTED), "sent": [], "received": [], "ip": [], "web": [],
             "hashes": [], "writes": []}

    def login(user):
        state["user"] = user
        page.add_init_script("localStorage.setItem('siem-auth', " + json.dumps(json.dumps({
            "state": {"accessToken": "fixture-only", "user": user}, "version": 0})) + ")")

    def respond(route):
        req = route.request
        path = req.url.split("?")[0].replace(BASE_URL, "")
        body, status = {}, 200
        if path == "/api/auth/me":
            body = state["user"]
        elif path == "/api/central-intel":
            body = state["connection"]
        elif path == "/api/central-intel/sent":
            body = {"total": len(state["sent"]), "items": state["sent"]}
        elif path == "/api/central-intel/received":
            body = {"total": len(state["received"]), "items": state["received"]}
        elif path == "/api/ip-blocks" and req.method == "GET":
            body = {"total": len(state["ip"]), "mode": "block", "items": state["ip"]}
        elif path == "/api/web-blocks" and req.method == "GET":
            body = {"total": len(state["web"]), "items": state["web"]}
        elif path == "/api/malware-hashes" and req.method == "GET":
            body = {"total": len(state["hashes"]), "items": state["hashes"], "counts": [], "feed": {}}
        elif req.method in ("DELETE", "PATCH"):
            state["writes"].append((req.method, req.url.replace(BASE_URL, ""), req.post_data_json if req.post_data else None))
            body = {"status": "removed"}
        elif path == "/api/settings":
            body = []
        route.fulfill(status=status, content_type="application/json", body=json.dumps(body))

    login(SUPER)
    page.route(BASE_URL + "/api/**", respond)
    state["login"] = login
    yield state, expect


def deletes(state):
    return [w for w in state["writes"] if w[0] == "DELETE"]


def test_sent_tab_lists_items(page, env):
    state, expect = env
    state["sent"] = [{"batch_id": "11111111-1111-4111-8111-111111111111", "ioc_type": "ip", "value": IP + "/32",
                      "kind": "ioc", "category": "scanner", "sent_at": hours_ago(1)}]
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Dikirim").click()
    for col in ("Tipe", "Nilai", "Jenis", "Kategori", "Batch", "Waktu"):
        expect(page.get_by_role("columnheader", name=col, exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_role("cell", name=IP + "/32")).to_be_visible()
    expect(page.get_by_role("cell", name="scanner")).to_be_visible()


def test_received_tab_shows_dismissed_reason(page, env):
    state, expect = env
    state["received"] = [
        {"ioc_type": "domain", "value": DOMAIN, "state": "withdrawn", "score": 70, "org_count": 2, "own": False,
         "category": "phishing", "family": None, "severity": None, "last_seen": hours_ago(3),
         "expires_at": None, "dismissed_reason": "false_positive"},
        {"ioc_type": "ip", "value": IP, "state": "active", "score": 80, "org_count": 4, "own": True,
         "category": "bruteforce", "family": None, "severity": None, "last_seen": hours_ago(3),
         "expires_at": None, "dismissed_reason": None}]
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Diterima").click()
    for col in ("Tipe", "Nilai", "Status", "Skor", "Org", "Kategori/Family", "Kedaluwarsa", "Diabaikan"):
        expect(page.get_by_role("columnheader", name=col, exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_role("row", name=DOMAIN)).to_contain_text("False positive")
    expect(page.get_by_role("row", name=IP)).not_to_contain_text("False positive")


def test_sharing_stale_banner(page, env):
    state, expect = env
    state["connection"] = {**CONNECTED, "sharing_stale": True}
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("Daftar komunitas dihentikan: belum ada unggahan IOC yang berhasil dalam 7 hari. "
                            "Rules dan update tetap berjalan.")).to_be_visible(timeout=15000)


def test_no_banner_when_not_stale(page, env):
    _, expect = env
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("Terhubung", exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_text("Daftar komunitas dihentikan")).to_have_count(0)


def test_community_badge_on_ip_list(page, env):
    state, expect = env
    state["ip"] = [ip_row("ip-1", IP + "/32", "community", community())]
    page.goto(BASE_URL + "/ip-blocklist")
    expect(page.get_by_text("Community · 3 org · brute force · terakhir 2 jam lalu")).to_be_visible(timeout=15000)


def test_community_badge_own_report(page, env):
    state, expect = env
    state["ip"] = [ip_row("ip-1", IP + "/32", "community", community(org_count=1, others=0, own=True))]
    page.goto(BASE_URL + "/ip-blocklist")
    expect(page.get_by_text("Community · dilaporkan oleh Anda")).to_be_visible(timeout=15000)


def test_community_badge_on_web_and_hash_lists(page, env):
    state, expect = env
    state["web"] = [web_row("w-1", DOMAIN, "community", community(category="c2"))]
    page.goto(BASE_URL + "/web-protection")
    expect(page.get_by_text("Community · 3 org · C2 · terakhir 2 jam lalu")).to_be_visible(timeout=15000)
    state["hashes"] = [hash_row(SHA, "community", community(category="other"))]
    page.goto(BASE_URL + "/malware-hashes")
    expect(page.get_by_text("Community · 3 org · lainnya · terakhir 2 jam lalu")).to_be_visible(timeout=15000)


def test_local_row_shows_community_badge(page, env):
    state, expect = env
    also = community(org_count=4, others=3)
    state["ip"] = [ip_row("ip-1", IP + "/32", "manual", also), ip_row("ip-2", "198.51.100.8/32", "manual", None),
                   ip_row("ip-3", "198.51.100.9/32", "manual", community(org_count=1, others=0, own=True))]
    page.goto(BASE_URL + "/ip-blocklist")
    expect(page.get_by_text("dilaporkan juga oleh 3 org")).to_have_count(1, timeout=15000)
    expect(page.get_by_role("row", name=IP + "/32")).to_contain_text("dilaporkan juga oleh 3 org")
    expect(page.get_by_role("row", name="198.51.100.8")).not_to_contain_text("dilaporkan juga")
    expect(page.get_by_role("row", name="198.51.100.9")).not_to_contain_text("dilaporkan")
    state["web"] = [web_row("w-1", DOMAIN, "manual", also, group="g1")]
    page.goto(BASE_URL + "/web-protection")
    expect(page.get_by_text("dilaporkan juga oleh 3 org")).to_be_visible(timeout=15000)
    state["hashes"] = [hash_row(SHA, "analyst", also)]
    page.goto(BASE_URL + "/malware-hashes")
    expect(page.get_by_text("dilaporkan juga oleh 3 org")).to_be_visible(timeout=15000)


def test_tabs_stay_after_disconnect_for_audit(page, env):
    state, expect = env
    state["connection"] = {**CONNECTED, "status": "disconnected"}
    state["sent"] = [{"batch_id": "11111111-1111-4111-8111-111111111111", "ioc_type": "ip", "value": IP + "/32",
                      "kind": "ioc", "category": "scanner", "sent_at": hours_ago(1)}]
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_label("Token enrollment")).to_be_visible(timeout=15000)
    page.get_by_role("button", name="Dikirim", exact=True).click()
    expect(page.get_by_role("cell", name=IP + "/32")).to_be_visible()
    expect(page.get_by_label("Token enrollment")).to_have_count(0)
    page.get_by_role("button", name="Diterima", exact=True).click()
    expect(page.get_by_role("columnheader", name="Diabaikan", exact=True)).to_be_visible()


def test_dismiss_requires_reason(page, env):
    state, expect = env
    state["ip"] = [ip_row("ip-1", IP + "/32", "community", community())]
    page.goto(BASE_URL + "/ip-blocklist")
    page.get_by_role("button", name=f"Remove {IP}/32").click()
    dialog = page.get_by_role("dialog")
    expect(dialog.get_by_role("heading", name="Hapus entri komunitas")).to_be_visible()
    expect(dialog.get_by_text("Hanya false positive yang dikirim ke Central Intel.")).to_be_visible()
    remove = dialog.get_by_role("button", name="Hapus", exact=True)
    expect(remove).to_be_disabled()
    dialog.get_by_label("False positive").check()
    expect(remove).to_be_enabled()
    remove.click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert [w[1] for w in deletes(state)] == ["/api/ip-blocks/ip-1?reason=false_positive"]


def test_dismiss_not_relevant_option(page, env):
    state, expect = env
    state["ip"] = [ip_row("ip-1", IP + "/32", "community", community())]
    page.goto(BASE_URL + "/ip-blocklist")
    page.get_by_role("button", name=f"Remove {IP}/32").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("Tidak relevan untuk kami").check()
    dialog.get_by_role("button", name="Hapus", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert [w[1] for w in deletes(state)] == ["/api/ip-blocks/ip-1?reason=not_relevant"]


def test_local_row_delete_has_no_reason_dialog(page, env):
    state, expect = env
    state["ip"] = [ip_row("ip-2", "203.0.113.9/32", "manual")]
    page.goto(BASE_URL + "/ip-blocklist")
    page.get_by_role("button", name="Remove 203.0.113.9/32").click()
    expect(page.get_by_text("Removed from the blocklist")).to_be_visible(timeout=15000)
    assert page.get_by_role("dialog").count() == 0
    assert [w[1] for w in deletes(state)] == ["/api/ip-blocks/ip-2"]


def test_web_community_delete_asks_reason_for_superadmin(page, env):
    state, expect = env
    state["web"] = [web_row("w-1", DOMAIN, "community", community())]
    page.goto(BASE_URL + "/web-protection")
    page.get_by_role("button", name="Unblock").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("Tidak relevan untuk kami").check()
    dialog.get_by_role("button", name="Hapus", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert [w[1] for w in deletes(state)] == ["/api/web-blocks/w-1?reason=not_relevant"]


def test_scoped_user_web_community_delete_has_no_reason_dialog(page, env):
    state, expect = env
    state["login"](SCOPED)
    state["web"] = [web_row("w-1", DOMAIN, "community", community())]
    page.goto(BASE_URL + "/web-protection")
    with page.expect_request(lambda r: r.method == "DELETE" and "/api/web-blocks/w-1" in r.url):
        page.get_by_role("button", name="Allow for my group").click()
    assert page.get_by_role("dialog").count() == 0
    assert [w[1] for w in deletes(state)] == ["/api/web-blocks/w-1"]


def test_hash_allow_community_asks_reason_for_superadmin(page, env):
    state, expect = env
    state["hashes"] = [hash_row(SHA, "community", community())]
    page.goto(BASE_URL + "/malware-hashes")
    page.get_by_role("button", name="Not malware").click()
    dialog = page.get_by_role("dialog")
    dialog.get_by_label("False positive").check()
    dialog.get_by_role("button", name="Hapus", exact=True).click()
    expect(page.get_by_role("dialog")).to_have_count(0)
    assert state["writes"] == [("PATCH", f"/api/malware-hashes/{SHA}/status",
                                {"status": "allowed", "reason": "false_positive"})]


def test_hash_allow_community_disabled_for_non_superadmin(page, env):
    state, expect = env
    state["login"](SCOPED)
    state["hashes"] = [hash_row(SHA, "community", community()), hash_row("b" * 64, "analyst")]
    page.goto(BASE_URL + "/malware-hashes")
    button = page.get_by_role("row", name="Emotet").first.get_by_role("button", name="Not malware")
    expect(button).to_be_disabled(timeout=15000)
    expect(button).to_have_attribute("title", "Hanya superadmin yang dapat menolak entri komunitas")
    expect(page.get_by_role("button", name="Not malware")).to_have_count(2)
    expect(page.get_by_role("button", name="Not malware").nth(1)).to_be_enabled()


def test_source_filters_offer_community(page, env):
    state, expect = env
    page.goto(BASE_URL + "/malware-hashes")
    expect(page.locator("select option", has_text="Community").first).to_be_attached(timeout=15000)
    page.goto(BASE_URL + "/web-protection")
    expect(page.get_by_label("Source").locator("option", has_text="Community")).to_be_attached(timeout=15000)
