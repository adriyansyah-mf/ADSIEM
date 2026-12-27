"""Central Intel settings page with isolated API fixtures; never writes to a real backend.

Start Vite, then run DASHBOARD_TEST_URL=http://127.0.0.1:5173 pytest
tests/dashboard/test_central_intel_ui.py. Requires Playwright Chromium.
"""
import json
import os

import pytest

BASE_URL = os.environ.get("DASHBOARD_TEST_URL", "http://localhost:5173")
USER = {"id": "admin-fixture", "username": "alex.morgan", "email": "alex@example.test",
        "role": "superadmin", "group_id": None, "is_active": True}
DISCONNECTED = {"status": "disconnected", "cip_url": None, "installation_id": None, "org_id": None,
                "consent_version": None, "enrolled_at": None, "last_sync_at": None, "last_ok_at": None,
                "last_error": None}
CONNECTED = {**DISCONNECTED, "status": "connected", "cip_url": "https://cip.example.com",
          "installation_id": "9c1d0000-0000-4000-8000-000000000001",
          "org_id": "3f2a0000-0000-4000-8000-000000000002", "consent_version": 2,
          "enrolled_at": "2026-12-21T07:00:00Z", "last_sync_at": "2026-12-21T07:30:00Z",
          "last_ok_at": "2026-12-21T07:30:00Z"}
FROZEN = {**CONNECTED, "status": "frozen", "last_error": "identity_conflict: counter went backwards"}
CONTENT = {"mode": "auto", "channel": "stable", "last_run_at": "2026-12-21T07:30:00Z",
           "last_package_version": "stable@2026-12-21T06:00:00Z", "last_error": None,
           "last_summary": {"failed": 1, "failed_items": [{"kind": "rule", "name": "Fixture rule", "reason": "bad logsource"}]},
           "staged_version": None, "staged_at": None,
           "installed_versions": {"stable": "stable@2026-12-21T06:00:00Z"}}
CONSENT = {"version": 2, "text": "Fixture consent text about shared threat intelligence.", "org_name": "Example Org"}


@pytest.fixture
def central(page):
    from playwright.sync_api import expect

    page.add_init_script("localStorage.setItem('siem-auth', " + json.dumps(json.dumps({
        "state": {"accessToken": "fixture-only", "user": USER}, "version": 0,
    })) + ")")
    state = {"connection": dict(DISCONNECTED), "writes": [], "samples": [], "content": dict(CONTENT)}

    def respond(route):
        req = route.request
        path = req.url.split("?")[0].replace(BASE_URL, "")
        body, status = [], 200
        if path == "/api/auth/me":
            body = USER
        elif path == "/api/central-intel" and req.method == "GET":
            body = state["connection"]
        elif path == "/api/central-intel" and req.method == "DELETE":
            state["writes"].append(("DELETE", path, None))
            state["connection"] = dict(DISCONNECTED)
            body = state["connection"]
        elif path == "/api/central-intel/consent":
            state["writes"].append(("POST", path, req.post_data_json))
            body = CONSENT
        elif path == "/api/central-intel/connect":
            state["writes"].append(("POST", path, req.post_data_json))
            state["connection"] = dict(CONNECTED)
            body = state["connection"]
        elif path == "/api/central-intel/sent":
            body = {"total": 0, "items": []}
        elif path == "/api/central-intel/sent-samples":
            body = {"total": len(state["samples"]), "items": state["samples"]}
        elif path == "/api/central-intel/content" and req.method == "GET":
            body = state["content"]
        elif path == "/api/central-intel/content" and req.method == "PUT":
            state["writes"].append(("PUT", path, req.post_data_json))
            state["content"] = {**state["content"], **req.post_data_json}
            body = state["content"]
        elif path == "/api/central-intel/content/apply":
            state["writes"].append(("POST", path, None))
            state["content"] = {**state["content"], "staged_version": None}
            status, body = 202, {"queued": True}
        elif path == "/api/central-intel/sync":
            state["writes"].append(("POST", path, None))
            status, body = 202, {"queued": True}
        route.fulfill(status=status, content_type="application/json", body=json.dumps(body))

    page.route(BASE_URL + "/api/**", respond)
    yield state, expect


def test_connect_form_when_disconnected(page, central):
    _, expect = central
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_role("heading", name="Central Intel", exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_label("URL Central Intel")).to_be_visible()
    expect(page.get_by_label("Token enrollment")).to_be_visible()
    expect(page.get_by_role("button", name="Lanjut")).to_be_visible()
    expect(page.get_by_role("button", name="Putuskan")).to_have_count(0)
    for name in ("Status", "Dikirim", "Diterima"):  # §10: the audit tabs stay while disconnected
        expect(page.get_by_role("button", name=name, exact=True)).to_be_visible()


def test_connect_disabled_until_consent_checked(page, central):
    state, expect = central
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_label("URL Central Intel").fill("https://cip.example.com")
    page.get_by_label("Token enrollment").fill("fixture-token")
    page.get_by_role("button", name="Lanjut").click()
    expect(page.get_by_text(CONSENT["text"])).to_be_visible()
    expect(page.get_by_text("Example Org")).to_be_visible()
    connect = page.get_by_role("button", name="Hubungkan")
    expect(connect).to_be_disabled()
    page.get_by_label("Saya setuju").check()
    expect(connect).to_be_enabled()
    connect.click()
    expect(page.get_by_text("Terhubung", exact=True)).to_be_visible()
    expect(page.get_by_label("Token enrollment")).to_have_count(0)
    assert ("POST", "/api/central-intel/connect",
            {"cip_url": "https://cip.example.com", "token": "fixture-token",
             "consent_version": 2, "accept": True}) in state["writes"]


def test_frozen_banner_offers_reenroll(page, central):
    state, expect = central
    state["connection"] = dict(FROZEN)
    page.goto(BASE_URL + "/settings/central-intel")
    banner = page.get_by_role("alert")
    expect(banner).to_contain_text(FROZEN["last_error"])
    page.get_by_role("button", name="Enroll ulang").first.click()
    expect(page.get_by_label("Token enrollment")).to_be_visible()
    expect(page.get_by_role("button", name="Lanjut")).to_be_visible()


def test_disconnect_confirms_and_returns_to_connect_form(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("https://cip.example.com")).to_be_visible(timeout=15000)
    page.get_by_role("button", name="Putuskan").click()
    assert ("DELETE", "/api/central-intel", None) not in state["writes"]
    page.get_by_role("dialog").get_by_role("button", name="Putuskan").click()
    expect(page.get_by_label("Token enrollment")).to_be_visible()
    assert ("DELETE", "/api/central-intel", None) in state["writes"]


def test_sync_now_queues_sync(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Sync now").click()
    expect(page.get_by_text("Sync dijadwalkan")).to_be_visible()
    assert ("POST", "/api/central-intel/sync", None) in state["writes"]


def test_private_key_never_rendered(page, central):
    state, expect = central
    assert not any("key" in k for k in CONNECTED)
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("https://cip.example.com")).to_be_visible(timeout=15000)
    assert "private" not in page.inner_text("body").lower()


def test_connected_status_chip_shows_terhubung(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("Terhubung", exact=True)).to_be_visible(timeout=15000)


def test_connected_page_has_status_sent_received_tabs(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    for name in ("Status", "Dikirim", "Diterima"):
        expect(page.get_by_role("button", name=name, exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_text("https://cip.example.com")).to_be_visible()


def _sample(sha, state, reason=None):
    return {"sha256": sha, "state": state, "reason": reason, "size": 2048, "file_type": "pe",
            "engine": "yara", "label": "Emotet", "sent_at": "2026-12-21T07:30:00Z"}


def test_sent_tab_shows_samples_table(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    state["samples"] = [_sample("a1" * 32, "uploaded"), _sample("b2" * 32, "known"),
                        _sample("c3" * 32, "skipped", "sample_too_large")]
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Dikirim", exact=True).click()
    expect(page.get_by_text("Sampel", exact=True)).to_be_visible(timeout=15000)
    expect(page.get_by_text("Terunggah", exact=True)).to_be_visible()
    expect(page.get_by_text("Sudah ada di pusat", exact=True)).to_be_visible()
    expect(page.get_by_text("Dilewati (sample_too_large)", exact=True)).to_be_visible()
    expect(page.get_by_text("a1a1a1a1…")).to_be_visible()


def test_sent_tab_samples_empty_text(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Dikirim", exact=True).click()
    expect(page.get_by_text("Belum ada sampel yang dikirim.")).to_be_visible(timeout=15000)


def test_content_status_shows_version_failed_objects_and_stale(page, central):
    state, expect = central
    state["connection"] = {**CONNECTED, "sharing_stale": True}
    page.goto(BASE_URL + "/settings/central-intel")
    expect(page.get_by_text("stable@2026-12-21T06:00:00Z")).to_be_visible(timeout=15000)
    expect(page.get_by_text("Fixture rule")).to_be_visible()
    expect(page.get_by_text("bad logsource")).to_be_visible()
    expect(page.get_by_text("Tertunda (sharing_stale)")).to_be_visible()
    expect(page.get_by_role("button", name="Terapkan paket")).to_have_count(0)


def test_content_channel_and_mode_save(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_label("Channel").select_option("testing")
    expect(page.get_by_text("Pengaturan konten disimpan.")).to_be_visible(timeout=15000)
    page.get_by_label("Mode").select_option("staged")
    assert ("PUT", "/api/central-intel/content", {"channel": "testing"}) in state["writes"]
    assert ("PUT", "/api/central-intel/content", {"mode": "staged"}) in state["writes"]


def test_staged_package_apply_needs_confirmation(page, central):
    state, expect = central
    state["connection"] = dict(CONNECTED)
    state["content"] = {**CONTENT, "mode": "staged", "staged_version": "stable@2026-12-22T06:00:00Z",
                        "staged_at": "2026-12-22T06:05:00Z"}
    page.goto(BASE_URL + "/settings/central-intel")
    page.get_by_role("button", name="Terapkan paket").click()
    assert ("POST", "/api/central-intel/content/apply", None) not in state["writes"]
    page.get_by_role("dialog").get_by_role("button", name="Terapkan", exact=True).click()
    expect(page.get_by_text("Penerapan paket dijadwalkan")).to_be_visible(timeout=15000)
    assert ("POST", "/api/central-intel/content/apply", None) in state["writes"]
