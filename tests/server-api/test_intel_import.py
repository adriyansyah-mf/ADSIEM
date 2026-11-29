"""Indicator import preview: text, CSV and STIX parsing and where each goes."""
import json

import pytest

from app.services import intel_import as intel

SHA = "9f2c" + "0" * 56 + "a41e"


def by_value(result):
    return {item["value"]: item for item in result["indicators"]}


def test_defanged_text_is_classified_by_destination():
    result = intel.parse(f"hxxps://evil[.]example/payload 203.0.113[.]9, 198.51.100.0/24; {SHA.upper()}\n"
                         "d41d8cd98f00b204e9800998ecf8427e bad-domain[.]com hello")
    items = by_value(result)
    assert result["format"] == "text"
    assert items["https://evil.example/payload"]["destination"] == "web_blocks"
    assert items["https://evil.example/payload"]["normalized"] == "evil.example"
    assert items["203.0.113.9"] == {**items["203.0.113.9"], "kind": "ip", "normalized": "203.0.113.9/32", "destination": "ip_blocks"}
    assert items["198.51.100.0/24"]["kind"] == "cidr"
    assert items[SHA.upper()]["normalized"] == SHA and items[SHA.upper()]["destination"] == "malware_hashes"
    assert items["d41d8cd98f00b204e9800998ecf8427e"]["destination"] is None  # MD5: reported, not blockable
    assert items["bad-domain.com"]["destination"] == "web_blocks"
    assert result["counts"] == {"ip_blocks": 2, "web_blocks": 2, "malware_hashes": 1, "unsupported": 1}
    assert result["skipped"] == 1 and result["skipped_samples"] == ["hello"]


def test_free_text_file_names_are_not_domains_and_duplicates_collapse():
    result = intel.parse("invoice.pdf svchost.exe evil.example EVIL.example 203.0.113.9 203.0.113.9")
    assert [i["value"] for i in result["indicators"]] == ["evil.example", "203.0.113.9"]
    assert result["skipped"] == 2


def test_unblockable_ips_are_kept_with_the_reason():
    items = by_value(intel.parse("127.0.0.1 10.0.0.0/8 10.1.2.3"))
    assert items["127.0.0.1"]["destination"] is None and "loopback" in items["127.0.0.1"]["note"]
    assert items["10.0.0.0/8"]["destination"] is None and "broad" in items["10.0.0.0/8"]["note"]
    assert items["10.1.2.3"]["destination"] == "ip_blocks" and "Private" in items["10.1.2.3"]["note"]


def test_csv_with_header_uses_indicator_and_description_columns():
    content = "type,indicator,description\nip,203.0.113.9,Cobalt Strike C2\ndomain,login-micros0ft.com,Phishing\nfile,report.pdf,lure\n"
    result = intel.parse(content)
    items = by_value(result)
    assert result["format"] == "csv"
    assert items["203.0.113.9"]["reason"] == "Cobalt Strike C2"
    assert items["login-micros0ft.com"]["reason"] == "Phishing"
    # an explicit indicator column is trusted, but report.pdf is still a domain the web blocklist would take
    assert "report.pdf" in items


def test_csv_without_header_scans_every_cell():
    result = intel.parse("203.0.113.9;first seen 2024\nevil.example;c2", "csv")
    assert {i["value"] for i in result["indicators"]} == {"203.0.113.9", "evil.example"}


def test_stix_bundle_patterns_and_observables():
    bundle = {"type": "bundle", "objects": [
        {"type": "indicator", "name": "C2 server", "pattern_type": "stix",
         "pattern": "[ipv4-addr:value = '203.0.113.9'] OR [domain-name:value = 'c2.example']"},
        {"type": "indicator", "name": "Dropper", "pattern": f"[file:hashes.'SHA-256' = '{SHA}']"},
        {"type": "indicator", "name": "Mail", "pattern": "[email-addr:value = 'a@b.example']"},
        {"type": "url", "value": "http://phish.example/login"},
        {"type": "file", "hashes": {"MD5": "d41d8cd98f00b204e9800998ecf8427e", "SHA-256": SHA}},
        {"type": "malware", "name": "ignored"},
    ]}
    result = intel.parse(json.dumps(bundle))
    items = by_value(result)
    assert result["format"] == "stix"
    assert items["203.0.113.9"]["reason"] == "C2 server" and items["c2.example"]["reason"] == "C2 server"
    assert items[SHA]["reason"] == "Dropper"
    assert items["http://phish.example/login"]["normalized"] == "phish.example"
    assert len([i for i in result["indicators"] if i["normalized"] == SHA]) == 1
    assert result["skipped_samples"] == ["email-addr:value"]


def test_bad_stix_is_a_clear_error():
    with pytest.raises(ValueError, match="Not valid JSON"):
        intel.parse("{not json", "stix")


def test_large_input_is_truncated():
    content = "\n".join(f"203.0.{i // 250}.{i % 250 + 1}" for i in range(intel.MAX_INDICATORS + 5))
    result = intel.parse(content)
    assert result["truncated"] is True and len(result["indicators"]) == intel.MAX_INDICATORS
