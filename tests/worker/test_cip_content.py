"""Pure parts of the Central Intel content connector (worker/cip_content.py): signature check
against the pinned keys, package parsing limits, local validation. No database."""
import io
import tarfile

import pytest

from tests.worker import cip_content_helpers as h
from worker import cip_content as cc


def pkg(items, key, **kw):
    return h.build(items, key, **kw)[0]


def test_verify_accepts_a_pinned_key_and_ignores_the_others():
    k1, k2 = h.new_key(), h.new_key()
    data = pkg([h.item("sigma", "r", h.SIGMA.format(title="t", exe="a.exe", level="high"))], k2)
    package = cc.parse_package(data)
    cc.verify(package, [h.pub_b64(k1), h.pub_b64(k2)])  # rotation: the second key signed it


def test_verify_rejects_unpinned_key_and_empty_list():
    k = h.new_key()
    package = cc.parse_package(pkg([], k))
    with pytest.raises(cc.PackageRejected):
        cc.verify(package, [h.pub_b64(h.new_key())])
    with pytest.raises(cc.PackageRejected, match="no pinned"):
        cc.verify(package, [])


def test_verify_ignores_a_malformed_pinned_key_but_still_uses_the_good_one():
    k = h.new_key()
    package = cc.parse_package(pkg([], k))
    cc.verify(package, ["not base64!!", "AAAA", h.pub_b64(k)])


def test_verify_rejects_a_manifest_changed_after_signing():
    k = h.new_key()
    data = pkg([], k)
    raw = io.BytesIO(data)
    out = io.BytesIO()
    with tarfile.open(fileobj=raw) as src, tarfile.open(fileobj=out, mode="w:gz") as dst:
        for m in src.getmembers():
            body = src.extractfile(m).read()
            if m.name == "manifest.json":
                body = body.replace(b'"stable"', b'"testin"')
            info = tarfile.TarInfo(m.name)
            info.size = len(body)
            dst.addfile(info, io.BytesIO(body))
    package = cc.parse_package(out.getvalue())
    with pytest.raises(cc.PackageRejected):
        cc.verify(package, [h.pub_b64(k)])


def test_parse_rejects_garbage_and_missing_manifest():
    with pytest.raises(cc.PackageRejected):
        cc.parse_package(b"not a tarball")
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        info = tarfile.TarInfo("objects/" + "a" * 64)
        info.size = 1
        t.addfile(info, io.BytesIO(b"x"))
    with pytest.raises(cc.PackageRejected):
        cc.parse_package(out.getvalue())


def test_parse_ignores_unexpected_member_names():
    k = h.new_key()
    data = pkg([h.item("sigma", "r", "x")], k)
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(data)) as src, tarfile.open(fileobj=out, mode="w:gz") as dst:
        for m in src.getmembers():
            info = tarfile.TarInfo(m.name)
            body = src.extractfile(m).read()
            info.size = len(body)
            dst.addfile(info, io.BytesIO(body))
        evil = tarfile.TarInfo("../../etc/passwd")
        evil.size = 1
        dst.addfile(evil, io.BytesIO(b"x"))
    package = cc.parse_package(out.getvalue())
    assert set(package.objects) == {h.sha("x")}


def test_parse_rejects_an_oversized_member(monkeypatch):
    monkeypatch.setattr(cc, "MAX_OBJECT_BYTES", 10)
    k = h.new_key()
    with pytest.raises(cc.PackageRejected):
        cc.parse_package(pkg([h.item("sigma", "r", "y" * 50)], k))


def test_local_validation_sigma_decoder():
    assert cc.sigma_errors(h.SIGMA.format(title="t", exe="a.exe", level="high")) == []
    assert cc.sigma_errors(h.BAD_SIGMA)
    assert cc.sigma_errors("")
    meta = cc.decoder_parse(h.DECODER.format(name="d1", log_type="app_x"))
    assert meta["log_type"] == "app_x" and meta["priority"] == 50
    assert cc.decoder_parse(h.BAD_DECODER) is None


def test_yara_check_without_a_validator_reports_a_reason(monkeypatch):
    monkeypatch.delenv("YARACHECK_PATH", raising=False)
    monkeypatch.setattr(cc.shutil, "which", lambda name: None)
    assert "yaracheck" in cc.yara_error(h.YARA.format(name="y1"))


FIXTURES = __import__("pathlib").Path(__file__).resolve().parents[1] / "fixtures" / "cip_content"


def test_package_built_by_the_rust_code_parses_and_verifies():
    """testing.tar.gz was written by CIP's own package code (cargo test -p content, the interop
    helper, test key of 42 bytes; not a real key). Always on: no env vars, no database."""
    pub = (FIXTURES / "pubkey.b64").read_text().strip()
    package = cc.parse_package((FIXTURES / "testing.tar.gz").read_bytes())
    cc.verify(package, [pub])
    manifest = cc.manifest_of(package, "testing")
    assert sorted((i["kind"], i["external_id"]) for i in manifest["items"]) == [
        ("decoder", "decoder:e2e-decoder"), ("sigma", "sigma:e2e-rule"), ("yara", "yara:e2e-yara")]
    for item in manifest["items"]:
        assert cc.sha256_hex(package.objects[item["sha256_hex"]]) == item["sha256_hex"]
    with pytest.raises(cc.PackageRejected):
        cc.verify(package, [h.pub_b64(h.new_key())])
