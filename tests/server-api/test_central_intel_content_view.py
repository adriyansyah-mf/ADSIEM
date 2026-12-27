"""The content status view the dashboard reads: installed version per channel, no database."""
from datetime import datetime, timezone
from types import SimpleNamespace

from app.api.routes.central_intel import _content_view


def _row(**over):
    base = dict(mode="staged", channel="testing", content_keys=[], last_run_at=datetime(2026, 12, 21, tzinfo=timezone.utc),
                last_package_version="testing@2", last_error=None, last_summary={"failed_items": []},
                staged_package=None, staged_version="testing@3", staged_at=None,
                applied_generated_at={"testing": "2", "stable": "1"})
    return SimpleNamespace(**{**base, **over})


def test_installed_versions_are_listed_per_channel():
    assert _content_view(_row())["installed_versions"] == {"stable": "stable@1", "testing": "testing@2"}


def test_no_state_row_has_no_installed_versions():
    assert _content_view(None)["installed_versions"] == {}


def test_staged_version_hidden_without_a_held_package():
    assert _content_view(_row())["staged_version"] is None
    assert _content_view(_row(staged_package=b"x"))["staged_version"] == "testing@3"


def test_cip_newer_available_is_exposed_on_rule_decoder_and_yara_schemas():
    from app.schemas.schemas import DecoderOut, RuleListItem, YaraRuleOut
    for model in (RuleListItem, DecoderOut, YaraRuleOut):
        assert model.model_fields["cip_newer_available"].default is False
