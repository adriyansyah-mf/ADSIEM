"""A decoder's name, log type, priority and enabled flag come from its YAML,
so the list shows (and the worker orders by) what the author wrote."""
import pytest
from fastapi import HTTPException

from app.api.routes.decoders import _validate_decoder_yaml, yaml_columns

YAML = """name: ssh_failed
log_type: linux_auth
type: regex
priority: 20
enabled: false
pattern: 'Failed password for (?P<user>\\S+)'
"""


def test_columns_follow_the_yaml():
    assert yaml_columns(_validate_decoder_yaml(YAML)) == {
        "name": "ssh_failed", "log_type": "linux_auth", "priority": 20, "is_enabled": False}


def test_missing_or_odd_keys_are_left_to_the_caller():
    assert yaml_columns({"type": "json"}) == {}
    assert yaml_columns({"name": "  ", "log_type": 7, "priority": "high", "enabled": "yes"}) == {"log_type": "7"}


def test_long_values_fit_the_columns():
    cols = yaml_columns({"name": "n" * 300, "log_type": "t" * 300})
    assert (len(cols["name"]), len(cols["log_type"])) == (255, 100)


def test_invalid_yaml_rejected():
    with pytest.raises(HTTPException) as e:
        _validate_decoder_yaml("type: regex\n")
    assert e.value.status_code == 422


def test_switch_rewrites_the_yaml_flag():
    from app.api.routes.decoders import set_enabled
    assert set_enabled(YAML, True) == YAML.replace("enabled: false", "enabled: true")
    nested = "name: x\nfields:\n  enabled: keep\npattern: 'a'\n"
    assert set_enabled(nested, False) == nested  # only the top-level key, and none here
    assert yaml_columns(_validate_decoder_yaml(set_enabled(YAML, True)))["is_enabled"] is True
