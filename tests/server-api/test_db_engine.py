"""Multi-host Postgres engine arguments (app/core/db_engine.py)."""
import pytest

from app.core.db_engine import build_engine, engine_args

URL = "postgresql+asyncpg://u:p@h:5432/d"


def test_single_host_is_unchanged():
    url, kwargs = engine_args(URL, "")
    assert url == URL
    assert kwargs == {}
    assert build_engine(URL, "").url.host == "h"


def test_host_list_goes_to_connect_args():
    url, kwargs = engine_args(URL, "a:5432,b:5433")
    assert kwargs["connect_args"] == {
        "host": ["a", "b"],
        "port": [5432, 5433],
        "target_session_attrs": "read-write",
    }
    assert url.drivername == "postgresql+asyncpg"
    assert (url.username, url.password, url.database) == ("u", "p", "d")
    assert url.host is None and url.port is None


def test_host_without_port_defaults_to_5432():
    _, kwargs = engine_args(URL, "a,b:6000")
    assert kwargs["connect_args"]["port"] == [5432, 6000]


def test_existing_connect_args_are_merged():
    eng = build_engine(URL, "a,b", connect_args={"timeout": 3})
    assert eng.pool is not None


def test_pool_pre_ping_is_set_on_multi_host_engine():
    assert build_engine(URL, "a,b").pool._pre_ping is True


def test_pool_pre_ping_is_set_on_single_host_engine():
    assert build_engine(URL, "").pool._pre_ping is True


def test_bad_host_list_raises():
    with pytest.raises(ValueError):
        engine_args(URL, "a,,b")
