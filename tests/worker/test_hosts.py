import pytest

from worker.hosts import parse_hostports, parse_urls


def test_parse_hostports_defaults_port():
    assert parse_hostports("a, b:6380", 5432) == [("a", 5432), ("b", 6380)]


def test_parse_hostports_rejects_empty_item():
    with pytest.raises(ValueError):
        parse_hostports("a,,b", 5432)


def test_parse_hostports_rejects_bad_port():
    with pytest.raises(ValueError):
        parse_hostports("a:notaport", 5432)


def test_parse_urls_drops_empty_items():
    assert parse_urls("http://a:9200, ,http://b:9200") == ["http://a:9200", "http://b:9200"]
