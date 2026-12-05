"""The logs index takes the replicas and refresh interval set in Settings:
replicas capped so a single node can assign them, only changed values sent,
empty settings leave the index alone."""
import json
import os
import sys

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker.es_index_tuning import _number, changes, tune, wanted_settings  # noqa: E402


def test_number_reads_empty_and_broken_as_leave_alone():
    assert _number("", 5) is None and _number("abc", 5) is None and _number(None, 5) is None
    assert _number(" 3 ", 5) == 3 and _number("9", 5) == 5


def test_replicas_capped_at_data_nodes_minus_one():
    assert wanted_settings(1, None, data_nodes=1) == {"number_of_replicas": "0"}
    assert wanted_settings(2, None, data_nodes=3) == {"number_of_replicas": "2"}
    assert wanted_settings(5, None, data_nodes=3) == {"number_of_replicas": "2"}


def test_refresh_zero_is_the_elasticsearch_default():
    assert wanted_settings(None, 30, 1) == {"refresh_interval": "30s"}
    assert wanted_settings(None, 0, 1) == {"refresh_interval": "1s"}
    assert wanted_settings(None, None, 1) == {}


def test_only_differences_are_sent():
    assert changes({"number_of_replicas": "0"}, {"number_of_replicas": "0", "refresh_interval": "1s"}) == {}
    assert changes({"number_of_replicas": "1"}, {"number_of_replicas": "0"}) == {"number_of_replicas": "0"}
    assert changes({"refresh_interval": "1s"}, {"refresh_interval": "30s"}) == {"refresh_interval": "30s"}


def _client(index_settings: dict, data_nodes: int, puts: list) -> httpx.AsyncClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/_cluster/health":
            return httpx.Response(200, json={"number_of_data_nodes": data_nodes})
        if request.method == "GET" and request.url.path == "/logs/_settings":
            return httpx.Response(200, json={"logs": {"settings": index_settings}})
        if request.method == "PUT" and request.url.path == "/logs/_settings":
            puts.append(json.loads(request.content))
            return httpx.Response(200, json={"acknowledged": True})
        return httpx.Response(404)
    return httpx.AsyncClient(base_url="http://es", transport=httpx.MockTransport(handler))


async def test_tune_fixes_a_yellow_single_node():
    puts = []
    client = _client({"index.number_of_replicas": "1", "index.number_of_shards": "1"}, 1, puts)
    diff = await tune(client, "logs", replicas=0, refresh_seconds=30)
    assert diff == {"number_of_replicas": "0", "refresh_interval": "30s"}
    assert puts == [{"index": {"number_of_replicas": "0", "refresh_interval": "30s"}}]


async def test_tune_sends_nothing_when_already_set_or_unset():
    puts = []
    client = _client({"index.number_of_replicas": "0", "index.refresh_interval": "30s"}, 1, puts)
    assert await tune(client, "logs", replicas=0, refresh_seconds=30) == {}
    assert await tune(client, "logs", replicas=None, refresh_seconds=None) == {}
    assert puts == []
