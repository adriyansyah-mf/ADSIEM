"""Which agent is behind an address (app/services/agent_addresses.py)."""
import asyncio

from sqlalchemy.dialects import postgresql

from app.services import agent_addresses as aa


def test_canonical_drops_addresses_no_host_is_known_by():
    assert aa.canonical(" 192.168.1.20 ") == "192.168.1.20"
    assert aa.canonical("2001:DB8:0:0::5") == "2001:db8::5"
    assert aa.canonical("::ffff:10.0.0.7") == "10.0.0.7"
    assert aa.canonical("fe80::1%eth0") is None
    for junk in ("127.0.0.1", "::1", "169.254.1.1", "224.0.0.251", "0.0.0.0", "nope", ""):
        assert aa.canonical(junk) is None


def test_heartbeat_prefers_reported_addresses_over_the_peer():
    assert aa.heartbeat_addresses(["10.0.0.7", "127.0.0.1", "10.0.0.7", "2001:db8::5"], "103.204.15.99") \
        == ["10.0.0.7", "2001:db8::5"]
    assert aa.heartbeat_addresses(None, "103.204.15.40") == ["103.204.15.40"]       # agent < 1.38
    assert aa.heartbeat_addresses([], "127.0.0.1") == []
    assert len(aa.heartbeat_addresses([f"10.0.{i // 250}.{i % 250 + 1}" for i in range(100)], None)) == aa.MAX_ADDRESSES


def test_agents_by_ip_matches_any_address_in_the_group():
    seen = {}

    class DB:
        async def execute(self, q):
            seen["sql"] = str(q.compile(dialect=postgresql.dialect()))
            seen["params"] = q.compile(dialect=postgresql.dialect()).params

            class R:
                def all(self):
                    return [("a1", "web-01", "online", ["10.0.0.7", "2001:db8::5"]),
                            ("a2", "web-02", "offline", ["10.0.0.7"])]
            return R()

    out = asyncio.run(aa.agents_by_ip(DB(), ["10.0.0.7", "8.8.8.8", "127.0.0.1"], "blue"))
    assert out == {"10.0.0.7": [{"id": "a1", "hostname": "web-01", "status": "online"},
                                {"id": "a2", "hostname": "web-02", "status": "offline"}]}
    assert "?|" in seen["sql"] and "group_id" in seen["sql"]
    assert asyncio.run(aa.agents_by_ip(DB(), ["127.0.0.1"])) == {}       # nothing to look up: no query
