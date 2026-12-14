"""Several worker processes on one host (native install): each needs its own
Redis consumer name, heartbeat name and health port."""
from worker import instance


def test_replica_name_is_the_hostname_by_default(monkeypatch):
    monkeypatch.delenv("WORKER_INSTANCE", raising=False)
    monkeypatch.setattr(instance.socket, "gethostname", lambda: "box")
    assert instance.replica_name() == "box"


def test_replica_name_carries_the_instance(monkeypatch):
    monkeypatch.setenv("WORKER_INSTANCE", "2")
    monkeypatch.setattr(instance.socket, "gethostname", lambda: "box")
    assert instance.replica_name() == "box-2"


def test_health_port_defaults_to_8001(monkeypatch):
    monkeypatch.delenv("WORKER_HEALTH_PORT", raising=False)
    assert instance.health_port() == 8001


def test_health_host_defaults_to_all_interfaces(monkeypatch):
    monkeypatch.delenv("WORKER_HEALTH_HOST", raising=False)
    assert instance.health_host() == "0.0.0.0"


def test_health_host_from_env(monkeypatch):
    monkeypatch.setenv("WORKER_HEALTH_HOST", "127.0.0.1")
    assert instance.health_host() == "127.0.0.1"


def test_health_port_from_env(monkeypatch):
    monkeypatch.setenv("WORKER_HEALTH_PORT", "18002")
    assert instance.health_port() == 18002
