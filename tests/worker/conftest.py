# tests/worker/conftest.py
# Pytest configuration for worker integration tests

import pytest


pytest_plugins = ("pytest_asyncio",)


def pytest_configure(config):
    """Configure pytest-asyncio mode for worker tests."""
    # Use auto mode to automatically apply @pytest.mark.asyncio to async test functions
    config.option.asyncio_mode = "auto"
    config.option.asyncio_default_fixture_loop_scope = "function"


@pytest.fixture(autouse=True)
def _no_live_int_settings(monkeypatch):
    """consumer, evidence_inbox and adaptive read whole-number settings from Postgres through the
    worker's global engine. A pooled connection opened on one test's event loop then
    breaks the next integration test ("attached to a different loop"). Unit tests use
    the defaults, so stub the reads for any module that is already loaded."""
    import sys

    async def default(key, default, minimum=0):
        return default

    for name in ("worker.consumer", "worker.evidence_inbox", "worker.adaptive"):
        if name in sys.modules:
            monkeypatch.setattr(sys.modules[name], "int_setting", default)
