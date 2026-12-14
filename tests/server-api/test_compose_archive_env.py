"""docker-compose.yml passes every ARCHIVE_* setting to the worker and server-api."""
from pathlib import Path

import pytest
import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "docker-compose.yml"

ARCHIVE_VARS = [
    "ARCHIVE_BACKEND",
    "ARCHIVE_S3_ENDPOINT",
    "ARCHIVE_S3_BUCKET",
    "ARCHIVE_S3_PREFIX",
    "ARCHIVE_S3_REGION",
    "ARCHIVE_S3_ACCESS_KEY",
    "ARCHIVE_S3_SECRET_KEY",
    "ARCHIVE_S3_CA_BUNDLE",
    "ARCHIVE_S3_OBJECT_LOCK_DAYS",
    "ARCHIVE_SPOOL_DIR",
]


def _env(service: str) -> dict:
    compose = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    return compose["services"][service]["environment"]


@pytest.mark.parametrize("service", ["worker", "server-api"])
@pytest.mark.parametrize("name", ARCHIVE_VARS)
def test_service_carries_archive_var(service, name):
    assert name in _env(service)


@pytest.mark.parametrize("service", ["worker", "server-api"])
def test_backend_defaults_to_local(service):
    assert _env(service)["ARCHIVE_BACKEND"] == "${ARCHIVE_BACKEND:-local}"
