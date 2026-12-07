"""The worker uses the scale installer's TLS and credentials: the Elasticsearch CA and
basic auth (ELASTICSEARCH_CA_CERTS/USERNAME/PASSWORD) and Postgres sslmode, which
asyncpg does not take in the URL, for both the SQLAlchemy engine and the singleton
lease connection. Without those settings nothing changes."""
import base64
import datetime
import ssl

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from worker import es_client, singleton
from worker.db_engine import build_engine, engine_args

CA_CN = "ADSIEM Test CA"
ES_PW = "es-pw-test"
DB_URL = "postgresql+asyncpg://soc:p%40ss@192.0.2.5:5432/soc_platform"


@pytest.fixture
def ca_file(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_CN)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    path = tmp_path / "ca.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return str(path)


def _has_ca(ctx: ssl.SSLContext) -> bool:
    return any(dict(x[0] for x in c["subject"]).get("commonName") == CA_CN for c in ctx.get_ca_certs())


@pytest.fixture
def made(monkeypatch):
    """kwargs of every httpx.AsyncClient built while the test runs."""
    calls: list[dict] = []
    real = httpx.AsyncClient

    def spy(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", spy)
    monkeypatch.setattr(es_client, "_client", None)
    return calls


def _es_env(monkeypatch, hosts: str, ca: str = "", user: str = "", pw: str = ""):
    monkeypatch.setattr(es_client, "ELASTICSEARCH_HOSTS", hosts)
    monkeypatch.setattr(es_client, "ELASTICSEARCH_URL", "http://elasticsearch:9200")
    monkeypatch.setattr(es_client, "ELASTICSEARCH_CA_CERTS", ca)
    monkeypatch.setattr(es_client, "ELASTICSEARCH_USERNAME", user)
    monkeypatch.setattr(es_client, "ELASTICSEARCH_PASSWORD", pw)


def _auth_header(auth: httpx.Auth) -> str:
    return next(auth.auth_flow(httpx.Request("GET", "https://node1:9200/"))).headers["Authorization"]


def _assert_secured(kwargs: dict):
    assert isinstance(kwargs["verify"], ssl.SSLContext)
    assert kwargs["verify"].verify_mode == ssl.CERT_REQUIRED and kwargs["verify"].check_hostname
    assert _has_ca(kwargs["verify"])
    expected = "Basic " + base64.b64encode(f"worker:{ES_PW}".encode()).decode()
    assert _auth_header(kwargs["auth"]) == expected


def test_es_single_client_uses_ca_and_basic_auth(monkeypatch, made, ca_file):
    _es_env(monkeypatch, "", ca_file, "worker", ES_PW)
    es_client._get_client()
    assert made[0]["base_url"] == "http://elasticsearch:9200" and made[0]["timeout"] == 15
    _assert_secured(made[0])


def test_es_rotating_clients_use_ca_and_basic_auth(monkeypatch, made, ca_file):
    _es_env(monkeypatch, "https://192.0.2.10:9200,https://192.0.2.11:9200", ca_file, "worker", ES_PW)
    c = es_client._get_client()
    for url in c.pool.urls:
        c.pool.client(url)
    assert [m["base_url"] for m in made] == ["https://192.0.2.10:9200", "https://192.0.2.11:9200"]
    for m in made:
        _assert_secured(m)


def test_es_single_client_unchanged_without_env(monkeypatch, made):
    _es_env(monkeypatch, "")
    es_client._get_client()
    assert made == [{"base_url": "http://elasticsearch:9200", "timeout": 15}]


def test_es_rotating_clients_unchanged_without_env(monkeypatch, made):
    _es_env(monkeypatch, "http://es1:9200,http://es2:9200")
    c = es_client._get_client()
    for url in c.pool.urls:
        c.pool.client(url)
    assert made == [{"base_url": "http://es1:9200", "timeout": 15},
                    {"base_url": "http://es2:9200", "timeout": 15}]


@pytest.fixture
def no_pg_ca_env(monkeypatch):
    monkeypatch.delenv("PGSSLROOTCERT", raising=False)
    monkeypatch.delenv("DATABASE_CA_CERTS", raising=False)


def test_pg_verify_full_becomes_ssl_context(monkeypatch, no_pg_ca_env, ca_file):
    monkeypatch.setenv("PGSSLROOTCERT", ca_file)
    url, kwargs = engine_args(DB_URL + "?sslmode=verify-full", "")
    assert url.render_as_string(hide_password=False) == DB_URL
    ctx = kwargs["connect_args"]["ssl"]
    assert isinstance(ctx, ssl.SSLContext) and ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
    assert _has_ca(ctx)


def test_pg_database_ca_certs_wins_over_pgsslrootcert(monkeypatch, no_pg_ca_env, ca_file, tmp_path):
    monkeypatch.setenv("PGSSLROOTCERT", str(tmp_path / "missing.crt"))
    monkeypatch.setenv("DATABASE_CA_CERTS", ca_file)
    url, kwargs = engine_args(DB_URL + "?sslmode=verify-full", "192.0.2.5,192.0.2.6:5433")
    ca = kwargs["connect_args"]
    assert ca["host"] == ["192.0.2.5", "192.0.2.6"] and ca["target_session_attrs"] == "read-write"
    assert isinstance(ca["ssl"], ssl.SSLContext) and _has_ca(ca["ssl"])
    assert "sslmode" not in url.render_as_string(hide_password=False)


def test_pg_verify_ca_skips_hostname(monkeypatch, no_pg_ca_env, ca_file):
    monkeypatch.setenv("PGSSLROOTCERT", ca_file)
    _, kwargs = engine_args(DB_URL + "?sslmode=verify-ca", "")
    ctx = kwargs["connect_args"]["ssl"]
    assert not ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED


def test_pg_require_without_ca_encrypts_only(no_pg_ca_env):
    _, kwargs = engine_args(DB_URL + "?sslmode=require", "")
    ctx = kwargs["connect_args"]["ssl"]
    assert not ctx.check_hostname and ctx.verify_mode == ssl.CERT_NONE


def test_pg_verify_full_without_ca_fails_without_secret(no_pg_ca_env):
    with pytest.raises(ValueError) as exc:
        engine_args(DB_URL + "?sslmode=verify-full", "")
    assert "p%40ss" not in str(exc.value) and "p@ss" not in str(exc.value)


def test_pg_engine_never_passes_sslmode_to_asyncpg(monkeypatch, no_pg_ca_env, ca_file):
    monkeypatch.setenv("PGSSLROOTCERT", ca_file)
    eng = build_engine(DB_URL + "?sslmode=verify-full", "")
    _, cparams = eng.dialect.create_connect_args(eng.url)
    assert "sslmode" not in cparams


def test_pg_url_without_sslmode_unchanged(no_pg_ca_env):
    assert engine_args(DB_URL, "") == (DB_URL, {})
    _, kwargs = engine_args(DB_URL, "192.0.2.5")
    assert "ssl" not in kwargs["connect_args"]


async def test_singleton_lease_gets_the_same_ssl(monkeypatch, no_pg_ca_env, ca_file):
    from worker import config
    monkeypatch.setattr(config, "DATABASE_URL", DB_URL + "?sslmode=verify-full")
    monkeypatch.setattr(config, "DATABASE_HOSTS", "")
    monkeypatch.setenv("PGSSLROOTCERT", ca_file)
    seen = []

    async def connect(dsn, **kw):
        seen.append((dsn, kw))
        raise OSError("down")

    assert await singleton.LeaseConnection(connect=connect).try_acquire("t-ssl") is None
    dsn, kw = seen[0]
    assert dsn == "postgresql://soc:p%40ss@192.0.2.5:5432/soc_platform"
    assert isinstance(kw["ssl"], ssl.SSLContext) and kw["ssl"].check_hostname and _has_ca(kw["ssl"])
    assert kw["server_settings"] == singleton.KEEPALIVES


async def test_singleton_lease_unchanged_without_sslmode(monkeypatch, no_pg_ca_env):
    from worker import config
    monkeypatch.setattr(config, "DATABASE_URL", DB_URL)
    monkeypatch.setattr(config, "DATABASE_HOSTS", "")
    assert singleton._target() == ("postgresql://soc:p%40ss@192.0.2.5:5432/soc_platform", {})
