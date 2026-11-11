"""Shared test fixtures for integration tests."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def _mock_sso_user(email="admin@test.com", roles=None):
    """Create a mock SSOUser for testing."""
    from app.auth.sso import SSOUser
    return SSOUser(
        email=email,
        name="Test Admin",
        roles=roles or ["gateway_admin"],
    )


@pytest.fixture
def mock_admin_user():
    return _mock_sso_user()


@pytest.fixture
def mock_dlp_admin_user():
    return _mock_sso_user(email="dlp@test.com", roles=["dlp_admin"])


@pytest.fixture
def mock_viewer_user():
    return _mock_sso_user(email="viewer@test.com", roles=["config_viewer"])


@pytest.fixture
def mock_plain_user():
    return _mock_sso_user(email="user@test.com", roles=["gateway_user"])


@pytest.fixture
def mock_db():
    """Mock async DB session."""
    db = AsyncMock()
    db.commit = AsyncMock()
    db.refresh = AsyncMock()
    db.flush = AsyncMock()
    db.execute = AsyncMock()
    db.add = MagicMock()
    db.delete = AsyncMock()
    return db


@pytest.fixture
def app():
    """Create a fresh FastAPI app for testing."""
    # Reset singletons
    import app.config.settings as settings_mod
    settings_mod._settings = None

    import app.database as db_mod

    with patch.dict("os.environ", {
        "DATABASE_URL": "postgresql+asyncpg://test:test@localhost/test",
        "REDIS_URL": "redis://localhost:6379/0",
        "SECRET_KEY": "test-secret-key-for-testing",
        "ENVIRONMENT": "development",
        "GATEWAY_ADMIN_EMAILS": "admin@test.com",
        "GATEWAY_DLP_ADMIN_EMAILS": "dlp@test.com",
        "GATEWAY_RATE_LIMIT_ADMIN_EMAILS": "ratelimit@test.com",
        "GATEWAY_VIEWER_EMAILS": "viewer@test.com",
        "TRUSTED_PROXY_IPS": "127.0.0.1",
    }):
        settings_mod._settings = None
        db_mod._engine = None
        db_mod._session_factory = None
        from app.main import create_app
        application = create_app()
        yield application
        settings_mod._settings = None
        db_mod._engine = None
        db_mod._session_factory = None


@pytest.fixture
async def client(app):
    """Async HTTP client for testing endpoints."""
    transport = ASGITransport(app=app, client=("127.0.0.1", 0))
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


def auth_headers(email="admin@test.com"):
    """Return headers that simulate SSO authentication."""
    return {"X-Auth-Request-Email": email}


def mutation_headers(email="admin@test.com"):
    """Return headers for authenticated mutation requests (SSO + CSRF)."""
    return {
        "X-Auth-Request-Email": email,
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/json",
    }
