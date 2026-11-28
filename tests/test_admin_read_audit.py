"""Admin read audit (config_change_log, entity_type='admin_read').

Why this file exists: the INSERT used to bind `changes` as a Python dict.
asyncpg cannot encode that ("'dict' object has no attribute 'encode'"), the
exception was swallowed at DEBUG inside a background task, and production
ended up with ZERO admin_read rows — the feature never worked and nothing
said so. These tests pin the two load-bearing facts: (1) `changes` is bound
as a JSON string, (2) only GET requests under /v1/admin/ are logged.

No database needed — the session factory is mocked (see tests/conftest.py
for the mock patterns).
"""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from app.audit import admin_read_audit
from app.audit.admin_read_audit import log_admin_read, write_admin_read


def _mock_factory(db):
    """Session factory whose `async with factory() as db:` yields `db`."""
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=db)
    ctx.__aexit__ = AsyncMock(return_value=False)
    factory = MagicMock(return_value=ctx)
    return factory


def _request(method="GET", path="/v1/admin/clients", email="admin@test.com"):
    headers = {"X-Auth-Request-Email": email} if email else {}
    return SimpleNamespace(
        method=method,
        url=SimpleNamespace(path=path),
        headers=headers,
    )


async def test_write_admin_read_binds_changes_as_json_string(mock_db):
    """`changes` must reach db.execute as a str with valid JSON inside.

    A dict here is the exact regression that silently killed the audit.
    """
    factory = _mock_factory(mock_db)

    await write_admin_read(factory, "admin@test.com", "/v1/admin/clients")

    assert mock_db.execute.await_count == 1
    params = mock_db.execute.await_args.args[1]
    assert isinstance(params["changes"], str), (
        "asyncpg cannot encode a dict parameter — `changes` must be serialized"
    )
    assert json.loads(params["changes"]) == {
        "path": "/v1/admin/clients",
        "method": "GET",
    }
    assert params["admin"] == "admin@test.com"
    mock_db.commit.assert_awaited_once()


async def test_write_admin_read_failure_is_logged_at_warning(mock_db, caplog):
    """A failed audit write must be visible (WARNING), not a DEBUG whisper."""
    mock_db.execute.side_effect = RuntimeError("boom")
    factory = _mock_factory(mock_db)

    with caplog.at_level("WARNING", logger="app.audit.admin_read_audit"):
        await write_admin_read(factory, "admin@test.com", "/v1/admin/clients")

    assert any(
        r.levelname == "WARNING" and "Admin read audit" in r.message
        for r in caplog.records
    )


async def test_non_get_is_not_logged(monkeypatch):
    factory_calls = []
    monkeypatch.setattr(
        admin_read_audit, "get_session_factory",
        lambda: factory_calls.append("called"),
    )

    await log_admin_read(_request(method="POST"))
    await log_admin_read(_request(method="DELETE"))

    assert factory_calls == []


async def test_path_outside_admin_is_not_logged(monkeypatch):
    factory_calls = []
    monkeypatch.setattr(
        admin_read_audit, "get_session_factory",
        lambda: factory_calls.append("called"),
    )

    await log_admin_read(_request(path="/v1/chat/completions"))
    await log_admin_read(_request(path="/health"))

    assert factory_calls == []


async def test_admin_get_schedules_the_write(monkeypatch, mock_db):
    """Positive control: GET under /v1/admin/ really produces the INSERT."""
    factory = _mock_factory(mock_db)
    monkeypatch.setattr(admin_read_audit, "get_session_factory", lambda: factory)

    await log_admin_read(_request(path="/v1/admin/usage"))
    await asyncio.sleep(0)  # let the fire-and-forget task run

    assert mock_db.execute.await_count == 1
    params = mock_db.execute.await_args.args[1]
    assert json.loads(params["changes"])["path"] == "/v1/admin/usage"
