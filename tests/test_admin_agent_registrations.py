"""Admin API for agent registrations (ADR-0004) — RBAC, validation, audit.

The docker-exec script was the only registration path (POZ-05); this suite
pins the paved road: gateway_admin-only mutations, URN validation, and a
config-change-log row for every real change.
"""

import json
import uuid

import pytest
from sqlalchemy import text

from tests.conftest import auth_headers, mutation_headers

URN = "agentspm:agent:testns:reg-api-agent"


def _session():
    """Real DB session over the test database (the suite runs migrated PG)."""
    from app.database import get_session_factory

    return get_session_factory()()


async def _make_client(db_session) -> str:
    """Insert a minimal client row; returns its key_prefix (column is 8 chars)."""
    prefix = f"gw-{uuid.uuid4().hex[:5]}"
    policy_id = (
        await db_session.execute(text("SELECT id FROM policies ORDER BY name LIMIT 1"))
    ).scalar_one()
    await db_session.execute(
        text(
            "INSERT INTO clients (id, name, api_key_hash, key_prefix, policy_id, active) "
            "VALUES (:id, :name, :hash, :prefix, :policy_id, true)"
        ),
        {
            "id": str(uuid.uuid4()),
            "name": f"reg-api-test-{prefix}",
            "hash": uuid.uuid4().hex,
            "prefix": prefix,
            "policy_id": str(policy_id),
        },
    )
    await db_session.commit()
    return prefix


@pytest.mark.asyncio
async def test_create_requires_gateway_admin(client):
    r = await client.post(
        "/v1/admin/agent-registrations",
        headers=mutation_headers(email="viewer@test.com"),
        content=json.dumps({"client_key_prefix": "gw-x", "agent_urn": URN}),
    )
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_invalid_urn_rejected(client):
    r = await client.post(
        "/v1/admin/agent-registrations",
        headers=mutation_headers(),
        content=json.dumps({"client_key_prefix": "gw-x", "agent_urn": "not-a-urn"}),
    )
    assert r.status_code == 422
    assert r.json()["detail"]["error"]["code"] == "invalid_agent_urn"


@pytest.mark.asyncio
async def test_unknown_client_is_404(client):
    r = await client.post(
        "/v1/admin/agent-registrations",
        headers=mutation_headers(),
        content=json.dumps({"client_key_prefix": "gw-does-not-exist", "agent_urn": URN}),
    )
    assert r.status_code == 404


@pytest.mark.asyncio
async def test_register_list_delete_roundtrip_with_audit(client):
    async with _session() as db_session:
        prefix = await _make_client(db_session)

    # create
    r = await client.post(
        "/v1/admin/agent-registrations",
        headers=mutation_headers(),
        content=json.dumps({"client_key_prefix": prefix, "agent_urn": URN, "note": "e2e"}),
    )
    assert r.status_code == 201, r.text
    assert r.json()["created"] is True

    # idempotent re-create
    r2 = await client.post(
        "/v1/admin/agent-registrations",
        headers=mutation_headers(),
        content=json.dumps({"client_key_prefix": prefix, "agent_urn": URN}),
    )
    assert r2.status_code == 201
    assert r2.json()["created"] is False

    # list shows it
    r3 = await client.get("/v1/admin/agent-registrations", headers=auth_headers())
    assert r3.status_code == 200
    pairs = {(x["client_key_prefix"], x["agent_urn"]) for x in r3.json()["registrations"]}
    assert (prefix, URN) in pairs

    # audit row exists for the create
    async with _session() as db_session:
        count = (
            await db_session.execute(
                text(
                    "SELECT count(*) FROM config_change_log "
                    "WHERE entity_type = 'agent_registration' AND action = 'create' "
                    "AND changes->>'client_key_prefix' = :p"
                ),
                {"p": prefix},
            )
        ).scalar_one()
    assert count == 1  # idempotent re-create must NOT add a second audit row

    # delete
    r4 = await client.request(
        "DELETE",
        "/v1/admin/agent-registrations",
        headers=mutation_headers(),
        content=json.dumps({"client_key_prefix": prefix, "agent_urn": URN}),
    )
    assert r4.status_code == 200
    assert r4.json()["removed"] == 1

    r5 = await client.get("/v1/admin/agent-registrations", headers=auth_headers())
    pairs = {(x["client_key_prefix"], x["agent_urn"]) for x in r5.json()["registrations"]}
    assert (prefix, URN) not in pairs
