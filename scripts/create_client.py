"""
CLI script to create a new client application and API key.

Usage:
    python scripts/create_client.py --name "My App" --policy standard

Requires DATABASE_URL and SECRET_KEY environment variables.
"""
import argparse
import asyncio
import hashlib
import hmac
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def create_client(name: str, policy_name: str, is_admin: bool = False, expires_at=None, notes=None):
    import uuid

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.auth.models import Client, Policy

    database_url = os.environ.get("DATABASE_URL")
    secret_key = os.environ.get("SECRET_KEY")

    if not database_url:
        print("ERROR: DATABASE_URL environment variable is required", file=sys.stderr)
        sys.exit(1)
    if not secret_key:
        print("ERROR: SECRET_KEY environment variable is required", file=sys.stderr)
        sys.exit(1)

    engine = create_async_engine(database_url)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    # Generate API key
    raw_key = f"gw-{secrets.token_urlsafe(32)}"
    key_hash = hmac.new(secret_key.encode(), raw_key.encode(), hashlib.sha256).hexdigest()
    key_prefix = raw_key[:8]

    async with session_factory() as session:
        # Find policy
        result = await session.execute(select(Policy).where(Policy.name == policy_name))
        policy = result.scalar_one_or_none()
        if policy is None:
            print(f"ERROR: Policy '{policy_name}' not found. Available policies: standard, premium, restricted", file=sys.stderr)
            sys.exit(1)

        client = Client(
            id=uuid.uuid4(),
            name=name,
            api_key_hash=key_hash,
            key_prefix=key_prefix,
            policy_id=policy.id,
            active=True,
            is_admin=is_admin,
            expires_at=expires_at,
            created_by="cli",
            notes=notes,
        )
        session.add(client)
        await session.commit()

    await engine.dispose()

    print("\n✓ Client created successfully")
    print(f"  Name:    {name}")
    print(f"  Policy:  {policy_name}")
    print(f"  Prefix:  {key_prefix}")
    print(f"\n  API Key: {raw_key}")
    print("\n  ⚠️  Store this key securely — it will not be shown again.\n")


def main():
    parser = argparse.ArgumentParser(description="Create a new gateway client application")
    parser.add_argument("--name", required=True, help="Application name")
    parser.add_argument(
        "--policy",
        default="standard",
        choices=["restricted", "standard", "premium"],
        help="Rate limit policy tier",
    )
    parser.add_argument("--notes", help="Optional notes about the application")
    parser.add_argument("--admin", action="store_true", help="Grant admin access (see DECISION-001)")
    args = parser.parse_args()

    asyncio.run(create_client(name=args.name, policy_name=args.policy, is_admin=args.admin, notes=args.notes))


if __name__ == "__main__":
    main()
