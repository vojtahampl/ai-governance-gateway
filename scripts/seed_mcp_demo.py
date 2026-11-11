"""
Seed script for MCP Governance demo.

Registers 3 demo MCP servers (HR, Finance, Documents) and creates
demo tool policies showing allow/deny governance in action.

Usage:
    python scripts/seed_mcp_demo.py

Requires DATABASE_URL environment variable (or .env file).
Optionally set MCP_DEMO_CLIENT_ID to use an existing client for policies.
"""
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


# ---------------------------------------------------------------------------
# Demo MCP server definitions
# ---------------------------------------------------------------------------
DEMO_SERVERS = [
    {
        "name": "HR System",
        "url": "http://mcp-hr:9001/",
        "transport": "http",
        "trust_level": "internal",
        "data_classification": "confidential",
        "owner": "HR Department",
        "tools": [
            # (tool_name, action) — None means server-wide policy
            ("search_employees", "allow"),
            ("get_org_chart", "allow"),
            ("delete_employee", "deny"),
        ],
    },
    {
        "name": "Finance System",
        "url": "http://mcp-finance:9002/",
        "transport": "http",
        "trust_level": "internal",
        "data_classification": "confidential",
        "owner": "Finance Department",
        "tools": [
            ("query_revenue", "allow"),
            ("get_invoices", "allow"),
            ("approve_payment", "deny"),
        ],
    },
    {
        "name": "Document Management",
        "url": "http://mcp-documents:9003/",
        "transport": "http",
        "trust_level": "internal",
        "data_classification": "confidential",
        "owner": "IT Department",
        "tools": [
            ("search_documents", "allow"),
            ("read_document", "allow"),
            ("delete_document", "deny"),
        ],
    },
]


async def seed():
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.auth.models import Client
    from app.mcp.models import McpServer, McpToolPolicy

    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("ERROR: DATABASE_URL required", file=sys.stderr)
        sys.exit(1)

    engine = create_async_engine(database_url)
    factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with factory() as db:
        # Find a non-admin client to use for policies
        client_id = os.environ.get("MCP_DEMO_CLIENT_ID")
        if not client_id:
            result = await db.execute(
                select(Client).where(Client.is_admin.is_(False), Client.revoked_at.is_(None)).limit(1)
            )
            client = result.scalar_one_or_none()
            if client is None:
                print("WARNING: No non-admin client found. Policies will be skipped.")
                print("Create a client first: python scripts/create_client.py")
                client_id = None
            else:
                client_id = str(client.id)
                print(f"Using client: {client.name} ({client_id})")

        created_servers = 0
        created_policies = 0

        for server_def in DEMO_SERVERS:
            # Check if server already exists by name
            result = await db.execute(
                select(McpServer).where(McpServer.name == server_def["name"])
            )
            existing = result.scalar_one_or_none()

            if existing:
                print(f"  Server '{server_def['name']}' already exists (id={existing.id}), updating URL...")
                existing.url = server_def["url"]
                existing.transport = server_def["transport"]
                existing.trust_level = server_def["trust_level"]
                existing.data_classification = server_def["data_classification"]
                existing.owner = server_def["owner"]
                existing.enabled = True
                server_id = str(existing.id)
            else:
                server = McpServer(
                    id=uuid.uuid4(),
                    name=server_def["name"],
                    url=server_def["url"],
                    transport=server_def["transport"],
                    trust_level=server_def["trust_level"],
                    data_classification=server_def["data_classification"],
                    owner=server_def["owner"],
                    enabled=True,
                )
                db.add(server)
                server_id = str(server.id)
                created_servers += 1
                print(f"  Registered server: {server_def['name']} (id={server_id})")

            # Create tool policies if we have a client
            if client_id:
                for tool_name, action in server_def["tools"]:
                    # Check if policy exists
                    result = await db.execute(
                        select(McpToolPolicy).where(
                            McpToolPolicy.client_id == client_id,
                            McpToolPolicy.server_id == server_id,
                            McpToolPolicy.tool_name == tool_name,
                        )
                    )
                    existing_policy = result.scalar_one_or_none()

                    if existing_policy:
                        existing_policy.action = action
                        print(f"    Policy updated: {tool_name} -> {action}")
                    else:
                        policy = McpToolPolicy(
                            id=uuid.uuid4(),
                            client_id=client_id,
                            server_id=server_id,
                            tool_name=tool_name,
                            action=action,
                        )
                        db.add(policy)
                        created_policies += 1
                        print(f"    Policy created: {tool_name} -> {action}")

        await db.commit()

        print(f"\nDone! Created {created_servers} servers, {created_policies} policies.")
        print("\nDemo scenario matrix:")
        print("=" * 70)
        print(f"{'Server':<22} {'Tool':<22} {'Policy':<8} {'DLP Risk'}")
        print("-" * 70)
        for s in DEMO_SERVERS:
            for tool_name, action in s["tools"]:
                dlp_risk = ""
                if "employee" in tool_name:
                    dlp_risk = "PII (birth numbers, IBAN)"
                elif "invoice" in tool_name:
                    dlp_risk = "Financial (IBAN, ICO)"
                elif "read_document" in tool_name:
                    dlp_risk = "Credentials (DOC-005)"
                icon = "ALLOW" if action == "allow" else "DENY "
                print(f"  {s['name']:<20} {tool_name:<22} {icon:<8} {dlp_risk}")
        print("=" * 70)

        if client_id:
            print("\nTest with:")
            print("  # Allowed — safe (org chart)")
            for s in DEMO_SERVERS:
                result = await db.execute(
                    select(McpServer).where(McpServer.name == s["name"])
                )
                srv = result.scalar_one_or_none()
                if srv:
                    print(f"  curl -X POST http://localhost:8000/v1/mcp/{srv.id}/tools/{s['tools'][0][0]} \\")
                    print("    -H 'Authorization: Bearer <your-api-key>' \\")
                    print("    -H 'Content-Type: application/json' \\")
                    print("    -d '{\"params\": {}}'")
                    print()
                    break

    await engine.dispose()


if __name__ == "__main__":
    print("Seeding MCP Governance demo data...\n")
    asyncio.run(seed())
