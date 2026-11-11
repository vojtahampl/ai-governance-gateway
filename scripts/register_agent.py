"""Registrace URN agenta ke klientovi (ADR-0004: `client_id x agent_urn`).

Teprve registrace povysuje deklaraci z hlavicky `X-Agent-Id` na **attestovanou**
a dostava URN do podepsaneho seznamu `/posture/agents`. Bez ni je kazdy agent
`declared` — zaznamenany, neduveryhodny. To je stav, nikoli mezera.

Vazba je **many-to-many** zamerne: jedna aplikace muze hostit vic agentu a jeden
agent muze mit vic klicu.

Usage (v kontejneru):
    python /app/scripts/register_agent.py --list
    python /app/scripts/register_agent.py --client-prefix gw-abc123 \\
        --agent-urn agentspm:agent:gateway:claims-triage --by vojta@example.com
    python /app/scripts/register_agent.py --remove --client-prefix gw-abc123 \\
        --agent-urn agentspm:agent:gateway:claims-triage

Exit: 0 OK · 1 chyba · 2 spatne argumenty
"""
import argparse
import asyncio
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Registrace URN agenta ke klientovi gateway (ADR-0004)",
    )
    parser.add_argument("--list", action="store_true", help="vypsat registrace")
    parser.add_argument("--client-prefix", help="prefix API klice klienta (gw-xxxxx)")
    parser.add_argument("--agent-urn", help="agentspm:agent:<namespace>:<name>")
    parser.add_argument("--by", default="cli", help="kdo registraci provedl")
    parser.add_argument("--note", help="volitelna poznamka")
    parser.add_argument("--remove", action="store_true", help="registraci odebrat")
    return parser


async def _run(args: argparse.Namespace) -> int:
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.posture.agent_identity import AGENT_URN_PATTERN

    url = os.environ.get("DATABASE_URL")
    if not url:
        print("ERROR: DATABASE_URL je povinny", file=sys.stderr)
        return 1

    engine = create_async_engine(url)
    session = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session() as db:
            if args.list:
                rows = (await db.execute(text(
                    "select c.name, c.key_prefix, r.agent_urn, r.registered_by, r.created_at "
                    "from agent_registrations r join clients c on c.id = r.client_id "
                    "order by c.name, r.agent_urn"
                ))).all()
                if not rows:
                    print("zadne registrace — kazdy agent je tedy `declared`, nikoli attestovany")
                    return 0
                for name, prefix, urn, by, created in rows:
                    print(f"{prefix}  {name:<24} {urn}  (zapsal {by}, {created:%Y-%m-%d})")
                return 0

            if not args.client_prefix or not args.agent_urn:
                print("ERROR: --client-prefix a --agent-urn jsou povinne", file=sys.stderr)
                return 2
            if not AGENT_URN_PATTERN.match(args.agent_urn):
                print(
                    "ERROR: URN neodpovida vzoru agentspm:agent:<namespace>:<name>",
                    file=sys.stderr,
                )
                return 2

            client = (await db.execute(
                text("select id, name from clients where key_prefix = :p"),
                {"p": args.client_prefix},
            )).first()
            if client is None:
                print(f"ERROR: klient s prefixem {args.client_prefix} neexistuje", file=sys.stderr)
                return 1

            if args.remove:
                result = await db.execute(
                    text(
                        "delete from agent_registrations "
                        "where client_id = :cid and agent_urn = :urn"
                    ),
                    {"cid": str(client[0]), "urn": args.agent_urn},
                )
                await db.commit()
                print(
                    f"odebrano: {result.rowcount} registraci "
                    f"({client[1]} x {args.agent_urn})"
                )
                return 0

            await db.execute(
                text(
                    "insert into agent_registrations "
                    "(id, client_id, agent_urn, registered_by, note) "
                    "values (:id, :cid, :urn, :by, :note) "
                    "on conflict (client_id, agent_urn) do nothing"
                ),
                {
                    "id": str(uuid.uuid4()),
                    "cid": str(client[0]),
                    "urn": args.agent_urn,
                    "by": args.by,
                    "note": args.note,
                },
            )
            await db.commit()
            print(f"registrovano: {client[1]} x {args.agent_urn}")
            print(
                "Od teto chvile je deklarace te dvojice ATTESTOVANA a URN je "
                "v podepsanem seznamu /posture/agents."
            )
            return 0
    finally:
        await engine.dispose()


def main() -> int:
    args = _parser().parse_args()
    if not args.list and not args.client_prefix and not args.agent_urn:
        _parser().print_help()
        return 2
    return asyncio.run(_run(args))


if __name__ == "__main__":
    sys.exit(main())
