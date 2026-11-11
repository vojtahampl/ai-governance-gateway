"""Zalozi vychozi sadu pravidel alertovani.

Alerting mel nula prahovych pravidel, zatimco vykaznictvi ho uvadelo jako
"threshold monitoring". Pravidlo bez kanalu nikoho neupozorni a kanal bez
pravidel nema co posilat — tenhle skript resi druhou polovinu; kanal se
nastavuje v adminu (`/v1/admin/alerting`) a overuje se `--self-test` nize.

Usage:
    DATABASE_URL=postgresql+asyncpg://... python scripts/seed_alert_rules.py
    DATABASE_URL=... python scripts/seed_alert_rules.py --self-test
"""
import asyncio
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

#: Prahova pravidla. `per_request` udalosti (selhani zapisu auditu, DLP nalez po
#: doruceni, zmena containmentu) chodi uz pres `fire_alert` a potrebuji jen
#: nastaveny kanal; tady jsou pravidla, ktera se vyhodnocuji periodicky.
DEFAULT_RULES = [
    {
        "name": "tpd-budget-80-percent",
        "description": "Klient vycerpal 80 % denniho tokenoveho rozpoctu.",
        "severity": "medium",
        "condition_type": "threshold",
        "conditions": [{"field": "tpd_usage_ratio", "operator": "gte", "value": 0.8}],
    },
    {
        "name": "tpd-budget-exhausted",
        "description": "Klient vycerpal denni tokenovy rozpocet.",
        "severity": "high",
        "condition_type": "threshold",
        "conditions": [{"field": "tpd_usage_ratio", "operator": "gte", "value": 1.0}],
    },
    {
        "name": "repeated-rejections-burst",
        "description": (
            "20 a vice odmitnutych pozadavku od jednoho subjektu za 5 minut — "
            "jednotliva odmitnuti se dosud nekorelovala."
        ),
        "severity": "high",
        "condition_type": "threshold",
        "conditions": [{"field": "rejections_5m", "operator": "gte", "value": 20}],
    },
    {
        "name": "rpm-sustained-90-percent",
        "description": "Klient drzi 90 % minutoveho limitu — mozny runaway nebo zneuziti.",
        "severity": "medium",
        "condition_type": "threshold",
        "conditions": [{"field": "rpm_usage_ratio", "operator": "gte", "value": 0.9}],
    },
]

#: Udalosti, ktere musi mit zapnute dorucovani. Bez nich by nejhorsi stavy
#: (audit se nezapsal, citlive data odesla) nikam nedoputovaly.
REQUIRED_EVENTS = [
    "audit_write_failure",
    "dlp_detect_after_delivery",
    "dlp_block_secrets",
    "dlp_block_any",
    "security_block",
    "rate_limit_exhaustion",
    "containment_changed",
    "data_purge_completed",
]


async def seed() -> int:
    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.admin_config.models import AlertRule, SystemConfig

    url = os.environ.get("DATABASE_URL")
    if not url:
        print("ERROR: DATABASE_URL je povinny", file=sys.stderr)
        return 1

    engine = create_async_engine(url)
    session = async_sessionmaker(engine, expire_on_commit=False)
    created = 0
    async with session() as db:
        for spec in DEFAULT_RULES:
            exists = (
                await db.execute(select(AlertRule).where(AlertRule.name == spec["name"]))
            ).scalar_one_or_none()
            if exists:
                print(f"  ponechano: {spec['name']}")
                continue
            db.add(AlertRule(created_by="seed_alert_rules.py", enabled=True, **spec))
            created += 1
            print(f"  zalozeno:  {spec['name']}")

        row = (
            await db.execute(
                select(SystemConfig).where(SystemConfig.key == "alerting.enabled_events")
            )
        ).scalar_one_or_none()
        current = set(row.value or []) if row else set()
        missing = [event for event in REQUIRED_EVENTS if event not in current]
        if missing:
            merged = sorted(current | set(REQUIRED_EVENTS))
            if row:
                row.value = merged
            else:
                db.add(SystemConfig(key="alerting.enabled_events", value=merged))
            print(f"  doplneno {len(missing)} udalosti do alerting.enabled_events")

        channel = (
            await db.execute(
                select(SystemConfig).where(SystemConfig.key == "alerting.webhook_url")
            )
        ).scalar_one_or_none()
        await db.commit()

    await engine.dispose()
    print(f"\nHotovo: {created} novych pravidel.")
    if not (channel and channel.value):
        # Pravidla bez kanalu nikoho neupozorni. Je to stav, ktery MA byt videt,
        # takze skript konci nenulove.
        print(
            "VAROVANI: zadny alertovaci kanal neni nastaveny — pravidla nemaji kam "
            "posilat. Nastav webhook v /v1/admin/alerting a over `--self-test`.",
            file=sys.stderr,
        )
        return 2
    return 0


def evidence_should_be_written(send_result: dict | None) -> bool:
    """Smi se zapsat doklad `alerting.last_verified_at`?

    POUZE kdyz odeslani vratilo uspech. Puvodni verze volala `_fire_alert_impl`,
    ktery je fire-and-forget a nevraci NIC — takze pri nenastavenem kanalu se alert
    tise zahodil a skript presto zapsal doklad „kanal overen" a skoncil nulou.
    Zmereno 27. 10. 2026 na produkci: 0 webhooku, a `alerting.last_verified_at`
    se zapsalo. Vykaznictvi ten klic cte, takze to nebyl kosmeticky defekt —
    byl to doklad o necem, co se nestalo.
    """
    if not isinstance(send_result, dict):
        return False
    return send_result.get("success") is True


async def self_test() -> int:
    """Posle skutecny alert a zapise doklad TEPRVE, kdyz odeslani uspelo.

    "Funkcni kanal" je tvrzeni, dokud jim neco neproteklo. Doklad se uklada do
    `system_config` jako `alerting.last_verified_at`, aby ho umelo precist
    vykaznictvi.
    """
    from datetime import datetime, timezone

    from sqlalchemy import select
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.admin_config.models import SystemConfig
    from app.alerting.service import _last_fired, fire_test_alert

    url = os.environ.get("DATABASE_URL")
    if not url:
        print("ERROR: DATABASE_URL je povinny", file=sys.stderr)
        return 1

    event = "containment_changed"
    _last_fired.pop(event, None)  # obejit rate limit pro jednorazove overeni
    print(f"Posilam zkusebni alert '{event}'...")
    try:
        # `fire_test_alert` VRACI vysledek odeslani; `_fire_alert_impl` ne.
        result = await fire_test_alert(event)
    except Exception as exc:
        print(f"ERROR: odeslani selhalo: {exc}", file=sys.stderr)
        return 1

    if not evidence_should_be_written(result):
        print(f"ERROR: alert se neodeslal: {result}", file=sys.stderr)
        print(
            "Doklad se NEZAPISUJE. Nejcastejsi pricina: neni nastaveny webhook "
            "v /v1/admin/alerting.",
            file=sys.stderr,
        )
        return 1

    engine = create_async_engine(url)
    session = async_sessionmaker(engine, expire_on_commit=False)
    stamp = datetime.now(timezone.utc).isoformat()
    async with session() as db:
        row = (
            await db.execute(
                select(SystemConfig).where(SystemConfig.key == "alerting.last_verified_at")
            )
        ).scalar_one_or_none()
        if row:
            row.value = stamp
        else:
            db.add(SystemConfig(key="alerting.last_verified_at", value=stamp))
        await db.commit()
    await engine.dispose()

    print(f"Doklad zapsan: alerting.last_verified_at = {stamp}")
    print("POZOR: zapis dokladu znamena 'odeslano bez chyby', nikoli 'adresat to videl'.")
    print("Prijeti potvrd na strane SIEM/kolektoru.")
    return 0


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(asyncio.run(self_test()))
    sys.exit(asyncio.run(seed()))
