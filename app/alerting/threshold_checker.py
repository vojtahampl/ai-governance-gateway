"""Background task checking threshold alert rules against aggregated metrics."""
import asyncio
import logging
import time

logger = logging.getLogger(__name__)

# Rate limit: don't re-fire same rule within 5 minutes
_last_fired: dict[str, float] = {}
_COOLDOWN_SECONDS = 300


async def start_threshold_checker():
    """Start background loop. Called from app lifespan."""
    while True:
        try:
            await _check_thresholds()
        except Exception as e:
            logger.warning("Threshold checker error: %s", e)
        await asyncio.sleep(60)


async def _check_thresholds():
    from app.alerting.rule_engine import load_alert_rules

    rules = await load_alert_rules()
    threshold_rules = [r for r in rules if r.get("condition_type") == "threshold" and r.get("enabled")]

    if not threshold_rules:
        return

    for rule in threshold_rules:
        await _evaluate_threshold_rule(rule)


async def _resolve_targets(rule: dict) -> list[str]:
    """Vrati klienty, na ktere se pravidlo vztahuje.

    `client_id: "*"` (nebo chybejici scope) se rozepise na vsechny AKTIVNI
    klienty. Drive `_get_metric_value` pro `*` vracelo None, takze obecne
    pravidlo nemohlo nikdy platit — a kvuli chybe nize naopak strilelo vzdy.
    """
    scope_ids = {
        str(cond.get("scope", {}).get("client_id"))
        for cond in rule.get("conditions", [])
        if cond.get("scope", {}).get("client_id")
    }
    concrete = {cid for cid in scope_ids if cid != "*"}
    if concrete:
        return sorted(concrete)

    from sqlalchemy import select

    from app.auth.models import Client
    from app.database import get_session_factory

    try:
        async with get_session_factory()() as db:
            rows = (
                await db.execute(select(Client.id).where(Client.active.is_(True)))
            ).scalars().all()
        return [str(cid) for cid in rows]
    except Exception as exc:
        logger.warning("Could not expand rule scope to active clients: %s", exc)
        return []


async def _conditions_match(rule: dict, client_id: str | None) -> bool:
    """Plati vsechny podminky pravidla pro daneho klienta?

    Neznama nebo nemeritelna metrika znamena NEVYHODNOCENO, tedy NEstrilet.
    Drive se takova podminka `continue`-ovala, cimz se povazovala za splnenou —
    pravidlo s neznamou metrikou tedy vystrelilo pokazde. Alert, ktery nic
    nemeri, ucí lidi alerty ignorovat.
    """
    for cond in rule.get("conditions", []):
        metric = cond.get("field")
        value = await _get_metric_value(metric, {"client_id": client_id})
        if value is None:
            logger.warning(
                "Alert rule '%s' cannot be evaluated: metric '%s' is unavailable "
                "for client %s — rule did NOT fire",
                rule.get("name"), metric, client_id,
            )
            return False
        if not _compare(value, cond.get("operator"), cond.get("value")):
            return False
    return bool(rule.get("conditions"))


async def _evaluate_threshold_rule(rule: dict):
    """Evaluate a single threshold rule."""
    from app.alerting.service import fire_alert

    for client_id in await _resolve_targets(rule):
        if not await _conditions_match(rule, client_id):
            continue

        # Cooldown je per pravidlo A klient — jinak by jeden hlasity klient
        # umlcel alerty pro vsechny ostatni.
        rule_key = f"{rule['id']}:{client_id}"
        now = time.monotonic()
        last = _last_fired.get(rule_key)
        # `0` jako "nikdy nevystrelilo" nefunguje: `time.monotonic()` je na Linuxu
        # cas od bootu, takze na cerstve nabootovanem hostiteli je `now` mensi nez
        # cooldown a podminka pravidlo umlci — prvnich 300 s po startu stroje by
        # neprosel zadny alert. Odhalilo to CI (runner ma maly uptime); lokalne to
        # prochazelo jen diky vysokemu uptime.
        if last is not None and now - last < _COOLDOWN_SECONDS:
            continue
        _last_fired[rule_key] = now

        event_type = f"custom_rule:{rule['name'].lower().replace(' ', '_')}"
        await fire_alert(event_type, {
            "rule_name": rule["name"],
            "severity": rule["severity"],
            "condition_type": "threshold",
            "client_id": client_id,
        })


def _compare(actual, operator, expected) -> bool:
    if operator == "gt":
        return actual > expected
    if operator == "gte":
        return actual >= expected
    if operator == "lt":
        return actual < expected
    if operator == "lte":
        return actual <= expected
    if operator == "eq":
        return actual == expected
    return False


async def _get_metric_value(metric: str, scope: dict) -> float | None:
    """Aktualni hodnota metriky z Redisu, nebo None, kdyz ji zmerit nelze.

    Pomerove metriky (`*_usage_ratio`) jsou prakticky pouzitelnejsi: prah 0,8
    plati bez ohledu na to, jaky limit ma ktery tarif.
    """
    from app.rate_limiter.service import _get_effective_limits, get_redis

    client_id = scope.get("client_id")
    if not client_id or client_id == "*":
        return None

    if metric == "rejections_5m":
        # Opakovana odmitnuti: dvacet za pet minut od jednoho subjektu neni
        # dvacet nezavislych udalosti.
        from app.security.rejections import count as rejection_count

        return await rejection_count(str(client_id))

    base = metric[: -len("_usage_ratio")] if metric.endswith("_usage_ratio") else None
    if base is None:
        base = metric[: -len("_usage")] if metric.endswith("_usage") else None
    if base not in ("tpd", "rpm"):
        return None

    try:
        redis = get_redis()
        raw = await redis.get(f"ratelimit:{client_id}:{base}")
    except Exception as exc:
        logger.warning("Metric '%s' unavailable for %s: %s", metric, client_id, exc)
        return None

    current = float(raw) if raw else 0.0
    if not metric.endswith("_usage_ratio"):
        return current

    try:
        rpm_limit, tpd_limit = await _get_effective_limits(str(client_id), "standard")
    except Exception as exc:
        logger.warning("Limits unavailable for %s: %s", client_id, exc)
        return None

    limit = tpd_limit if base == "tpd" else rpm_limit
    if not limit:
        return None
    return current / float(limit)
