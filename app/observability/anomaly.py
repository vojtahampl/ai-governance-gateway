"""
Per-client behavioral anomaly detection.
Computes rolling baselines from usage records and flags deviations.
"""
import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.database import get_session_factory

logger = logging.getLogger(__name__)

CHECK_INTERVAL_SECONDS = 300  # 5 minutes
BASELINE_DAYS = 7
DEVIATION_THRESHOLD = 3.0  # standard deviations


async def start_anomaly_detector() -> None:
    logger.info("Anomaly detector started (interval=%ds)", CHECK_INTERVAL_SECONDS)
    await asyncio.sleep(60)
    while True:
        try:
            await _check_anomalies()
        except Exception:
            logger.exception("Anomaly detection cycle failed")
        await asyncio.sleep(CHECK_INTERVAL_SECONDS)


async def _check_anomalies() -> None:
    factory = get_session_factory()
    async with factory() as db:
        now = datetime.now(timezone.utc)
        baseline_start = now - timedelta(days=BASELINE_DAYS)
        recent_start = now - timedelta(minutes=10)

        # Per-client baseline: avg requests per 10-min window over last 7 days
        baseline_rows = (await db.execute(text("""
            SELECT client_id,
                   COUNT(*) / GREATEST(EXTRACT(EPOCH FROM (:now - :start)) / 600, 1) as avg_per_window,
                   STDDEV(ct) as stddev_per_window
            FROM (
                SELECT client_id,
                       DATE_TRUNC('hour', timestamp) as bucket,
                       COUNT(*) as ct
                FROM llm_usage_records
                WHERE timestamp >= :start AND timestamp < :now
                  AND client_id IS NOT NULL
                GROUP BY client_id, bucket
            ) sub
            GROUP BY client_id
            HAVING COUNT(*) >= 10
        """), {"now": now, "start": baseline_start})).all()

        baselines = {
            str(r.client_id): {"avg": float(r.avg_per_window or 0), "std": float(r.stddev_per_window or 1)}
            for r in baseline_rows
        }

        # Recent activity per client (last 10 min)
        recent_rows = (await db.execute(text("""
            SELECT client_id, COUNT(*) as recent_count
            FROM llm_usage_records
            WHERE timestamp >= :start AND client_id IS NOT NULL
            GROUP BY client_id
        """), {"start": recent_start})).all()

        anomalies = []
        for r in recent_rows:
            cid = str(r.client_id)
            if cid not in baselines:
                continue
            b = baselines[cid]
            if b["std"] == 0:
                continue
            z_score = (r.recent_count - b["avg"]) / b["std"]
            if z_score > DEVIATION_THRESHOLD:
                anomalies.append({
                    "client_id": cid,
                    "recent_count": r.recent_count,
                    "baseline_avg": round(b["avg"], 1),
                    "z_score": round(z_score, 1),
                })

        if anomalies:
            from app.alerting.service import fire_alert
            await fire_alert("anomaly_detected", {
                "anomalies": anomalies,
                "threshold": DEVIATION_THRESHOLD,
            })
            logger.warning("Anomalies detected: %d clients", len(anomalies), extra={"anomalies": anomalies})


async def get_baselines() -> list[dict]:
    """Return current per-client baselines for API exposure."""
    factory = get_session_factory()
    async with factory() as db:
        now = datetime.now(timezone.utc)
        start = now - timedelta(days=BASELINE_DAYS)

        rows = (await db.execute(text("""
            SELECT client_id,
                   COUNT(*) as total_requests,
                   AVG(total_tokens) as avg_tokens,
                   COUNT(DISTINCT model) as model_count
            FROM llm_usage_records
            WHERE timestamp >= :start AND client_id IS NOT NULL
            GROUP BY client_id
            ORDER BY total_requests DESC
        """), {"start": start})).all()

        return [
            {
                "client_id": str(r.client_id),
                "requests_7d": r.total_requests,
                "avg_tokens": round(float(r.avg_tokens or 0)),
                "models_used": r.model_count,
            }
            for r in rows
        ]
