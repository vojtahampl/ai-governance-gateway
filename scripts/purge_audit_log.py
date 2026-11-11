"""One-shot retention purge — a thin wrapper over the APP purge path.

History (why this file looks like this): the original script here issued a
bare ``DELETE FROM audit_records`` — no chain anchor, no purge log, no alert.
The in-app path (``app/retention/purge.py``) had all three, so the two paths
silently disagreed about what "purge" means, and the nightly host cron piped
THIS file into the container — production was purging WITHOUT anchoring
(GAP-GDPR-02, confirmed by measurement 2026-11-11). Deleting audit records
without recording the boundary hash makes the first surviving record point at
a non-existent predecessor, so the start of the chain stops being provable.

This wrapper runs exactly one in-app purge cycle: per-table retention
overrides from ``system_config``, frozen cutoff per table, batched deletes,
**boundary anchor for audit_records**, purge log entries and the
``data_purge_completed`` alert. One retention semantics, one code path.

Usage (inside the gateway container, as the nightly cron does):
    python scripts/purge_audit_log.py
"""

import asyncio
import sys


async def _main() -> int:
    from app.retention.purge import _run_purge_cycle

    await _run_purge_cycle()

    # fire_alert() schedules a background task; give it a moment to flush
    # before the loop closes, otherwise the completion alert is silently lost.
    pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    if pending:
        await asyncio.wait(pending, timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(_main()))
