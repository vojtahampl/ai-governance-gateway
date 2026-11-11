"""Stav kontroly se MERI, nevyplnuje literalem.

Statement of Applicability uvadel 23 z 24 kontrol jako `implemented` natvrdo ve
zdrojaku, a nekolik z nich bylo v rozporu s tim, co o systemu rika mereni:

* **A.8.15 Logging** — "HMAC-SHA256 hash chain audit trail". Kanonikal ale nevazal
  `timestamp` (pri vypoctu byl None), takze verifikace nemohla nikdy projit:
  funkce tamper evidence nefungovala od zavedeni a vykazovala se jako poskytovana.
* **A.8.8 / A.8.25 Zranitelnosti a SDLC** — "Trivy, Bandit, pip-audit, SBOM".
  Trivy mel `exit-code: '0'`, SBOM `continue-on-error` a popisoval prostredi CI,
  bandit vynechaval B608 a pip-audit auditoval ambientni Python.
* **A.5.24 / A.5.25 / A.8.16 Incidenty a monitoring** — "SIEM webhooks, threshold
  monitoring". Webhook byl `null` a prahovych pravidel nula.
* **A.5.30 BCP** — "DR test script". Skript existuje, doklad o behu zadny.
* **A.8.10 Information deletion** — "Automated retention purge". Prorez bezel, ale
  do `purge_log` nikdo nepsal, takze doklad neexistoval.

Modul proto rozlisuje dve veci, ktere se mlcky slucovaly:

``basis="measured"``
    Stav vychazi z dotazu do systemu. Rozpor s deklaraci se vykaze jako rozpor.
``basis="code_asserted"``
    Kontrolu zajistuje kod a merit ji za behu nelze. **Neni to tvrzeni o tom, ze
    funguje** — je to tvrzeni o tom, ze je napsana, a vykazuje se tak.

Status `undetermined` je povoleny vysledek. "Nevime" je poctivejsi nez
"implemented".
"""
import logging
from dataclasses import dataclass, field

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

STATUS_IMPLEMENTED = "implemented"
STATUS_PARTIAL = "partial"
STATUS_NOT_IMPLEMENTED = "not_implemented"
STATUS_NOT_APPLICABLE = "not_applicable"
STATUS_UNDETERMINED = "undetermined"

BASIS_MEASURED = "measured"
BASIS_CODE_ASSERTED = "code_asserted"


@dataclass
class ControlState:
    status: str
    evidence: str
    basis: str = BASIS_MEASURED
    #: Vyplneno, kdyz mereni odporuje tomu, co kontrola deklaruje.
    contradiction: str | None = None
    details: dict = field(default_factory=dict)


async def _count(db: AsyncSession, table, *where) -> int:
    stmt = select(func.count()).select_from(table)
    for clause in where:
        stmt = stmt.where(clause)
    return int((await db.execute(stmt)).scalar_one())


async def _config_value(db: AsyncSession, key: str):
    from app.admin_config.models import SystemConfig

    row = (
        await db.execute(select(SystemConfig).where(SystemConfig.key == key))
    ).scalar_one_or_none()
    return row.value if row else None


# --------------------------------------------------------------------- probes


async def probe_dlp_rules(db: AsyncSession) -> ControlState:
    from app.admin_config.models import DlpRule

    try:
        active = await _count(db, DlpRule, DlpRule.enabled.is_(True))
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"DLP rule count unavailable: {exc}")

    if active == 0:
        # Vestavena sada se pouzije jako fallback, takze kontrola uplne nechybi,
        # ale sprava pres admin nic neridi.
        return ControlState(
            STATUS_PARTIAL,
            "no managed DLP rules; built-in pattern set is used as fallback",
            details={"managed_rules": 0},
        )
    return ControlState(
        STATUS_IMPLEMENTED, f"{active} managed DLP rules enabled",
        details={"managed_rules": active},
    )


async def probe_alerting(db: AsyncSession) -> ControlState:
    """Alerting je vykazovany jako SIEM integrace a prahovy monitoring."""
    from app.admin_config.models import AlertRule

    try:
        webhook = await _config_value(db, "alerting.webhook_url")
        webhook_map = await _config_value(db, "alerting.webhook_urls") or {}
        rules = await _count(db, AlertRule, AlertRule.enabled.is_(True))
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"alerting state unavailable: {exc}")

    has_channel = bool(webhook) or bool(webhook_map)
    details = {"channel_configured": has_channel, "threshold_rules": rules}

    if not has_channel and rules == 0:
        return ControlState(
            STATUS_NOT_IMPLEMENTED,
            "no alert channel configured and no threshold rules defined",
            contradiction="reported as 'SIEM webhooks / threshold monitoring'",
            details=details,
        )
    if not has_channel:
        return ControlState(
            STATUS_PARTIAL,
            f"{rules} threshold rules defined but no delivery channel configured",
            contradiction="rules cannot notify anyone without a channel",
            details=details,
        )
    if rules == 0:
        return ControlState(
            STATUS_PARTIAL,
            "delivery channel configured but no threshold rules defined",
            details=details,
        )
    return ControlState(
        STATUS_IMPLEMENTED,
        f"{rules} threshold rules with a configured delivery channel",
        details=details,
    )


async def probe_audit_chain(db: AsyncSession) -> ControlState:
    """Tamper evidence auditniho logu — meri se skutecnym stavem retezce."""
    import os

    from app.audit.chain import CHAIN_VERSION
    from app.audit.models import AuditRecord

    if not os.environ.get("AUDIT_HMAC_KEY", ""):
        return ControlState(
            STATUS_NOT_IMPLEMENTED,
            "AUDIT_HMAC_KEY not configured — records carry no tamper evidence",
            contradiction="reported as 'HMAC-SHA256 hash chain audit trail'",
        )
    try:
        total = await _count(db, AuditRecord)
        unhashed = await _count(db, AuditRecord, AuditRecord.record_hash.is_(None))
        legacy = await _count(
            db,
            AuditRecord,
            AuditRecord.record_hash.is_not(None),
            func.coalesce(AuditRecord.hash_version, 1) < CHAIN_VERSION,
        )
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"audit chain state unavailable: {exc}")

    # Externi kotva: bez ni je tamper evidence silna jen proti aplikaci. Kdo ma
    # zapis do DB i HMAC klic, prepise zaznamy i kotvy segmentu a retezec se
    # prepocita jako platny. Vykazuje se to tedy ZVLAST, ne jako detail.
    externally_anchored = False
    anchor_note = "no external checkpoint"
    try:
        from app.audit.checkpoint import read_last_from_file
        from app.config.settings import get_settings

        settings = get_settings()
        if not settings.audit_checkpoint_enabled:
            anchor_note = "external checkpointing disabled"
        else:
            checkpoint = read_last_from_file(settings.audit_checkpoint_path)
            if checkpoint is None:
                anchor_note = "no checkpoint published yet"
            elif checkpoint.signature is None:
                anchor_note = "last checkpoint is unsigned"
            else:
                externally_anchored = True
                anchor_note = (
                    f"last signed checkpoint {checkpoint.created_at}"
                    + ("" if settings.audit_checkpoint_webhook else " (host-local sink only)")
                )
    except Exception as exc:
        anchor_note = f"checkpoint state unavailable: {exc}"

    details = {
        "records": total, "unhashed": unhashed, "legacy_unverifiable": legacy,
        "chain_version": CHAIN_VERSION,
        "externally_anchored": externally_anchored,
        "external_anchor_note": anchor_note,
    }
    if total and (unhashed + legacy) == total:
        return ControlState(
            STATUS_NOT_IMPLEMENTED,
            f"none of the {total} records is verifiable "
            f"({unhashed} unhashed, {legacy} hashed by the non-verifiable v1 canonical)",
            contradiction="reported as a working tamper-evident trail",
            details=details,
        )
    if unhashed or legacy:
        return ControlState(
            STATUS_PARTIAL,
            f"chain covers {total - unhashed - legacy} of {total} records "
            f"({unhashed} unhashed, {legacy} legacy v1)",
            details=details,
        )
    if not externally_anchored:
        # Vnitrne konzistentni retezec bez externi kotvy neni plne implementovana
        # kontrola proti manipulaci — rika se to, misto aby se vykazal jako hotovy.
        return ControlState(
            STATUS_PARTIAL,
            f"all {total} records covered by chain v{CHAIN_VERSION}, but the chain is "
            f"not externally anchored ({anchor_note}) — an actor with database write "
            "access and the HMAC key could rewrite history undetected",
            details=details,
        )

    return ControlState(
        STATUS_IMPLEMENTED,
        f"all {total} records covered by chain v{CHAIN_VERSION}; {anchor_note}",
        details=details,
    )


async def probe_retention_purge(db: AsyncSession) -> ControlState:
    """Prorez se vykazuje jako automaticky — doklad je zapis v purge_log."""
    from sqlalchemy import text

    try:
        row = (await db.execute(text(
            "SELECT count(*) AS runs, max(executed_at) AS last_run FROM purge_log"
        ))).one()
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"purge_log unavailable: {exc}")

    if not row.runs:
        return ControlState(
            STATUS_PARTIAL,
            "retention purge task is scheduled but no run has ever been recorded",
            contradiction="reported as 'automated retention purge' without evidence",
            details={"recorded_runs": 0},
        )
    return ControlState(
        STATUS_IMPLEMENTED,
        f"{row.runs} recorded purge runs, last at {row.last_run}",
        details={"recorded_runs": int(row.runs)},
    )


async def probe_dr_test(db: AsyncSession) -> ControlState:
    """Pripravenost na obnovu: failover test, test obnovy ZE ZALOHY a zalohy samy.

    Failover (`dr-test.sh`) meri, jak rychle se sluzba zvedne. Neoveruje, ze se
    ze zalohy da obnovit — a nikdy neprovedena obnova je zaloha, o ktere se jen
    predpoklada, ze funguje. Proto se obe veci vykazuji zvlast.
    """
    try:
        failover = await _config_value(db, "bcp.last_dr_test_at")
        restore_at = await _config_value(db, "bcp.last_restore_test_at")
        restore_result = await _config_value(db, "bcp.last_restore_test_result")
        backup_at = await _config_value(db, "bcp.last_backup_at")
        encrypted = await _config_value(db, "bcp.last_backup_encrypted")
        offsite_at = await _config_value(db, "bcp.last_offsite_copy_at")
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"BCP config unavailable: {exc}")

    details = {
        "last_dr_test_at": str(failover) if failover else None,
        "last_restore_test_at": str(restore_at) if restore_at else None,
        "last_restore_test_result": str(restore_result) if restore_result else None,
        "last_backup_at": str(backup_at) if backup_at else None,
        "backup_encrypted": str(encrypted) if encrypted else None,
        "last_offsite_copy_at": str(offsite_at) if offsite_at else None,
    }

    gaps = []
    if not failover:
        gaps.append("no failover test recorded")
    if not restore_at:
        gaps.append("restore from backup has never been verified")
    elif str(restore_result) != "verified":
        gaps.append(f"last restore verification ended as '{restore_result}'")
    if not backup_at:
        gaps.append("no backup run recorded")
    if str(encrypted) != "yes":
        gaps.append("backups are not encrypted")
    if not offsite_at:
        gaps.append("no off-host copy recorded")

    if len(gaps) >= 3:
        return ControlState(
            STATUS_NOT_IMPLEMENTED, "; ".join(gaps),
            contradiction="reported as business-continuity readiness",
            details=details,
        )
    if gaps:
        return ControlState(
            STATUS_PARTIAL, "; ".join(gaps),
            contradiction="reported as business-continuity readiness",
            details=details,
        )
    return ControlState(
        STATUS_IMPLEMENTED,
        f"failover tested {failover}, restore verified {restore_at}, "
        f"encrypted backup with off-host copy {offsite_at}",
        details=details,
    )


async def probe_config_encryption(db: AsyncSession) -> ControlState:
    """Je sifrovani citlive konfigurace skutecne zapnute?

    `app/crypto.py:encrypt_value` pri chybejicim `CONFIG_ENCRYPTION_KEY` **ulozi
    PLAINTEXT** a jen zaloguje varovani. Vysledek: hodnoty jako alertovaci
    `auth_header` mohou lezet v databazi necitelne jen proto, ze je nikdo necte —
    a vykaznictvi o tom dosud nerikalo nic, protoze se vykazovalo "Fernet
    encryption" jako implementovana kontrola.
    """
    try:
        from app.crypto import encryption_available
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"crypto module unavailable: {exc}")

    available = encryption_available()

    # Kolik ulozenych hodnot je ve skutecnosti sifrovanych? Sifrovane maji prefix,
    # takze to lze zmerit, ne odhadnout.
    from sqlalchemy import text

    stored = encrypted = None
    try:
        row = (await db.execute(text(
            "SELECT count(*) AS total, "
            "count(*) FILTER (WHERE value::text LIKE '%enc:v1:%') AS encrypted "
            "FROM system_config"
        ))).one()
        stored, encrypted = int(row.total), int(row.encrypted)
    except Exception:
        # Prefix se muze lisit podle verze; merení neni podminkou vysledku.
        pass

    details = {
        "encryption_key_configured": available,
        "system_config_rows": stored,
        "rows_with_encrypted_marker": encrypted,
    }

    if not available:
        return ControlState(
            STATUS_NOT_IMPLEMENTED,
            "CONFIG_ENCRYPTION_KEY is not configured — encrypt_value() stores "
            "sensitive configuration in PLAINTEXT and only logs a warning",
            contradiction="reported as Fernet-encrypted configuration",
            details=details,
        )
    return ControlState(
        STATUS_IMPLEMENTED,
        "CONFIG_ENCRYPTION_KEY is configured; sensitive configuration is encrypted",
        details=details,
    )


async def probe_provider_credentials(db: AsyncSession) -> ControlState:
    """Ma kazdy klient vlastni credentials providera?

    Spolecny klic pro vsechny klienty znamena, ze spotrebu nelze pripsat
    klientovi u provideru, odvolani jednoho vyzaduje rotaci pro vsechny
    a kompromitace jednoho je kompromitaci pristupu vsech. Vykazuje se to, aby
    to nebyl neviditelny stav.
    """
    try:
        from app.adapters.credentials import count_clients_without_own_credentials
        from app.config.settings import get_settings

        counts = await count_clients_without_own_credentials(db)
        enforced = get_settings().provider_credentials_require_per_client
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"credential state unavailable: {exc}")

    details = {**counts, "per_client_required": enforced}
    shared = counts["clients_on_shared_key"]

    if counts["active_clients"] == 0:
        return ControlState(
            STATUS_UNDETERMINED, "no active clients to assess", details=details
        )
    if shared == 0:
        return ControlState(
            STATUS_IMPLEMENTED,
            f"all {counts['active_clients']} active clients use their own provider "
            f"credentials (enforcement {'on' if enforced else 'off'})",
            details=details,
        )
    if enforced:
        # Vynuceni je zapnute, takze ti klienti jsou odmitani — je to spravna
        # polarita, ale provozni problem, ne hotovy stav.
        return ControlState(
            STATUS_PARTIAL,
            f"{shared} active client(s) have no own credentials while per-client "
            "credentials are REQUIRED — those clients are being refused",
            details=details,
        )
    return ControlState(
        STATUS_PARTIAL,
        f"{shared} of {counts['active_clients']} active clients fall back to the "
        "shared provider key; revoking one client requires rotating it for all",
        contradiction="reported as per-client access control",
        details=details,
    )


async def probe_containment(db: AsyncSession) -> ControlState:
    """Je k dispozici uroven mezi odvolanim klienta a zastavenim sluzby?"""
    from app.governance import containment

    try:
        state = await containment.current_state(db)
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"containment state unavailable: {exc}")

    return ControlState(
        STATUS_IMPLEMENTED,
        f"containment levels available ({', '.join(containment.VALID_MODES)}); "
        f"current mode: {state.mode}",
        details={"mode": state.mode, "active": state.is_active},
    )


async def probe_dpa_register(db: AsyncSession) -> ControlState:
    try:
        from app.compliance.models import DpaRecord
    except Exception:
        return ControlState(STATUS_UNDETERMINED, "DPA model unavailable")
    try:
        count = await _count(db, DpaRecord)
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"DPA register unavailable: {exc}")
    if count == 0:
        return ControlState(
            STATUS_PARTIAL, "DPA register exists but contains no records",
            details={"records": 0},
        )
    return ControlState(
        STATUS_IMPLEMENTED, f"{count} DPA records on file", details={"records": count}
    )


def probe_ci_enforcement() -> ControlState:
    """Meri se nad STRUKTUROU workflow, ne grepem nad jeho textem.

    Kontrola, ktera bezi, ale nemuze selhat, nic nehlida — a presne tak byl CI
    nastaveny (`trivy exit-code: '0'`, SBOM `continue-on-error`, vyrazene testy,
    `bandit --skip B608`).

    Prvni verze teto sondy hledala ty retezce grepem a nasledne hlasila slabiny
    i po oprave, protoze je nasla ve vysvetlujicich KOMENTARICH. Proto se parsuje
    YAML: komentare se tim nepocitaji.
    """
    from pathlib import Path

    workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
    if not workflow.exists():
        return ControlState(STATUS_UNDETERMINED, "CI workflow file not found")

    try:
        import yaml
    except ImportError:
        return ControlState(
            STATUS_UNDETERMINED, "PyYAML unavailable — workflow cannot be parsed"
        )

    try:
        document = yaml.safe_load(workflow.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        return ControlState(STATUS_UNDETERMINED, f"workflow is not parseable: {exc}")

    weaknesses: list[str] = []
    steps: list[dict] = []
    for job in (document.get("jobs") or {}).values():
        steps.extend(step for step in (job.get("steps") or []) if isinstance(step, dict))

    if not steps:
        return ControlState(STATUS_UNDETERMINED, "workflow declares no steps")

    for step in steps:
        label = step.get("name") or step.get("uses") or "unnamed step"
        if step.get("continue-on-error") is True:
            weaknesses.append(f"'{label}' is marked continue-on-error")
        with_block = step.get("with") or {}
        if str(with_block.get("exit-code", "")).strip() == "0":
            weaknesses.append(f"'{label}' cannot fail (exit-code: 0)")

        command = step.get("run") or ""
        if "pytest" in command:
            # Vyrazeny e2e soubor je legitimni — potrebuje bezici sluzbu a
            # realne credentials. Cokoli dalsiho je obchazeni.
            ignored = [
                part for part in command.split()
                if part.startswith("--ignore=") and "test_e2e_live" not in part
            ]
            if ignored:
                weaknesses.append(f"test files excluded from the run: {' '.join(ignored)}")
            if "-k" in command.split() and "not " in command:
                weaknesses.append("tests are deselected by name (-k 'not ...')")
        if "bandit" in command and "--skip" in command:
            weaknesses.append("SAST checks are skipped by id")

    if weaknesses:
        return ControlState(
            STATUS_PARTIAL,
            "CI runs the scanners but cannot fail on them: " + "; ".join(weaknesses),
            contradiction="reported as an enforcing vulnerability-management control",
            details={"weaknesses": weaknesses, "steps": len(steps)},
        )
    return ControlState(
        STATUS_IMPLEMENTED,
        f"all {len(steps)} CI steps can fail the build",
        details={"steps": len(steps)},
    )


#: Kontroly, ktere se meri. Zbytek zustava `code_asserted` — tedy "je to
#: napsane v kodu", nikoli "je doloženo, ze to funguje".
MEASURED_CONTROLS = {
    "A.5.10": probe_dlp_rules,
    "A.5.15": probe_provider_credentials,
    "A.8.24": probe_config_encryption,
    "A.5.19": probe_dpa_register,
    "A.5.24": probe_alerting,
    "A.5.25": probe_alerting,
    # Reakce na incident = alerting (vim o tom) + containment (umim s tim neco
    # udelat). Vykazuje se containment, protoze alerting kryji A.5.24 a A.5.25.
    "A.5.26": probe_containment,
    "A.5.30": probe_dr_test,
    "A.8.8": None,   # bez db, viz probe_ci_enforcement
    "A.8.10": probe_retention_purge,
    "A.8.15": probe_audit_chain,
    "A.8.16": probe_alerting,
    "A.8.25": None,  # bez db
}

_DB_FREE_CONTROLS = {"A.8.8": probe_ci_enforcement, "A.8.25": probe_ci_enforcement}


async def measure_control(control_id: str, db: AsyncSession) -> ControlState | None:
    """Vrati merený stav kontroly, nebo None, kdyz se nemeri."""
    if control_id in _DB_FREE_CONTROLS:
        try:
            return _DB_FREE_CONTROLS[control_id]()
        except Exception as exc:
            logger.warning("Control probe %s failed: %s", control_id, exc)
            return ControlState(STATUS_UNDETERMINED, f"probe failed: {exc}")

    probe = MEASURED_CONTROLS.get(control_id)
    if probe is None:
        return None
    try:
        return await probe(db)
    except Exception as exc:
        logger.warning("Control probe %s failed: %s", control_id, exc)
        return ControlState(STATUS_UNDETERMINED, f"probe failed: {exc}")
