import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.models import Base


class AuditRecord(Base):
    __tablename__ = "audit_records"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    client_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("clients.id"), nullable=True
    )
    key_prefix: Mapped[str | None] = mapped_column(String(8), nullable=True)
    client_request_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    use_case: Mapped[str | None] = mapped_column(String(255), nullable=True)
    model_requested: Mapped[str | None] = mapped_column(String(100), nullable=True)
    provider_used: Mapped[str | None] = mapped_column(String(50), nullable=True)
    status: Mapped[str] = mapped_column(String(50), nullable=False)
    http_status: Mapped[int] = mapped_column(Integer, nullable=False)
    prompt_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    completion_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    total_tokens: Mapped[int | None] = mapped_column(Integer, nullable=True)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    provider_request_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Security fields
    security_risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    security_action: Mapped[str | None] = mapped_column(String(20), nullable=True)
    security_pattern_ids: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    # Data residency
    data_region: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # DSAR / transparency
    user_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # MCP governance fields
    mcp_server_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    mcp_tool_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    mcp_params_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mcp_result_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    # HMAC hash chain (Sprint 2 — tamper-evident audit log)
    record_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # Verze kanonikalu, kterym byl record_hash spocitan. Zaznamy s verzi 1 byly
    # hashovany vzorcem, ktery nevazal ani vlastni id a timestamp (byly v tom
    # okamziku None), a overit je proto nelze — vykazuji se jako neoveritelne,
    # nikoli jako platne. Verze je soucasti kanonikalu v2, takze ji u v2 zaznamu
    # nejde snizit bez rozpadu hashe.
    hash_version: Mapped[int | None] = mapped_column(Integer, nullable=True)


class AuditChainAnchor(Base):
    """Kotva segmentu auditniho retezce.

    Retence maze nejstarsi zaznamy, takze prvni prezivsi zaznam ma `prev_hash`
    ukazujici na jiz neexistujici clanek. Bez kotvy je to k nerozeznani od
    smazani zaznamu utocnikem a zacatek retezce nelze dolozit. Kotva rika, ktery
    hash byl na hranici legitimne odriznut, kdy a kolik clanku zmizelo.

    Kotvy tvori vlastni retezec (`prev_anchor_hash`), aby nestacilo kotvu smazat.
    """

    __tablename__ = "audit_chain_anchors"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    #: retention_purge | algorithm_upgrade
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    #: record_hash nejnovejsiho odriznuteho zaznamu; NULL = hranici nelze dolozit
    boundary_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    boundary_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    records_removed: Mapped[int | None] = mapped_column(Integer, nullable=True)
    note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    anchor_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    prev_anchor_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
