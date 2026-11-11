import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Policy(Base):
    __tablename__ = "policies"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    allowed_models: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    rate_limit_tier: Mapped[str] = mapped_column(String(50), nullable=False, default="standard")
    enabled_features: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    clients: Mapped[list["Client"]] = relationship("Client", back_populates="policy")


class Client(Base):
    __tablename__ = "clients"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    api_key_hash: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    key_prefix: Mapped[str] = mapped_column(String(8), nullable=False)
    policy_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("policies.id"), nullable=False)
    policy: Mapped[Policy] = relationship("Policy", back_populates="clients")
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    previous_key_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    previous_key_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class ClientProviderCredential(Base):
    """Credential providera patrici JEDNOMU klientovi.

    Do opravy mel kazdy provider jediny klic ze prostredi, spolecny pro vsechny
    klienty. Dusledky: spotrebu nelze pripsat klientovi u provideru, odvolani
    jednoho klienta vyzaduje rotaci klice pro vsechny, a kompromitace jednoho
    klienta znamena kompromitaci pristupu vsech.

    Tajemstvi je ulozene SIFROVANE (Fernet, `CONFIG_ENCRYPTION_KEY`) — stejnou
    cestou jako ostatni citliva konfigurace, aby se rotovalo jednim mechanismem.
    """

    __tablename__ = "client_provider_credentials"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    client_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("clients.id", ondelete="CASCADE"), nullable=False
    )
    #: "openai" | "anthropic" | "azure-openai" | ...
    provider: Mapped[str] = mapped_column(String(50), nullable=False)
    #: Fernetem sifrovane tajemstvi (API klic, u Azure client secret).
    encrypted_secret: Mapped[str] = mapped_column(Text, nullable=False)
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    created_by: Mapped[str | None] = mapped_column(String(255), nullable=True)

    __table_args__ = (
        UniqueConstraint("client_id", "provider", name="uq_client_provider_credential"),
    )
