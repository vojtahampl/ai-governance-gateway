"""SQLAlchemy model for DPA (Data Processing Agreement) register."""

import uuid
from datetime import date, datetime

from sqlalchemy import Boolean, Date, DateTime, ForeignKey, String, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.models import Base


class DpaRecord(Base):
    __tablename__ = "dpa_records"

    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    provider_key: Mapped[str] = mapped_column(
        String(50), ForeignKey("provider_registry.provider_key"), nullable=False
    )
    dpa_signed_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    dpa_document_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    scc_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    scc_status: Mapped[str | None] = mapped_column(String(50), nullable=True)
    review_due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
