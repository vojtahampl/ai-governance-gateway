"""deklarovane a registrovane URN agentu (ADR-0004, krok 2)

Revision ID: 028
Revises: 027
Create Date: 2026-10-27

Dve tabulky, dve role:

* `agent_declarations` — CO VOLAJICI TVRDIL. Jeden radek na pozadavek, ktery nesl
  hlavicku `X-Agent-Id`. Je to zaznam tvrzeni, nikoli identity: hlavicka je na
  cestе s API klicem ovlivnitelna volajicim, takze samotna nikdy nedava `attested`.
* `agent_registrations` — CO GATEWAY POTVRZUJE. Vazba `client_id x agent_urn`
  je **many-to-many** zamerne: jedna aplikace muze hostit vic agentu a jeden agent
  muze mit vic klicu (ADR-0004, bod 4). Teprve pritomnost v teto tabulce povysuje
  deklaraci na attestovanou.

POZOR na to, co tady NENI: `agent_declarations` **nevstupuje do auditniho
kanonikalu**. Pridat pole do kanonikalu znamena novou verzi retezce, a ta podle
pravidla v `app/audit/chain.py` zacina novy segment od genesis — pri dnesnim stavu
(zadna kotva) by tim 60+ overenych zaznamu spadlo do "neoveritelnych" a novy
segment by mel nedoloziteny zacatek. Deklaraci proto kryje **posture retezec**
(hash nad projekci udalosti): kdo radek pozdeji prepise, zmeni tim `record_hash`
vsech nasledujicich posture udalosti a spotrebitel davku odmitne jako rozesly
konec. Je to slabsi garance nez auditni kanonikal a je to vedomy kompromis —
cena silnejsi varianty je popsana v `docs/POSTURE-AGENT-IDENTITY.md`.
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "028"
down_revision = "027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "agent_declarations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        # Vazba na auditni zaznam je pres `request_id` (text), protoze auditni
        # zaznam vznika az po rozhodnuti o odpovedi a jeho `id` tu jeste neni.
        sa.Column("request_id", sa.String(64), nullable=False),
        sa.Column(
            "client_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="SET NULL"), nullable=True,
        ),
        sa.Column("agent_urn", sa.String(255), nullable=False),
        sa.Column("attested", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column(
            "declared_at", sa.DateTime(timezone=True),
            server_default=sa.func.now(), nullable=False,
        ),
        sa.UniqueConstraint("request_id", name="uq_agent_declaration_request"),
    )
    op.create_index(
        "ix_agent_declarations_request", "agent_declarations", ["request_id"]
    )
    op.create_index(
        "ix_agent_declarations_urn", "agent_declarations", ["agent_urn"]
    )

    op.create_table(
        "agent_registrations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "client_id", postgresql.UUID(as_uuid=True),
            sa.ForeignKey("clients.id", ondelete="CASCADE"), nullable=False,
        ),
        sa.Column("agent_urn", sa.String(255), nullable=False),
        sa.Column("registered_by", sa.String(255), nullable=False),
        sa.Column("note", sa.Text, nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True),
            server_default=sa.func.now(), nullable=False,
        ),
        sa.UniqueConstraint("client_id", "agent_urn", name="uq_agent_registration"),
    )
    op.create_index(
        "ix_agent_registrations_client", "agent_registrations", ["client_id"]
    )
    op.create_index("ix_agent_registrations_urn", "agent_registrations", ["agent_urn"])


def downgrade() -> None:
    op.drop_index("ix_agent_registrations_urn", table_name="agent_registrations")
    op.drop_index("ix_agent_registrations_client", table_name="agent_registrations")
    op.drop_table("agent_registrations")
    op.drop_index("ix_agent_declarations_urn", table_name="agent_declarations")
    op.drop_index("ix_agent_declarations_request", table_name="agent_declarations")
    op.drop_table("agent_declarations")
