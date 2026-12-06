"""Track expanded repository bytes for per-user workspace quotas."""

from alembic import op
import sqlalchemy as sa


revision = "0004_expanded_quota"
down_revision = "0003_ingestion"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "repository_uploads",
        sa.Column(
            "expanded_size_bytes",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("repository_uploads", "expanded_size_bytes")
