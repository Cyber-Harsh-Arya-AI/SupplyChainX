"""Record the scan attempt represented by an RQ delivery."""

from alembic import op
import sqlalchemy as sa


revision = "0008_scan_dispatch_attempt"
down_revision = "0007_sbom_scanning"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "scan_executions",
        sa.Column("dispatch_attempt", sa.Integer(), server_default="0", nullable=False),
    )
    op.create_check_constraint(
        "ck_scan_executions_dispatch_attempt_nonnegative", "scan_executions", "dispatch_attempt >= 0"
    )


def downgrade() -> None:
    op.drop_constraint("ck_scan_executions_dispatch_attempt_nonnegative", "scan_executions", type_="check")
    op.drop_column("scan_executions", "dispatch_attempt")
