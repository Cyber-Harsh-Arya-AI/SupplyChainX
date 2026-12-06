"""Record which processing attempt each RQ delivery represents."""

from alembic import op
import sqlalchemy as sa


revision = "0006_dispatch_attempt"
down_revision = "0005_job_reliability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_jobs", sa.Column("dispatch_attempt", sa.BigInteger(), server_default="0", nullable=False))
    op.create_check_constraint(
        "ck_scan_jobs_dispatch_attempt_nonnegative",
        "scan_jobs",
        "dispatch_attempt >= 0",
    )


def downgrade() -> None:
    op.drop_constraint("ck_scan_jobs_dispatch_attempt_nonnegative", "scan_jobs", type_="check")
    op.drop_column("scan_jobs", "dispatch_attempt")
