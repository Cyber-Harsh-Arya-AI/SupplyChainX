"""Add bounded ingestion retries and storage cleanup markers."""

from alembic import op
import sqlalchemy as sa


revision = "0005_job_reliability"
down_revision = "0004_expanded_quota"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("repository_uploads", sa.Column("archive_deleted_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scan_jobs", sa.Column("attempt_count", sa.BigInteger(), server_default="0", nullable=False))
    op.add_column("scan_jobs", sa.Column("dispatch_generation", sa.BigInteger(), server_default="0", nullable=False))
    op.add_column("scan_jobs", sa.Column("dispatch_failure_count", sa.BigInteger(), server_default="0", nullable=False))
    op.add_column("scan_jobs", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("scan_jobs", sa.Column("workspace_deleted_at", sa.DateTime(timezone=True), nullable=True))
    op.create_check_constraint("ck_scan_jobs_attempt_count_nonnegative", "scan_jobs", "attempt_count >= 0")
    op.create_check_constraint("ck_scan_jobs_dispatch_generation_nonnegative", "scan_jobs", "dispatch_generation >= 0")
    op.create_check_constraint("ck_scan_jobs_dispatch_failures_nonnegative", "scan_jobs", "dispatch_failure_count >= 0")
    op.create_index("ix_scan_jobs_status_updated", "scan_jobs", ["status", "updated_at"])


def downgrade() -> None:
    op.drop_index("ix_scan_jobs_status_updated", table_name="scan_jobs")
    op.drop_constraint("ck_scan_jobs_dispatch_generation_nonnegative", "scan_jobs", type_="check")
    op.drop_constraint("ck_scan_jobs_dispatch_failures_nonnegative", "scan_jobs", type_="check")
    op.drop_constraint("ck_scan_jobs_attempt_count_nonnegative", "scan_jobs", type_="check")
    op.drop_column("scan_jobs", "next_attempt_at")
    op.drop_column("scan_jobs", "workspace_deleted_at")
    op.drop_column("scan_jobs", "dispatch_generation")
    op.drop_column("scan_jobs", "dispatch_failure_count")
    op.drop_column("scan_jobs", "attempt_count")
    op.drop_column("repository_uploads", "archive_deleted_at")
