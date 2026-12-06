"""Add separate historical SBOM and vulnerability scan executions."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0007_sbom_scanning"
down_revision = "0006_dispatch_attempt"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scan_executions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("upload_id", sa.Uuid(), nullable=False),
        sa.Column("ingestion_job_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="queued", nullable=False),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("dispatch_generation", sa.Integer(), server_default="0", nullable=False),
        sa.Column("dispatch_failure_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("active_attempt_id", sa.Uuid(), nullable=True),
        sa.Column("error_category", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_scan_executions_status",
        ),
        sa.CheckConstraint("attempt_count >= 0", name="ck_scan_executions_attempt_nonnegative"),
        sa.CheckConstraint("dispatch_generation >= 0", name="ck_scan_executions_dispatch_nonnegative"),
        sa.CheckConstraint(
            "dispatch_failure_count >= 0", name="ck_scan_executions_dispatch_failures_nonnegative"
        ),
        sa.ForeignKeyConstraint(["upload_id"], ["repository_uploads.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["ingestion_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requested_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("id", "upload_id", name="uq_scan_executions_id_upload"),
    )
    op.create_index("ix_scan_executions_upload_created", "scan_executions", ["upload_id", "created_at"])
    op.create_index("ix_scan_executions_status_updated", "scan_executions", ["status", "updated_at"])
    op.create_index(
        "uq_scan_executions_active_upload",
        "scan_executions",
        ["upload_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )

    op.create_table(
        "scanner_stages",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_id", sa.Uuid(), nullable=False),
        sa.Column("stage_name", sa.String(length=24), nullable=False),
        sa.Column("scanner_name", sa.String(length=32), nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=True),
        sa.Column("status", sa.String(length=16), server_default="pending", nullable=False),
        sa.Column("output_format", sa.String(length=32), nullable=True),
        sa.Column("duration_ms", sa.BigInteger(), nullable=True),
        sa.Column("error_category", sa.String(length=64), nullable=True),
        sa.Column("stdout_sha256", sa.String(length=64), nullable=True),
        sa.Column("stderr_sha256", sa.String(length=64), nullable=True),
        sa.Column("raw_output", sa.Text(), nullable=True),
        sa.Column("stderr_excerpt", sa.String(length=4096), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("stage_name IN ('sbom', 'vulnerability')", name="ck_scanner_stages_name"),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'failed', 'skipped')",
            name="ck_scanner_stages_status",
        ),
        sa.CheckConstraint("duration_ms IS NULL OR duration_ms >= 0", name="ck_scanner_stages_duration"),
        sa.ForeignKeyConstraint(["scan_execution_id"], ["scan_executions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_execution_id", "attempt_id", "stage_name", name="uq_scanner_stage_attempt"),
    )
    op.create_index("ix_scanner_stages_execution", "scanner_stages", ["scan_execution_id", "stage_name"])

    op.create_table(
        "sbom_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("upload_id", sa.Uuid(), nullable=False),
        sa.Column("stage_id", sa.Uuid(), nullable=False),
        sa.Column("format", sa.String(length=32), server_default="cyclonedx-json", nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("component_count", sa.Integer(), nullable=False),
        sa.Column("content_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("component_count >= 0", name="ck_sbom_records_component_nonnegative"),
        sa.CheckConstraint("content_size_bytes >= 0", name="ck_sbom_records_size_nonnegative"),
        sa.ForeignKeyConstraint(["scan_execution_id"], ["scan_executions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["upload_id"], ["repository_uploads.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["stage_id"], ["scanner_stages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_execution_id", name="uq_sbom_records_scan_execution"),
        sa.UniqueConstraint("scan_execution_id", "id", name="uq_sbom_records_execution_id"),
    )
    op.create_index("ix_sbom_records_upload_created", "sbom_records", ["upload_id", "created_at"])

    op.create_table(
        "vulnerability_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("stage_id", sa.Uuid(), nullable=False),
        sa.Column("scanner_version", sa.String(length=64), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=255), nullable=False),
        sa.Column("aliases", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("ecosystem", sa.String(length=128), nullable=True),
        sa.Column("package_name", sa.String(length=512), nullable=False),
        sa.Column("installed_version", sa.String(length=255), nullable=True),
        sa.Column("affected_ranges", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("fixed_versions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("references", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("severity", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("raw_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_execution_id"], ["scan_executions.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["stage_id"], ["scanner_stages.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_execution_id", "fingerprint", name="uq_vulnerability_findings_fingerprint"),
    )
    op.create_index("ix_vulnerability_findings_scan", "vulnerability_findings", ["scan_execution_id", "id"])
    op.create_index("ix_vulnerability_findings_identity", "vulnerability_findings", ["vulnerability_id", "package_name"])


def downgrade() -> None:
    op.drop_index("ix_vulnerability_findings_identity", table_name="vulnerability_findings")
    op.drop_index("ix_vulnerability_findings_scan", table_name="vulnerability_findings")
    op.drop_table("vulnerability_findings")
    op.drop_index("ix_sbom_records_upload_created", table_name="sbom_records")
    op.drop_table("sbom_records")
    op.drop_index("ix_scanner_stages_execution", table_name="scanner_stages")
    op.drop_table("scanner_stages")
    op.drop_index("uq_scan_executions_active_upload", table_name="scan_executions")
    op.drop_index("ix_scan_executions_status_updated", table_name="scan_executions")
    op.drop_index("ix_scan_executions_upload_created", table_name="scan_executions")
    op.drop_table("scan_executions")
