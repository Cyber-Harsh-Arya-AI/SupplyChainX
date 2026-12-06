"""Add secret-analysis stages and generic safe security findings."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0009_gitleaks_findings"
down_revision = "0008_scan_dispatch_attempt"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability', 'gitleaks')",
    )
    op.create_table(
        "security_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scan_execution_id", sa.Uuid(), nullable=False),
        sa.Column("source_scanner", sa.String(length=32), nullable=False),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=1024), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.String(length=32), nullable=True),
        sa.Column("file_path", sa.String(length=2048), nullable=False),
        sa.Column("start_line", sa.Integer(), nullable=True),
        sa.Column("end_line", sa.Integer(), nullable=True),
        sa.Column("start_column", sa.Integer(), nullable=True),
        sa.Column("end_column", sa.Integer(), nullable=True),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("sanitized_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "start_line IS NULL OR start_line >= 0", name="ck_security_findings_start_line_nonnegative"
        ),
        sa.CheckConstraint("end_line IS NULL OR end_line >= 0", name="ck_security_findings_end_line_nonnegative"),
        sa.CheckConstraint(
            "start_column IS NULL OR start_column >= 0", name="ck_security_findings_start_column_nonnegative"
        ),
        sa.CheckConstraint("end_column IS NULL OR end_column >= 0", name="ck_security_findings_end_column_nonnegative"),
        sa.ForeignKeyConstraint(["scan_execution_id"], ["scan_executions.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_execution_id", "fingerprint", name="uq_security_findings_scan_fingerprint"),
    )
    op.create_index("ix_security_findings_scan", "security_findings", ["scan_execution_id", "id"])
    op.create_index(
        "ix_security_findings_source_category",
        "security_findings",
        ["scan_execution_id", "source_scanner", "category"],
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_source_category", table_name="security_findings")
    op.drop_index("ix_security_findings_scan", table_name="security_findings")
    op.drop_table("security_findings")
    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability')",
    )
