"""Add Semgrep stage and trusted ruleset provenance."""

from alembic import op
import sqlalchemy as sa


revision = "0010_semgrep_stage"
down_revision = "0009_gitleaks_findings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability', 'gitleaks', 'semgrep')",
    )
    op.add_column("scanner_stages", sa.Column("scanner_config_sha256", sa.String(length=64), nullable=True))
    op.create_index(
        "ix_security_findings_scan_severity",
        "security_findings",
        ["scan_execution_id", "severity"],
    )


def downgrade() -> None:
    op.drop_index("ix_security_findings_scan_severity", table_name="security_findings")
    op.drop_column("scanner_stages", "scanner_config_sha256")
    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability', 'gitleaks')",
    )
