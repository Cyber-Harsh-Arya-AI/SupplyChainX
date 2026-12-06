"""Persist safe scanner execution metadata on scan stages."""

from alembic import op
import sqlalchemy as sa


revision = "0011_osv_safe_diagnostics"
down_revision = "0010_semgrep_stage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scanner_stages", sa.Column("exit_code", sa.Integer(), nullable=True))
    op.add_column("scanner_stages", sa.Column("stdout_bytes", sa.BigInteger(), nullable=True))
    op.add_column("scanner_stages", sa.Column("stderr_bytes", sa.BigInteger(), nullable=True))
    op.add_column("scanner_stages", sa.Column("timed_out", sa.Boolean(), nullable=True))
    op.add_column("scanner_stages", sa.Column("output_limited", sa.Boolean(), nullable=True))
    op.add_column("scanner_stages", sa.Column("execution_status", sa.String(length=24), nullable=True))
    op.create_check_constraint(
        "ck_scanner_stages_stdout_bytes", "scanner_stages", "stdout_bytes IS NULL OR stdout_bytes >= 0"
    )
    op.create_check_constraint(
        "ck_scanner_stages_stderr_bytes", "scanner_stages", "stderr_bytes IS NULL OR stderr_bytes >= 0"
    )
    op.create_check_constraint(
        "ck_scanner_stages_execution_status",
        "scanner_stages",
        "execution_status IS NULL OR execution_status IN ('completed', 'failed', 'timed_out', 'output_limited', 'unavailable')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_scanner_stages_execution_status", "scanner_stages", type_="check")
    op.drop_constraint("ck_scanner_stages_stderr_bytes", "scanner_stages", type_="check")
    op.drop_constraint("ck_scanner_stages_stdout_bytes", "scanner_stages", type_="check")
    op.drop_column("scanner_stages", "execution_status")
    op.drop_column("scanner_stages", "output_limited")
    op.drop_column("scanner_stages", "timed_out")
    op.drop_column("scanner_stages", "stderr_bytes")
    op.drop_column("scanner_stages", "stdout_bytes")
    op.drop_column("scanner_stages", "exit_code")
