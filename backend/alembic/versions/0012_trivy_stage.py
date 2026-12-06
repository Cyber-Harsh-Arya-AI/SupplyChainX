"""Add the Trivy misconfiguration scanner stage."""

from alembic import op
import sqlalchemy as sa


revision = "0012_trivy_stage"
down_revision = "0011_osv_safe_diagnostics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability', 'gitleaks', 'trivy', 'semgrep')",
    )


def downgrade() -> None:
    bind = op.get_bind()
    has_trivy_stages = bind.scalar(
        sa.text("SELECT EXISTS (SELECT 1 FROM scanner_stages WHERE stage_name = 'trivy')")
    )
    if has_trivy_stages:
        raise RuntimeError(
            "Cannot downgrade 0012_trivy_stage while Trivy scanner-stage records exist. "
            "Keep the current migration revision or archive/remove those records through an "
            "explicitly approved data-retention procedure before retrying. No records were changed."
        )

    op.drop_constraint("ck_scanner_stages_name", "scanner_stages", type_="check")
    op.create_check_constraint(
        "ck_scanner_stages_name",
        "scanner_stages",
        "stage_name IN ('sbom', 'vulnerability', 'gitleaks', 'semgrep')",
    )
