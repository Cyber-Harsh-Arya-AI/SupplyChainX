"""Protect declared scope lineage and sequenced scan history.

Revision ID: 0015_scope_immutability
Revises: 0014_finding_scopes
"""

from alembic import op
import sqlalchemy as sa


revision = "0015_scope_immutability"
down_revision = "0014_finding_scopes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Upload scope is immutable from insertion, including legacy NULL scope
    # values. No-op updates remain legal.
    op.execute(sa.text("""
        CREATE FUNCTION prevent_upload_scope_reassignment() RETURNS trigger AS $$
        BEGIN
            IF OLD.finding_scope_id IS DISTINCT FROM NEW.finding_scope_id
               OR OLD.lineage_policy IS DISTINCT FROM NEW.lineage_policy THEN
                RAISE EXCEPTION 'upload scope lineage is immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_upload_scope_lineage_immutable
        BEFORE UPDATE OF finding_scope_id, lineage_policy ON repository_uploads
        FOR EACH ROW EXECUTE FUNCTION prevent_upload_scope_reassignment()
    """))

    # A scope is born active. Its declared identity is immutable. Retirement
    # is a single NULL -> finite timestamp transition with a non-blank reason.
    op.execute(sa.text("""
        CREATE FUNCTION validate_finding_scope_history() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF NEW.retired_at IS NOT NULL OR NEW.retirement_reason IS NOT NULL THEN
                    RAISE EXCEPTION 'new finding scopes must begin active';
                END IF;
                IF NEW.target_identity IS NULL OR BTRIM(NEW.target_identity) = '' THEN
                    RAISE EXCEPTION 'finding scope target identity must be non-empty';
                END IF;
                RETURN NEW;
            END IF;

            IF OLD.project_id IS DISTINCT FROM NEW.project_id
               OR OLD.generation IS DISTINCT FROM NEW.generation
               OR OLD.target_identity IS DISTINCT FROM NEW.target_identity
               OR OLD.lineage_policy IS DISTINCT FROM NEW.lineage_policy
               OR OLD.lifecycle_policy_version IS DISTINCT FROM NEW.lifecycle_policy_version THEN
                RAISE EXCEPTION 'finding scope identity is immutable';
            END IF;

            IF NEW.next_sequence IS DISTINCT FROM OLD.next_sequence
               AND NEW.next_sequence <> OLD.next_sequence + 1 THEN
                RAISE EXCEPTION 'finding scope sequence counter may advance by one only';
            END IF;

            IF OLD.retired_at IS NULL THEN
                IF NEW.retired_at IS NULL THEN
                    IF NEW.retirement_reason IS DISTINCT FROM OLD.retirement_reason THEN
                        RAISE EXCEPTION 'retirement reason requires scope retirement';
                    END IF;
                ELSE
                    IF NOT isfinite(NEW.retired_at) THEN
                        RAISE EXCEPTION 'scope retirement timestamp must be finite';
                    END IF;
                    IF NEW.retirement_reason IS NULL OR BTRIM(NEW.retirement_reason) = '' THEN
                        RAISE EXCEPTION 'scope retirement requires a non-empty reason';
                    END IF;
                END IF;
            ELSE
                IF NEW.retired_at IS DISTINCT FROM OLD.retired_at
                   OR NEW.retirement_reason IS DISTINCT FROM OLD.retirement_reason THEN
                    RAISE EXCEPTION 'scope retirement metadata is immutable';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_finding_scope_insert_history
        BEFORE INSERT ON finding_scopes
        FOR EACH ROW EXECUTE FUNCTION validate_finding_scope_history()
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_finding_scope_update_history
        BEFORE UPDATE OF project_id, generation, target_identity, lineage_policy,
                         lifecycle_policy_version, next_sequence, retired_at,
                         retirement_reason ON finding_scopes
        FOR EACH ROW EXECUTE FUNCTION validate_finding_scope_history()
    """))

    # Preserve sequenced scans and declared upload provenance from direct
    # deletes and from existing project/upload cascading delete paths. Legacy
    # unscoped rows retain their existing cascade behavior.
    op.execute(sa.text("""
        CREATE FUNCTION prevent_sequenced_scan_delete() RETURNS trigger AS $$
        BEGIN
            IF OLD.sequence_number IS NOT NULL THEN
                RAISE EXCEPTION 'sequenced scan history cannot be deleted';
            END IF;
            RETURN OLD;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_sequenced_scan_delete_guard
        BEFORE DELETE ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION prevent_sequenced_scan_delete()
    """))
    op.execute(sa.text("""
        CREATE FUNCTION prevent_scoped_upload_delete() RETURNS trigger AS $$
        BEGIN
            IF OLD.finding_scope_id IS NOT NULL THEN
                RAISE EXCEPTION 'scoped upload provenance cannot be deleted';
            END IF;
            RETURN OLD;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scoped_upload_delete_guard
        BEFORE DELETE ON repository_uploads
        FOR EACH ROW EXECUTE FUNCTION prevent_scoped_upload_delete()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    protected_history = (
        (bind.scalar(sa.text("SELECT count(*) FROM finding_scopes")) or 0)
        + (bind.scalar(sa.text(
            "SELECT count(*) FROM repository_uploads WHERE finding_scope_id IS NOT NULL"
        )) or 0)
        + (bind.scalar(sa.text(
            "SELECT count(*) FROM scan_executions WHERE sequence_number IS NOT NULL"
        )) or 0)
    )
    if protected_history:
        raise RuntimeError(
            "Cannot downgrade 0015_scope_immutability while asset scope or sequenced scan history exists"
        )

    op.execute(sa.text("DROP TRIGGER trg_scoped_upload_delete_guard ON repository_uploads"))
    op.execute(sa.text("DROP FUNCTION prevent_scoped_upload_delete()"))
    op.execute(sa.text("DROP TRIGGER trg_sequenced_scan_delete_guard ON scan_executions"))
    op.execute(sa.text("DROP FUNCTION prevent_sequenced_scan_delete()"))
    op.execute(sa.text("DROP TRIGGER trg_finding_scope_update_history ON finding_scopes"))
    op.execute(sa.text("DROP TRIGGER trg_finding_scope_insert_history ON finding_scopes"))
    op.execute(sa.text("DROP FUNCTION validate_finding_scope_history()"))
    op.execute(sa.text("DROP TRIGGER trg_upload_scope_lineage_immutable ON repository_uploads"))
    op.execute(sa.text("DROP FUNCTION prevent_upload_scope_reassignment()"))
