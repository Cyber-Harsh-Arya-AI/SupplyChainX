"""Make upload archive digests immutable after record creation.

Revision ID: 0020_archive_sha256
Revises: 0019_project_attestation
"""

from alembic import op
import sqlalchemy as sa


revision = "0020_archive_sha256"
down_revision = "0019_project_attestation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(sa.text("""
        CREATE FUNCTION prevent_upload_archive_sha256_mutation() RETURNS trigger AS $$
        BEGIN
            IF OLD.archive_sha256 IS DISTINCT FROM NEW.archive_sha256 THEN
                RAISE EXCEPTION 'upload archive SHA-256 is immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_upload_archive_sha256_immutable
        BEFORE UPDATE OF archive_sha256 ON repository_uploads
        FOR EACH ROW EXECUTE FUNCTION prevent_upload_archive_sha256_mutation()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    if bind.scalar(sa.text("SELECT EXISTS (SELECT 1 FROM repository_uploads)")):
        raise RuntimeError(
            "Cannot downgrade 0020 while upload records exist; archive digest provenance must remain immutable."
        )
    op.execute(sa.text(
        "DROP TRIGGER trg_upload_archive_sha256_immutable ON repository_uploads"
    ))
    op.execute(sa.text("DROP FUNCTION prevent_upload_archive_sha256_mutation()"))
