"""Require each scan's scope lineage to match its repository upload.

Revision ID: 0017_scan_scope_lineage
Revises: 0016_sequence_allocation_ledger
"""

from alembic import op
import sqlalchemy as sa


revision = "0017_scan_scope_lineage"
down_revision = "0016_sequence_allocation_ledger"
branch_labels = None
depends_on = None


def _lineage_violations(bind) -> list[tuple[str, str, str]]:
    return list(bind.execute(sa.text("""
        SELECT scan.id::text, upload.id::text,
               CASE
                   WHEN scan.finding_scope_id IS DISTINCT FROM upload.finding_scope_id
                       THEN 'scan_upload_scope_mismatch'
                   WHEN (scan.finding_scope_id IS NULL) IS DISTINCT FROM (scan.sequence_number IS NULL)
                       THEN 'scan_scope_sequence_pair_mismatch'
                   WHEN upload.finding_scope_id IS NOT NULL AND scan.sequence_number IS NULL
                       THEN 'scoped_upload_scan_missing_sequence'
                   WHEN scan_scope.project_id IS NOT NULL AND scan_scope.project_id <> upload.project_id
                       THEN 'scan_scope_project_mismatch'
                   WHEN upload_scope.project_id IS NOT NULL AND upload_scope.project_id <> upload.project_id
                       THEN 'upload_scope_project_mismatch'
                   ELSE 'unknown_lineage_inconsistency'
               END AS issue
        FROM scan_executions AS scan
        JOIN repository_uploads AS upload ON upload.id = scan.upload_id
        LEFT JOIN finding_scopes AS scan_scope ON scan_scope.id = scan.finding_scope_id
        LEFT JOIN finding_scopes AS upload_scope ON upload_scope.id = upload.finding_scope_id
        WHERE scan.finding_scope_id IS DISTINCT FROM upload.finding_scope_id
           OR ((scan.finding_scope_id IS NULL) IS DISTINCT FROM (scan.sequence_number IS NULL))
           OR (upload.finding_scope_id IS NOT NULL AND scan.sequence_number IS NULL)
           OR (scan_scope.project_id IS NOT NULL AND scan_scope.project_id <> upload.project_id)
           OR (upload_scope.project_id IS NOT NULL AND upload_scope.project_id <> upload.project_id)
        ORDER BY scan.id
        LIMIT 20
    """)).all())


def _sequence_violations(bind) -> list[tuple[str, str, str]]:
    problems: list[tuple[str, str, str]] = []
    counter_rows = bind.execute(sa.text("""
        SELECT scope.id::text, scope.next_sequence,
               count(scan.id) AS scan_count, coalesce(max(scan.sequence_number), 0) AS max_sequence
        FROM finding_scopes AS scope
        LEFT JOIN scan_executions AS scan ON scan.finding_scope_id = scope.id
        GROUP BY scope.id, scope.next_sequence
        HAVING scope.next_sequence <> count(scan.id) + 1
            OR coalesce(max(scan.sequence_number), 0) <> count(scan.id)
        ORDER BY scope.id
        LIMIT 20
    """)).all()
    problems.extend((str(row[0]), "-", "scope_counter_sequence_history_mismatch") for row in counter_rows)

    ledger_rows = bind.execute(sa.text("""
        SELECT allocation.scope_id::text, allocation.sequence_number,
               CASE
                   WHEN allocation.consumed_at IS NULL THEN 'allocation_not_consumed'
                   WHEN scan.id IS NULL THEN 'allocation_without_scan'
                   ELSE 'allocation_inconsistent'
               END AS issue
        FROM scope_sequence_allocations AS allocation
        LEFT JOIN scan_executions AS scan
          ON scan.finding_scope_id = allocation.scope_id
         AND scan.sequence_number = allocation.sequence_number
        WHERE allocation.consumed_at IS NULL OR scan.id IS NULL
        ORDER BY allocation.scope_id, allocation.sequence_number
        LIMIT 20
    """)).all()
    problems.extend((str(row[0]), str(row[1]), str(row[2])) for row in ledger_rows)

    ledger_gaps = bind.execute(sa.text("""
        SELECT scope_id::text, min(sequence_number), max(sequence_number)
        FROM scope_sequence_allocations
        GROUP BY scope_id
        HAVING count(*) <> max(sequence_number) - min(sequence_number) + 1
        ORDER BY scope_id
        LIMIT 20
    """)).all()
    problems.extend((str(row[0]), f"{row[1]}-{row[2]}", "allocation_sequence_gap") for row in ledger_gaps)

    unledgered_newer_scans = bind.execute(sa.text("""
        SELECT scan.id::text, scan.finding_scope_id::text, scan.sequence_number::text
        FROM scan_executions AS scan
        JOIN (
            SELECT scope_id, min(sequence_number) AS first_ledger_sequence
            FROM scope_sequence_allocations GROUP BY scope_id
        ) AS ledger ON ledger.scope_id = scan.finding_scope_id
        LEFT JOIN scope_sequence_allocations AS allocation
          ON allocation.scope_id = scan.finding_scope_id
         AND allocation.sequence_number = scan.sequence_number
        WHERE scan.sequence_number >= ledger.first_ledger_sequence
          AND allocation.scope_id IS NULL
        ORDER BY scan.finding_scope_id, scan.sequence_number
        LIMIT 20
    """)).all()
    problems.extend((str(row[0]), str(row[1]), f"unledgered_sequence_{row[2]}") for row in unledgered_newer_scans)
    return problems


def upgrade() -> None:
    bind = op.get_bind()
    lineage = _lineage_violations(bind)
    sequences = _sequence_violations(bind)
    if lineage or sequences:
        examples = [*(f"scan={scan_id} upload={upload_id} issue={issue}" for scan_id, upload_id, issue in lineage)]
        examples.extend(
            f"scope_or_scan={record_id} sequence={sequence} issue={issue}"
            for record_id, sequence, issue in sequences
        )
        raise RuntimeError(
            "Cannot install 0017_scan_scope_lineage: existing scan lineage or sequence history is "
            "inconsistent. No records were changed. Reconcile these records explicitly: "
            + "; ".join(examples[:20])
        )

    # upload_id is NOT NULL, so MATCH FULL on the existing composite FK would
    # reject legitimate legacy NULL-scope scans. This null-safe trigger checks
    # the upload/scope pairing while the existing CHECK handles sequence pairing.
    op.execute(sa.text("""
        CREATE FUNCTION validate_scan_upload_scope_lineage() RETURNS trigger AS $$
        DECLARE
            upload_scope_id uuid;
        BEGIN
            SELECT finding_scope_id INTO upload_scope_id
            FROM repository_uploads
            WHERE id = NEW.upload_id
            FOR KEY SHARE;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'scan upload does not exist';
            END IF;
            IF upload_scope_id IS DISTINCT FROM NEW.finding_scope_id THEN
                RAISE EXCEPTION 'scan scope must match its upload scope';
            END IF;
            IF (NEW.finding_scope_id IS NULL) IS DISTINCT FROM (NEW.sequence_number IS NULL) THEN
                RAISE EXCEPTION 'scan scope and sequence must both be NULL or both be populated';
            END IF;
            IF upload_scope_id IS NOT NULL AND NEW.sequence_number IS NULL THEN
                RAISE EXCEPTION 'scoped upload scans require a sequence number';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_a_scan_upload_scope_lineage
        BEFORE INSERT OR UPDATE OF upload_id, finding_scope_id, sequence_number
        ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION validate_scan_upload_scope_lineage()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    protected_history = bind.scalar(sa.text("""
        SELECT EXISTS (SELECT 1 FROM scan_executions WHERE sequence_number IS NOT NULL)
            OR EXISTS (SELECT 1 FROM scope_sequence_allocations)
            OR EXISTS (SELECT 1 FROM finding_scopes WHERE next_sequence > 1)
    """))
    if protected_history:
        raise RuntimeError(
            "Cannot downgrade 0017_scan_scope_lineage while scope sequence history exists. "
            "This guard prevents Alembic from reaching the historical 0016 downgrade, "
            "which cannot protect pre-0016 sequenced scans. Preserve history and remain at head."
        )

    op.execute(sa.text(
        "DROP TRIGGER trg_a_scan_upload_scope_lineage ON scan_executions"
    ))
    op.execute(sa.text("DROP FUNCTION validate_scan_upload_scope_lineage()"))
