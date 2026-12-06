"""Couple scope counter advances to one sequenced scan in the same transaction.

Revision ID: 0016_sequence_allocation_ledger
Revises: 0015_scope_immutability
"""

from alembic import op
import sqlalchemy as sa


revision = "0016_sequence_allocation_ledger"
down_revision = "0015_scope_immutability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inconsistent = bind.scalar(sa.text("""
        SELECT EXISTS (
            SELECT 1
            FROM finding_scopes AS scope
            LEFT JOIN (
                SELECT finding_scope_id, count(*) AS scan_count, max(sequence_number) AS max_sequence
                FROM scan_executions
                WHERE finding_scope_id IS NOT NULL
                GROUP BY finding_scope_id
            ) AS history ON history.finding_scope_id = scope.id
            WHERE scope.next_sequence <> coalesce(history.scan_count, 0) + 1
               OR coalesce(history.max_sequence, 0) <> coalesce(history.scan_count, 0)
        )
    """))
    if inconsistent:
        raise RuntimeError(
            "Cannot install 0016 sequence allocation ledger: existing scoped scan sequence history "
            "does not match its scope counter. Reconcile the history explicitly before retrying."
        )

    op.create_table(
        "scope_sequence_allocations",
        sa.Column("scope_id", sa.Uuid(), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("allocated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("sequence_number > 0", name="ck_scope_sequence_allocations_positive"),
        sa.CheckConstraint(
            "consumed_at IS NULL OR isfinite(consumed_at)",
            name="ck_scope_sequence_allocations_consumed_finite",
        ),
        sa.ForeignKeyConstraint(
            ["scope_id"], ["finding_scopes.id"], ondelete="RESTRICT",
            name="fk_scope_sequence_allocations_scope",
        ),
        sa.PrimaryKeyConstraint("scope_id", "sequence_number"),
    )
    op.create_index(
        "ix_scope_sequence_allocations_consumed",
        "scope_sequence_allocations",
        ["consumed_at"],
    )

    # Scope inserts always start at sequence one. Existing scope rows are
    # checked by the migration preflight above.
    op.execute(sa.text("""
        CREATE FUNCTION validate_scope_sequence_start() RETURNS trigger AS $$
        BEGIN
            IF NEW.next_sequence <> 1 THEN
                RAISE EXCEPTION 'new finding scope sequence must start at one';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_finding_scope_sequence_start
        BEFORE INSERT ON finding_scopes
        FOR EACH ROW EXECUTE FUNCTION validate_scope_sequence_start()
    """))

    # The existing 0015 BEFORE UPDATE trigger permits exactly a one-step
    # counter advance. This AFTER trigger records the one-use allocation in
    # the same transaction as that counter update.
    op.execute(sa.text("""
        CREATE FUNCTION record_scope_sequence_allocation() RETURNS trigger AS $$
        BEGIN
            IF NEW.next_sequence IS DISTINCT FROM OLD.next_sequence THEN
                INSERT INTO scope_sequence_allocations(scope_id, sequence_number)
                VALUES (NEW.id, OLD.next_sequence);
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_record_scope_sequence_allocation
        AFTER UPDATE OF next_sequence ON finding_scopes
        FOR EACH ROW EXECUTE FUNCTION record_scope_sequence_allocation()
    """))

    # Ledger rows can only be produced by the nested scope-update trigger.
    # Their identity is immutable; only the scan insert trigger may consume
    # one. DELETE is forbidden so an allocation cannot be erased before the
    # deferred transaction check.
    op.execute(sa.text("""
        CREATE FUNCTION guard_scope_sequence_allocation() RETURNS trigger AS $$
        DECLARE
            current_next_sequence integer;
        BEGIN
            IF TG_OP = 'INSERT' THEN
                IF pg_trigger_depth() < 2 THEN
                    RAISE EXCEPTION 'sequence allocations must originate from a scope counter update';
                END IF;
                SELECT next_sequence INTO current_next_sequence
                FROM finding_scopes WHERE id = NEW.scope_id FOR UPDATE;
                IF current_next_sequence IS DISTINCT FROM NEW.sequence_number + 1 THEN
                    RAISE EXCEPTION 'sequence allocation does not match the scope counter';
                END IF;
                RETURN NEW;
            ELSIF TG_OP = 'UPDATE' THEN
                IF pg_trigger_depth() < 2
                   OR OLD.scope_id IS DISTINCT FROM NEW.scope_id
                   OR OLD.sequence_number IS DISTINCT FROM NEW.sequence_number
                   OR OLD.allocated_at IS DISTINCT FROM NEW.allocated_at
                   OR OLD.consumed_at IS NOT NULL
                   OR NEW.consumed_at IS NULL
                   OR NOT isfinite(NEW.consumed_at) THEN
                    RAISE EXCEPTION 'sequence allocation can be consumed exactly once by scan insertion';
                END IF;
                RETURN NEW;
            ELSE
                RAISE EXCEPTION 'sequence allocations cannot be deleted';
            END IF;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scope_sequence_allocation_insert_guard
        BEFORE INSERT ON scope_sequence_allocations
        FOR EACH ROW EXECUTE FUNCTION guard_scope_sequence_allocation()
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scope_sequence_allocation_update_guard
        BEFORE UPDATE ON scope_sequence_allocations
        FOR EACH ROW EXECUTE FUNCTION guard_scope_sequence_allocation()
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_scope_sequence_allocation_delete_guard
        BEFORE DELETE ON scope_sequence_allocations
        FOR EACH ROW EXECUTE FUNCTION guard_scope_sequence_allocation()
    """))

    # A scoped scan consumes the exact allocation created by the scope update.
    # Row locking makes consumption single-use even under concurrent inserts.
    op.execute(sa.text("""
        CREATE FUNCTION consume_scope_sequence_allocation() RETURNS trigger AS $$
        DECLARE
            consumed_rows integer;
        BEGIN
            IF NEW.finding_scope_id IS NULL AND NEW.sequence_number IS NULL THEN
                RETURN NEW;
            END IF;
            UPDATE scope_sequence_allocations
            SET consumed_at = clock_timestamp()
            WHERE scope_id = NEW.finding_scope_id
              AND sequence_number = NEW.sequence_number
              AND consumed_at IS NULL;
            GET DIAGNOSTICS consumed_rows = ROW_COUNT;
            IF consumed_rows <> 1 THEN
                RAISE EXCEPTION 'sequenced scan requires one unused scope allocation';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE TRIGGER trg_consume_scope_sequence_allocation
        BEFORE INSERT ON scan_executions
        FOR EACH ROW EXECUTE FUNCTION consume_scope_sequence_allocation()
    """))

    # The allocation cannot commit unless it has been consumed by a matching
    # scan row. Deferred timing permits the scan INSERT to follow the counter
    # UPDATE while still enforcing all-or-nothing semantics at COMMIT.
    op.execute(sa.text("""
        CREATE FUNCTION validate_consumed_scope_sequence_allocation() RETURNS trigger AS $$
        DECLARE
            final_consumed_at timestamptz;
            matching_scan boolean;
            allocation_found boolean;
        BEGIN
            -- Constraint triggers retain the queued event's NEW tuple (for an
            -- INSERT that tuple is still unconsumed). Re-read the row's final
            -- transaction state before validating the commit.
            SELECT consumed_at INTO final_consumed_at
            FROM scope_sequence_allocations
            WHERE scope_id = NEW.scope_id AND sequence_number = NEW.sequence_number;
            allocation_found := FOUND;
            SELECT EXISTS (
                SELECT 1 FROM scan_executions
                WHERE finding_scope_id = NEW.scope_id
                  AND sequence_number = NEW.sequence_number
            ) INTO matching_scan;
            IF NOT allocation_found OR final_consumed_at IS NULL OR NOT matching_scan THEN
                RAISE EXCEPTION 'scope sequence allocation must match exactly one sequenced scan';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
    """))
    op.execute(sa.text("""
        CREATE CONSTRAINT TRIGGER trg_validate_scope_sequence_allocation
        AFTER INSERT OR UPDATE ON scope_sequence_allocations
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW EXECUTE FUNCTION validate_consumed_scope_sequence_allocation()
    """))


def downgrade() -> None:
    bind = op.get_bind()
    allocation_count = bind.scalar(sa.text("SELECT count(*) FROM scope_sequence_allocations")) or 0
    if allocation_count:
        raise RuntimeError(
            "Cannot downgrade 0016_sequence_allocation_ledger while sequence allocation history exists"
        )

    op.execute(sa.text(
        "DROP TRIGGER trg_validate_scope_sequence_allocation ON scope_sequence_allocations"
    ))
    op.execute(sa.text("DROP FUNCTION validate_consumed_scope_sequence_allocation()"))
    op.execute(sa.text("DROP TRIGGER trg_consume_scope_sequence_allocation ON scan_executions"))
    op.execute(sa.text("DROP FUNCTION consume_scope_sequence_allocation()"))
    op.execute(sa.text("DROP TRIGGER trg_scope_sequence_allocation_delete_guard ON scope_sequence_allocations"))
    op.execute(sa.text("DROP TRIGGER trg_scope_sequence_allocation_update_guard ON scope_sequence_allocations"))
    op.execute(sa.text("DROP TRIGGER trg_scope_sequence_allocation_insert_guard ON scope_sequence_allocations"))
    op.execute(sa.text("DROP FUNCTION guard_scope_sequence_allocation()"))
    op.execute(sa.text("DROP TRIGGER trg_record_scope_sequence_allocation ON finding_scopes"))
    op.execute(sa.text("DROP FUNCTION record_scope_sequence_allocation()"))
    op.execute(sa.text("DROP TRIGGER trg_finding_scope_sequence_start ON finding_scopes"))
    op.execute(sa.text("DROP FUNCTION validate_scope_sequence_start()"))
    op.drop_index("ix_scope_sequence_allocations_consumed", table_name="scope_sequence_allocations")
    op.drop_table("scope_sequence_allocations")
