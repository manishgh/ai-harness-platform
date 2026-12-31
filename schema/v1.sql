-- AI Harness Platform (Release 1) - PostgreSQL Schema v1
-- Idempotent migration script: safe to execute multiple times without error.
-- Enforces transactional audit immutability & anti-spoofing, maker-checker review
-- separation, explicit allowlist action state-machine transitions, monotonic quota
-- reservations, and strict database-level role separation (harness_api vs harness_worker).

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS actions (
    action_id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    run_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    ticket_revision TEXT NOT NULL,
    encrypted_note TEXT NOT NULL,
    effect_fingerprint TEXT NOT NULL,
    actor_sub TEXT NOT NULL,
    reviewer_sub TEXT,
    policy_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'pending',
            'rejected',
            'expired',
            'queued',
            'sending',
            'done',
            'blocked',
            'unknown'
        )
    ),
    receipt_id TEXT,
    reason TEXT,
    claimed_by TEXT,
    claimed_at TIMESTAMPTZ,
    reviewed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT actions_maker_checker_chk CHECK (
        reviewer_sub IS NULL OR reviewer_sub <> actor_sub
    ),
    UNIQUE (tenant, idempotency_key)
);

-- Ensure maker-checker constraint exists even if actions table predated this check
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'actions_maker_checker_chk'
          AND conrelid = 'actions'::regclass
    ) THEN
        ALTER TABLE actions
            ADD CONSTRAINT actions_maker_checker_chk
            CHECK (reviewer_sub IS NULL OR reviewer_sub <> actor_sub);
    END IF;
END
$$;

-- Partial indexes for worker dispatch, lease recovery, and unknown-receipt reconciliation
CREATE INDEX IF NOT EXISTS idx_actions_queued
    ON actions (created_at, action_id)
    WHERE status = 'queued';

CREATE INDEX IF NOT EXISTS idx_actions_sending
    ON actions (claimed_at, action_id)
    WHERE status = 'sending';

CREATE INDEX IF NOT EXISTS idx_actions_unknown
    ON actions (updated_at, action_id)
    WHERE status = 'unknown';

CREATE INDEX IF NOT EXISTS idx_actions_pending_expires
    ON actions (expires_at, action_id)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_actions_tenant_created
    ON actions (tenant, created_at DESC);

CREATE TABLE IF NOT EXISTS daily_reservations (
    tenant TEXT NOT NULL,
    quota_date DATE NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('inference', 'write')),
    used_count INTEGER NOT NULL DEFAULT 0 CHECK (used_count >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant, quota_date, kind)
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id BIGSERIAL PRIMARY KEY,
    event_uuid TEXT NOT NULL UNIQUE,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    tenant TEXT NOT NULL,
    actor_role TEXT NOT NULL CHECK (actor_role IN ('api', 'worker', 'migration')),
    event_type TEXT NOT NULL,
    run_id TEXT,
    action_id TEXT,
    subject TEXT,
    policy_version TEXT,
    effect_fingerprint TEXT,
    outcome TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_occurred
    ON audit_events (tenant, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_action_id
    ON audit_events (action_id)
    WHERE action_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_run_id
    ON audit_events (run_id)
    WHERE run_id IS NOT NULL;

-- Unconditional append-only protection on audit_events
CREATE OR REPLACE FUNCTION harness_prevent_audit_events_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only; % operations are prohibited', TG_OP
        USING ERRCODE = '55000';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_events_immutable ON audit_events;
CREATE TRIGGER trg_audit_events_immutable
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION harness_prevent_audit_events_mutation();

DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON audit_events;
CREATE TRIGGER trg_audit_events_no_truncate
    BEFORE TRUNCATE ON audit_events
    FOR EACH STATEMENT
    EXECUTE FUNCTION harness_prevent_audit_events_mutation();

-- Anti-spoofing role provenance check on audit_events inserts
CREATE OR REPLACE FUNCTION harness_enforce_audit_events_insert_guardrails()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF current_user = 'harness_api' AND NEW.actor_role <> 'api' THEN
        RAISE EXCEPTION 'harness_api must record actor_role = api on audit_events (got %)',
            NEW.actor_role
            USING ERRCODE = '42501';
    END IF;

    IF current_user = 'harness_worker' AND NEW.actor_role <> 'worker' THEN
        RAISE EXCEPTION 'harness_worker must record actor_role = worker on audit_events (got %)',
            NEW.actor_role
            USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_events_insert_guardrails ON audit_events;
CREATE TRIGGER trg_audit_events_insert_guardrails
    BEFORE INSERT ON audit_events
    FOR EACH ROW
    EXECUTE FUNCTION harness_enforce_audit_events_insert_guardrails();

-- Role separation and monotonic counter protection on daily_reservations
CREATE OR REPLACE FUNCTION harness_enforce_daily_reservations_guardrails()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user IN ('harness_api', 'harness_worker') THEN
            RAISE EXCEPTION 'role % is not permitted to delete from daily_reservations', current_user
                USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;

    IF current_user = 'harness_api' THEN
        IF NEW.kind <> 'inference' OR (TG_OP = 'UPDATE' AND OLD.kind <> 'inference') THEN
            RAISE EXCEPTION 'harness_api may only write inference reservations (got %)', NEW.kind
                USING ERRCODE = '42501';
        END IF;
    ELSIF current_user = 'harness_worker' THEN
        IF NEW.kind <> 'write' OR (TG_OP = 'UPDATE' AND OLD.kind <> 'write') THEN
            RAISE EXCEPTION 'harness_worker may only write write-action reservations (got %)', NEW.kind
                USING ERRCODE = '42501';
        END IF;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.tenant IS DISTINCT FROM OLD.tenant
           OR NEW.quota_date IS DISTINCT FROM OLD.quota_date
           OR NEW.kind IS DISTINCT FROM OLD.kind THEN
            RAISE EXCEPTION 'daily_reservations primary key columns are immutable'
                USING ERRCODE = '23514';
        END IF;

        IF NEW.used_count < OLD.used_count THEN
            RAISE EXCEPTION 'daily_reservations.used_count is monotonic and cannot decrease (% -> %)',
                OLD.used_count, NEW.used_count
                USING ERRCODE = '23514';
        END IF;

        IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
            NEW.updated_at := now();
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_daily_reservations_guardrails ON daily_reservations;
CREATE TRIGGER trg_daily_reservations_guardrails
    BEFORE INSERT OR UPDATE OR DELETE ON daily_reservations
    FOR EACH ROW
    EXECUTE FUNCTION harness_enforce_daily_reservations_guardrails();

-- Explicit allowlist action state-transition matrix, column immutability, and role separation
CREATE OR REPLACE FUNCTION harness_enforce_actions_guardrails()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user IN ('harness_api', 'harness_worker') THEN
            RAISE EXCEPTION 'role % is not permitted to delete from actions', current_user
                USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF current_user = 'harness_worker' THEN
            RAISE EXCEPTION 'harness_worker is not permitted to insert into actions'
                USING ERRCODE = '42501';
        END IF;

        IF current_user = 'harness_api' THEN
            IF NEW.status <> 'pending' THEN
                RAISE EXCEPTION 'harness_api may only insert actions with status = pending (got %)',
                    NEW.status
                    USING ERRCODE = '42501';
            END IF;

            IF NEW.reviewer_sub IS NOT NULL
               OR NEW.reviewed_at IS NOT NULL
               OR NEW.receipt_id IS NOT NULL
               OR NEW.claimed_by IS NOT NULL
               OR NEW.claimed_at IS NOT NULL THEN
                RAISE EXCEPTION 'harness_api must leave review and worker dispatch fields NULL on insert'
                    USING ERRCODE = '42501';
            END IF;
        END IF;

        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Allow migration/owner role to perform online key rotation or retention crypto-shredding
        -- strictly on encrypted_note (and updated_at) without disabling triggers or taking table locks.
        IF current_user NOT IN ('harness_api', 'harness_worker')
           AND NEW.encrypted_note IS DISTINCT FROM OLD.encrypted_note
           AND NEW.action_id IS NOT DISTINCT FROM OLD.action_id
           AND NEW.tenant IS NOT DISTINCT FROM OLD.tenant
           AND NEW.idempotency_key IS NOT DISTINCT FROM OLD.idempotency_key
           AND NEW.run_id IS NOT DISTINCT FROM OLD.run_id
           AND NEW.action_type IS NOT DISTINCT FROM OLD.action_type
           AND NEW.target_id IS NOT DISTINCT FROM OLD.target_id
           AND NEW.ticket_revision IS NOT DISTINCT FROM OLD.ticket_revision
           AND NEW.effect_fingerprint IS NOT DISTINCT FROM OLD.effect_fingerprint
           AND NEW.actor_sub IS NOT DISTINCT FROM OLD.actor_sub
           AND NEW.reviewer_sub IS NOT DISTINCT FROM OLD.reviewer_sub
           AND NEW.policy_version IS NOT DISTINCT FROM OLD.policy_version
           AND NEW.status IS NOT DISTINCT FROM OLD.status
           AND NEW.receipt_id IS NOT DISTINCT FROM OLD.receipt_id
           AND NEW.reason IS NOT DISTINCT FROM OLD.reason
           AND NEW.claimed_by IS NOT DISTINCT FROM OLD.claimed_by
           AND NEW.claimed_at IS NOT DISTINCT FROM OLD.claimed_at
           AND NEW.reviewed_at IS NOT DISTINCT FROM OLD.reviewed_at
           AND NEW.expires_at IS NOT DISTINCT FROM OLD.expires_at
           AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
            IF OLD.status IN ('done', 'rejected', 'expired', 'blocked') THEN
                IF NEW.encrypted_note LIKE 'shredded:v1:%' THEN
                    RETURN NEW;
                END IF;
            ELSIF NEW.encrypted_note LIKE 'v1:%' THEN
                IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
                    NEW.updated_at := now();
                END IF;
                RETURN NEW;
            END IF;
        END IF;

        -- Unconditional freeze on all terminal rows (no column edits of any kind)
        IF OLD.status IN ('done', 'rejected', 'expired', 'blocked') THEN
            RAISE EXCEPTION 'action % is in terminal status % and is completely immutable',
                OLD.action_id, OLD.status
                USING ERRCODE = '23514';
        END IF;

        -- Freeze immutable proposal & cryptographic commitment columns across all updates
        IF NEW.action_id IS DISTINCT FROM OLD.action_id
           OR NEW.tenant IS DISTINCT FROM OLD.tenant
           OR NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key
           OR NEW.run_id IS DISTINCT FROM OLD.run_id
           OR NEW.action_type IS DISTINCT FROM OLD.action_type
           OR NEW.target_id IS DISTINCT FROM OLD.target_id
           OR NEW.ticket_revision IS DISTINCT FROM OLD.ticket_revision
           OR NEW.encrypted_note IS DISTINCT FROM OLD.encrypted_note
           OR NEW.effect_fingerprint IS DISTINCT FROM OLD.effect_fingerprint
           OR NEW.actor_sub IS DISTINCT FROM OLD.actor_sub
           OR NEW.policy_version IS DISTINCT FROM OLD.policy_version
           OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'immutable proposal columns cannot be modified on action %',
                OLD.action_id
                USING ERRCODE = '23514';
        END IF;

        -- Ambiguous unknown outcome may ONLY transition forward to done with a non-null receipt_id
        IF OLD.status = 'unknown' THEN
            IF NEW.status <> 'done' THEN
                RAISE EXCEPTION 'action % in unknown status may only transition to done (got %)',
                    OLD.action_id, NEW.status
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.receipt_id IS NULL THEN
                RAISE EXCEPTION 'transition unknown -> done on action % requires receipt_id',
                    OLD.action_id
                    USING ERRCODE = '23514';
            END IF;
        END IF;

        -- Global explicit allowlist state-transition matrix and required field invariants
        IF OLD.status = 'pending' AND NEW.status = 'queued' THEN
            IF NEW.reviewer_sub IS NULL OR NEW.reviewed_at IS NULL THEN
                RAISE EXCEPTION 'transition pending -> queued requires reviewer_sub and reviewed_at'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.reviewer_sub = OLD.actor_sub THEN
                RAISE EXCEPTION 'maker-checker violation: reviewer_sub cannot equal actor_sub'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'pending' AND NEW.status = 'rejected' THEN
            IF NEW.reviewer_sub IS NULL OR NEW.reviewed_at IS NULL THEN
                RAISE EXCEPTION 'transition pending -> rejected requires reviewer_sub and reviewed_at'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.reviewer_sub = OLD.actor_sub THEN
                RAISE EXCEPTION 'maker-checker violation: reviewer_sub cannot equal actor_sub'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'pending' AND NEW.status = 'expired' THEN
            NULL;
        ELSIF OLD.status = 'queued' AND NEW.status = 'sending' THEN
            IF NEW.claimed_by IS NULL OR NEW.claimed_at IS NULL THEN
                RAISE EXCEPTION 'transition queued -> sending requires claimed_by and claimed_at'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'queued' AND NEW.status IN ('blocked', 'expired') THEN
            NULL;
        ELSIF OLD.status = 'sending' AND NEW.status = 'done' THEN
            IF NEW.receipt_id IS NULL THEN
                RAISE EXCEPTION 'transition sending -> done requires receipt_id'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'sending' AND NEW.status IN ('blocked', 'unknown') THEN
            NULL;
        ELSIF OLD.status = 'unknown' AND NEW.status = 'done' THEN
            NULL; -- receipt_id IS NOT NULL verified above
        ELSE
            RAISE EXCEPTION 'prohibited action status transition % -> % on action %',
                OLD.status, NEW.status, OLD.action_id
                USING ERRCODE = '23514';
        END IF;

        -- Strict role-specific transition & column allowlist for harness_api
        IF current_user = 'harness_api' THEN
            IF NEW.receipt_id IS DISTINCT FROM OLD.receipt_id
               OR NEW.claimed_by IS DISTINCT FROM OLD.claimed_by
               OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at THEN
                RAISE EXCEPTION 'harness_api cannot set or modify receipt_id, claimed_by, or claimed_at'
                    USING ERRCODE = '42501';
            END IF;

            IF NOT (
                OLD.status = 'pending'
                AND NEW.status IN ('queued', 'rejected', 'expired')
            ) THEN
                RAISE EXCEPTION 'harness_api is not permitted to perform transition % -> %',
                    OLD.status, NEW.status
                    USING ERRCODE = '42501';
            END IF;
        END IF;

        -- Strict role-specific transition & column allowlist for harness_worker
        IF current_user = 'harness_worker' THEN
            IF NEW.reviewer_sub IS DISTINCT FROM OLD.reviewer_sub
               OR NEW.reviewed_at IS DISTINCT FROM OLD.reviewed_at THEN
                RAISE EXCEPTION 'harness_worker cannot modify reviewer_sub or reviewed_at'
                    USING ERRCODE = '42501';
            END IF;

            IF NOT (
                (OLD.status = 'queued' AND NEW.status IN ('sending', 'blocked', 'expired'))
                OR (OLD.status = 'pending' AND NEW.status = 'expired')
                OR (OLD.status = 'sending' AND NEW.status IN ('done', 'blocked', 'unknown'))
                OR (OLD.status = 'unknown' AND NEW.status = 'done')
            ) THEN
                RAISE EXCEPTION 'harness_worker is not permitted to perform transition % -> %',
                    OLD.status, NEW.status
                    USING ERRCODE = '42501';
            END IF;
        END IF;

        IF NEW.updated_at IS NOT DISTINCT FROM OLD.updated_at THEN
            NEW.updated_at := now();
        END IF;

        RETURN NEW;
    END IF;

    RETURN NULL;
END;
$$;

DROP TRIGGER IF EXISTS trg_actions_guardrails ON actions;
CREATE TRIGGER trg_actions_guardrails
    BEFORE INSERT OR UPDATE OR DELETE ON actions
    FOR EACH ROW
    EXECUTE FUNCTION harness_enforce_actions_guardrails();

-- Revoke implicit PUBLIC privileges and grant least-privilege access to runtime roles
DO $$
BEGIN
    REVOKE ALL ON TABLE schema_migrations, actions, daily_reservations, audit_events FROM PUBLIC;
    REVOKE ALL ON SEQUENCE audit_events_event_id_seq FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_api') THEN
        REVOKE ALL ON TABLE schema_migrations, actions, daily_reservations, audit_events FROM harness_api;
        REVOKE ALL ON SEQUENCE audit_events_event_id_seq FROM harness_api;

        GRANT SELECT ON TABLE schema_migrations TO harness_api;
        GRANT SELECT, INSERT, UPDATE ON TABLE actions TO harness_api;
        GRANT SELECT, INSERT, UPDATE ON TABLE daily_reservations TO harness_api;
        GRANT SELECT, INSERT ON TABLE audit_events TO harness_api;
        GRANT USAGE, SELECT ON SEQUENCE audit_events_event_id_seq TO harness_api;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_worker') THEN
        REVOKE ALL ON TABLE schema_migrations, actions, daily_reservations, audit_events FROM harness_worker;
        REVOKE ALL ON SEQUENCE audit_events_event_id_seq FROM harness_worker;

        GRANT SELECT ON TABLE schema_migrations TO harness_worker;
        GRANT SELECT, UPDATE ON TABLE actions TO harness_worker;
        GRANT SELECT, INSERT, UPDATE ON TABLE daily_reservations TO harness_worker;
        GRANT SELECT, INSERT ON TABLE audit_events TO harness_worker;
        GRANT USAGE, SELECT ON SEQUENCE audit_events_event_id_seq TO harness_worker;
    END IF;
END
$$;

INSERT INTO schema_migrations (version)
VALUES ('v1')
ON CONFLICT (version) DO NOTHING;
