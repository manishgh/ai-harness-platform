-- AI Harness Platform (Release 2) - PostgreSQL Additive Schema v2
-- Idempotent migration script layered on top of schema/v1.sql.
-- Adds:
--   1. audit_events.commit_xid (xid8) for out-of-order BIGSERIAL safe WORM export
--   2. actions.dispatch_expires_at (3rd clock: 30m dispatch window from approval)
--   3. actions.approval_key_id & actions.approval_signature (Ed25519/KMS signed custody)
--   4. actions.reconcile_attempts & actions.next_reconcile_at (10s/30s/120s/300s -> manual)
--   5. actions.manual_resolver_1, manual_resolver_2, manual_resolution_note (dual-control)
--   6. runtime_controls singleton table (intake_enabled, dispatch_enabled kill-switches)
--   7. pg_notify('harness_actions_queued', ...) trigger for LISTEN/NOTIFY worker wakeup
--   8. Dedicated read-only harness_metrics role grants

ALTER TABLE actions ADD COLUMN IF NOT EXISTS dispatch_expires_at TIMESTAMPTZ;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS approval_key_id TEXT;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS approval_signature TEXT;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS reconcile_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS next_reconcile_at TIMESTAMPTZ;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS manual_resolver_1 TEXT;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS manual_resolver_2 TEXT;
ALTER TABLE actions ADD COLUMN IF NOT EXISTS manual_resolution_note TEXT;

-- Replace v1 status CHECK constraint with v2 status allowlist (idempotent)
DO $$
DECLARE
    c_name TEXT;
BEGIN
    FOR c_name IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'actions'::regclass
          AND contype = 'c'
          AND conname <> 'actions_maker_checker_chk'
          AND conname <> 'actions_status_v2_chk'
          AND pg_get_constraintdef(oid) LIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE actions DROP CONSTRAINT IF EXISTS %I', c_name);
    END LOOP;

    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conrelid = 'actions'::regclass
          AND conname = 'actions_status_v2_chk'
    ) THEN
        ALTER TABLE actions
            ADD CONSTRAINT actions_status_v2_chk CHECK (
                status IN (
                    'pending',
                    'rejected',
                    'expired',
                    'queued',
                    'sending',
                    'done',
                    'blocked',
                    'unknown',
                    'manual',
                    'resolved_not_applied'
                )
            );
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_actions_unknown_reconcile
    ON actions (next_reconcile_at, action_id)
    WHERE status = 'unknown';

CREATE INDEX IF NOT EXISTS idx_actions_manual
    ON actions (updated_at, action_id)
    WHERE status = 'manual';

CREATE INDEX IF NOT EXISTS idx_actions_tenant_status_created
    ON actions (tenant, status, created_at DESC, action_id DESC);

-- Capture 64-bit xid8 per audit insert for wraparound-safe pg_snapshot_xmin WORM export
ALTER TABLE audit_events
    ADD COLUMN IF NOT EXISTS commit_xid xid8 NOT NULL DEFAULT '0'::xid8;
ALTER TABLE audit_events
    ALTER COLUMN commit_xid SET DEFAULT pg_current_xact_id();

-- Singleton operational kill-switch / pause controls
CREATE TABLE IF NOT EXISTS runtime_controls (
    scope TEXT PRIMARY KEY CHECK (scope = 'global'),
    intake_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    dispatch_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    reason TEXT,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO runtime_controls (scope, intake_enabled, dispatch_enabled, updated_by)
VALUES ('global', TRUE, TRUE, 'migration')
ON CONFLICT (scope) DO NOTHING;

-- Upgrade actions state-machine, immutability, dual-control, and role-separation guardrails
CREATE OR REPLACE FUNCTION harness_enforce_actions_guardrails()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF current_user IN ('harness_api', 'harness_worker', 'harness_metrics') THEN
            RAISE EXCEPTION 'role % is not permitted to delete from actions', current_user
                USING ERRCODE = '42501';
        END IF;
        RETURN OLD;
    END IF;

    IF TG_OP = 'INSERT' THEN
        IF current_user IN ('harness_worker', 'harness_metrics') THEN
            RAISE EXCEPTION 'role % is not permitted to insert into actions', current_user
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
               OR NEW.dispatch_expires_at IS NOT NULL
               OR NEW.approval_key_id IS NOT NULL
               OR NEW.approval_signature IS NOT NULL
               OR NEW.receipt_id IS NOT NULL
               OR NEW.claimed_by IS NOT NULL
               OR NEW.claimed_at IS NOT NULL
               OR NEW.manual_resolver_1 IS NOT NULL
               OR NEW.manual_resolver_2 IS NOT NULL THEN
                RAISE EXCEPTION 'harness_api must leave review, dispatch, and resolution fields NULL on insert'
                    USING ERRCODE = '42501';
            END IF;
        END IF;

        RETURN NEW;
    END IF;

    IF TG_OP = 'UPDATE' THEN
        -- Allow migration/owner role to perform online key rotation or retention crypto-shredding
        -- strictly on encrypted_note (and updated_at) without disabling triggers or taking table locks.
        IF current_user NOT IN ('harness_api', 'harness_worker', 'harness_metrics')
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
           AND NEW.dispatch_expires_at IS NOT DISTINCT FROM OLD.dispatch_expires_at
           AND NEW.approval_key_id IS NOT DISTINCT FROM OLD.approval_key_id
           AND NEW.approval_signature IS NOT DISTINCT FROM OLD.approval_signature
           AND NEW.reconcile_attempts IS NOT DISTINCT FROM OLD.reconcile_attempts
           AND NEW.next_reconcile_at IS NOT DISTINCT FROM OLD.next_reconcile_at
           AND NEW.manual_resolver_1 IS NOT DISTINCT FROM OLD.manual_resolver_1
           AND NEW.manual_resolver_2 IS NOT DISTINCT FROM OLD.manual_resolver_2
           AND NEW.manual_resolution_note IS NOT DISTINCT FROM OLD.manual_resolution_note
           AND NEW.created_at IS NOT DISTINCT FROM OLD.created_at THEN
            IF OLD.status IN ('done', 'rejected', 'expired', 'blocked', 'resolved_not_applied') THEN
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

        -- Unconditional freeze on all terminal rows
        IF OLD.status IN ('done', 'rejected', 'expired', 'blocked', 'resolved_not_applied') THEN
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

        -- Freeze signed approval metadata once populated
        IF (OLD.approval_signature IS NOT NULL AND NEW.approval_signature IS DISTINCT FROM OLD.approval_signature)
           OR (OLD.approval_key_id IS NOT NULL AND NEW.approval_key_id IS DISTINCT FROM OLD.approval_key_id)
           OR (OLD.dispatch_expires_at IS NOT NULL AND NEW.dispatch_expires_at IS DISTINCT FROM OLD.dispatch_expires_at)
           OR (OLD.manual_resolver_1 IS NOT NULL AND NEW.manual_resolver_1 IS DISTINCT FROM OLD.manual_resolver_1) THEN
            RAISE EXCEPTION 'immutable approval or resolution fields cannot be altered on action %',
                OLD.action_id
                USING ERRCODE = '23514';
        END IF;

        -- Global explicit allowlist state-transition matrix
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
        ELSIF OLD.status = 'unknown' AND NEW.status = 'unknown' THEN
            IF NEW.reconcile_attempts <= OLD.reconcile_attempts THEN
                RAISE EXCEPTION 'unknown reconciliation backoff must strictly increment reconcile_attempts'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'unknown' AND NEW.status = 'done' THEN
            IF NEW.receipt_id IS NULL THEN
                RAISE EXCEPTION 'transition unknown -> done requires receipt_id'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'unknown' AND NEW.status = 'manual' THEN
            NULL;
        ELSIF OLD.status = 'manual' AND NEW.status = 'manual' THEN
            -- First dual-control operator endorsement
            IF OLD.manual_resolver_1 IS NOT NULL OR NEW.manual_resolver_1 IS NULL THEN
                RAISE EXCEPTION 'manual endorsement requires setting manual_resolver_1 once'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.manual_resolver_1 = OLD.actor_sub THEN
                RAISE EXCEPTION 'manual resolver cannot equal proposing actor'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'manual' AND NEW.status = 'done' THEN
            IF NEW.manual_resolver_1 IS NULL OR NEW.manual_resolver_2 IS NULL THEN
                RAISE EXCEPTION 'manual -> done requires dual-control resolvers'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.manual_resolver_1 = NEW.manual_resolver_2 OR NEW.manual_resolver_2 = OLD.actor_sub THEN
                RAISE EXCEPTION 'dual-control violation on manual -> done'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.receipt_id IS NULL THEN
                RAISE EXCEPTION 'manual -> done requires verified receipt_id'
                    USING ERRCODE = '23514';
            END IF;
        ELSIF OLD.status = 'manual' AND NEW.status = 'resolved_not_applied' THEN
            IF NEW.manual_resolver_1 IS NULL OR NEW.manual_resolver_2 IS NULL THEN
                RAISE EXCEPTION 'manual -> resolved_not_applied requires dual-control resolvers'
                    USING ERRCODE = '23514';
            END IF;
            IF NEW.manual_resolver_1 = NEW.manual_resolver_2 OR NEW.manual_resolver_2 = OLD.actor_sub THEN
                RAISE EXCEPTION 'dual-control violation on manual -> resolved_not_applied'
                    USING ERRCODE = '23514';
            END IF;
        ELSE
            RAISE EXCEPTION 'prohibited action status transition % -> % on action %',
                OLD.status, NEW.status, OLD.action_id
                USING ERRCODE = '23514';
        END IF;

        -- Strict role-specific transition & column allowlist for harness_api
        IF current_user = 'harness_api' THEN
            IF NEW.claimed_by IS DISTINCT FROM OLD.claimed_by
               OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at THEN
                RAISE EXCEPTION 'harness_api cannot modify claimed_by or claimed_at'
                    USING ERRCODE = '42501';
            END IF;

            IF NOT (OLD.status = 'manual' AND NEW.status = 'done')
               AND NEW.receipt_id IS DISTINCT FROM OLD.receipt_id THEN
                RAISE EXCEPTION 'harness_api cannot set or modify receipt_id outside dual-control manual resolution'
                    USING ERRCODE = '42501';
            END IF;

            IF NOT (
                (OLD.status = 'pending' AND NEW.status IN ('queued', 'rejected', 'expired'))
                OR (OLD.status = 'manual' AND NEW.status IN ('manual', 'done', 'resolved_not_applied'))
            ) THEN
                RAISE EXCEPTION 'harness_api is not permitted to perform transition % -> %',
                    OLD.status, NEW.status
                    USING ERRCODE = '42501';
            END IF;
        END IF;

        -- Strict role-specific transition & column allowlist for harness_worker
        IF current_user = 'harness_worker' THEN
            IF NEW.reviewer_sub IS DISTINCT FROM OLD.reviewer_sub
               OR NEW.reviewed_at IS DISTINCT FROM OLD.reviewed_at
               OR NEW.approval_key_id IS DISTINCT FROM OLD.approval_key_id
               OR NEW.approval_signature IS DISTINCT FROM OLD.approval_signature
               OR NEW.dispatch_expires_at IS DISTINCT FROM OLD.dispatch_expires_at
               OR NEW.manual_resolver_1 IS DISTINCT FROM OLD.manual_resolver_1
               OR NEW.manual_resolver_2 IS DISTINCT FROM OLD.manual_resolver_2 THEN
                RAISE EXCEPTION 'harness_worker cannot modify review, approval signature, or manual resolution columns'
                    USING ERRCODE = '42501';
            END IF;

            IF NOT (
                (OLD.status = 'queued' AND NEW.status IN ('sending', 'blocked', 'expired'))
                OR (OLD.status = 'pending' AND NEW.status = 'expired')
                OR (OLD.status = 'sending' AND NEW.status IN ('done', 'blocked', 'unknown'))
                OR (OLD.status = 'unknown' AND NEW.status IN ('unknown', 'done', 'manual'))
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

-- Notify waiting workers immediately when an action becomes queued (polling remains fallback)
CREATE OR REPLACE FUNCTION harness_notify_queued_action()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF NEW.status = 'queued' AND (TG_OP = 'INSERT' OR OLD.status IS DISTINCT FROM 'queued') THEN
        PERFORM pg_notify('harness_actions_queued', NEW.action_id);
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_actions_notify_queued ON actions;
CREATE TRIGGER trg_actions_notify_queued
    AFTER INSERT OR UPDATE ON actions
    FOR EACH ROW
    EXECUTE FUNCTION harness_notify_queued_action();

-- Least-privilege grants for runtime_controls and dedicated read-only harness_metrics role
DO $$
BEGIN
    REVOKE ALL ON TABLE runtime_controls FROM PUBLIC;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_api') THEN
        REVOKE ALL ON TABLE runtime_controls FROM harness_api;
        GRANT SELECT ON TABLE runtime_controls TO harness_api;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_worker') THEN
        REVOKE ALL ON TABLE runtime_controls FROM harness_worker;
        GRANT SELECT ON TABLE runtime_controls TO harness_worker;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'harness_metrics') THEN
        REVOKE ALL ON TABLE schema_migrations, actions, daily_reservations, audit_events, runtime_controls FROM harness_metrics;
        REVOKE ALL ON SEQUENCE audit_events_event_id_seq FROM harness_metrics;
        GRANT SELECT ON TABLE schema_migrations, actions, daily_reservations, runtime_controls TO harness_metrics;
    END IF;
END
$$;

INSERT INTO schema_migrations (version)
VALUES ('v2')
ON CONFLICT (version) DO NOTHING;
