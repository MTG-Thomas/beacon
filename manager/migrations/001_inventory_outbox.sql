-- Slice 4: one inventory slice in Postgres — nodes + durable outbox.
-- Postgres 17. Idempotent: safe to apply more than once (IF NOT EXISTS).
-- Single logical store; replaces the five legacy durability stories
-- (mongo / postgres-x2 / redis / rabbit / EJDB+XML — see BACKUP_RUNBOOK.md).

CREATE TABLE IF NOT EXISTS nodes (
    instance     TEXT NOT NULL,
    org          TEXT NOT NULL,
    node_id      TEXT NOT NULL,
    reachability TEXT NOT NULL,
    health       TEXT NOT NULL,
    labels       JSONB NOT NULL DEFAULT '{}',
    last_seen    TIMESTAMPTZ NOT NULL,
    version      BIGINT NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (instance, org, node_id)
);

CREATE SEQUENCE IF NOT EXISTS outbox_seq;

CREATE TABLE IF NOT EXISTS outbox (
    seq          BIGINT PRIMARY KEY,
    event_id     TEXT NOT NULL UNIQUE,
    ordering_key TEXT NOT NULL,
    kind         TEXT NOT NULL,
    payload      JSONB NOT NULL,
    state        TEXT NOT NULL DEFAULT 'pending'
                 CHECK (state IN ('pending', 'done', 'dead')),
    attempts     INT NOT NULL DEFAULT 0,
    last_error   TEXT NOT NULL DEFAULT '',
    next_due     TIMESTAMPTZ NOT NULL DEFAULT now(),
    claimed_at   TIMESTAMPTZ,
    claimed_by   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Claim path: due pending rows in seq order. Partial index keeps the
-- working set small; SKIP LOCKED (in pgstore) lets consumers race safely.
CREATE INDEX IF NOT EXISTS outbox_claim_idx
    ON outbox (state, next_due, seq)
    WHERE state = 'pending';

-- Per-key inspection / retention scans.
CREATE INDEX IF NOT EXISTS outbox_ordering_idx
    ON outbox (ordering_key, seq);

-- Idempotency ledger: (consumer, event_id) applied exactly once.
-- Consumers sharing an id are competing consumers; different ids are
-- independent subscriptions (each receives every event).
CREATE TABLE IF NOT EXISTS applied_events (
    consumer   TEXT NOT NULL,
    event_id   TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (consumer, event_id)
);

-- Wake-up for dispatchers: payload is the inserted seq. Polling remains
-- the correctness path (notifications are best-effort); LISTEN only
-- shortens idle latency.
CREATE OR REPLACE FUNCTION outbox_notify() RETURNS trigger
    LANGUAGE plpgsql AS
$$BEGIN
    PERFORM pg_notify('outbox', NEW.seq::text);
    RETURN NEW;
END;$$;

DROP TRIGGER IF EXISTS outbox_insert_notify ON outbox;
CREATE TRIGGER outbox_insert_notify
    AFTER INSERT ON outbox
    FOR EACH ROW EXECUTE FUNCTION outbox_notify();
