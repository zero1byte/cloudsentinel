-- Detection engine schema. Idempotent: safe to run more than once.
-- Prereq: the `events` table from the normalizer already exists.
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- events: add a monotonic sequence so the engine can process only NEW rows,
-- plus an ingestion timestamp.
ALTER TABLE events ADD COLUMN IF NOT EXISTS seq BIGSERIAL;
ALTER TABLE events ADD COLUMN IF NOT EXISTS ingested_at TIMESTAMPTZ NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS idx_events_seq         ON events (seq);
CREATE INDEX IF NOT EXISTS idx_events_source_time ON events (source, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_source_ip   ON events (source_ip);

-- engine bookkeeping (watermark of the last processed events.seq)
CREATE TABLE IF NOT EXISTS detection_state (
    name       TEXT PRIMARY KEY,
    value      BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- correlated multi-stage attacks
CREATE TABLE IF NOT EXISTS incidents (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title               TEXT,
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open','investigating','contained','closed','false_positive')),
    severity            TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    attack_tactics      TEXT[] NOT NULL DEFAULT '{}',   -- ordered kill-chain stages (slugs)
    techniques          TEXT[] NOT NULL DEFAULT '{}',   -- all technique IDs involved
    entity              JSONB  NOT NULL DEFAULT '{}',   -- {"users":[],"ips":[],"instances":[]}
    first_seen          TIMESTAMPTZ,
    last_seen           TIMESTAMPTZ,
    alert_count         INT NOT NULL DEFAULT 0,
    -- RAG hand-off: the worker analyses an incident when signature <> analyzed_signature
    signature           TEXT,
    analyzed_signature  TEXT,
    analysis_status     TEXT NOT NULL DEFAULT 'pending'
                        CHECK (analysis_status IN ('pending','running','done','failed')),
    analysis_started_at TIMESTAMPTZ,
    analysis_attempts   INT NOT NULL DEFAULT 0,
    analysis_next_attempt_at TIMESTAMPTZ,
    analysis_error      TEXT,
    analysis            JSONB,                           -- validated LLM output
    analysis_raw        TEXT,                            -- raw LLM response (debugging)
    analyst_feedback    TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status    ON incidents (status);
CREATE INDEX IF NOT EXISTS idx_incidents_updated   ON incidents (updated_at);

-- raw detection output
CREATE TABLE IF NOT EXISTS alerts (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    dedup_key      TEXT NOT NULL UNIQUE,                -- rule | entity hash | time bucket
    rule_id        TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    description    TEXT,
    technique_id   TEXT,
    technique_name TEXT,
    tactic         TEXT,
    severity       TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    confidence     NUMERIC(3,2),
    event_ids      UUID[] NOT NULL,                     -- triggering events (capped at 200)
    hit_count      INT NOT NULL DEFAULT 1,              -- how many events/values triggered it
    entity         JSONB NOT NULL DEFAULT '{}',         -- {"user":..,"ip":..,"instance":..}
    details        JSONB NOT NULL DEFAULT '{}',         -- threshold/window info
    first_seen     TIMESTAMPTZ NOT NULL,
    last_seen      TIMESTAMPTZ NOT NULL,
    fired_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    incident_id    UUID REFERENCES incidents(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts (last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_incident  ON alerts (incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity  ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_technique ON alerts (technique_id);
CREATE INDEX IF NOT EXISTS idx_alerts_rule      ON alerts (rule_id);
