"""
db_setup.py
===========
One-file database bootstrap for the log-analysis / threat-detection platform.

    python db_setup.py                  # explicit setup / migration
    # or from any worker:
    from db_setup import ensure_database_ready
    conn = ensure_database_ready(DB_DSN)

Behavior (idempotent, never deletes data):
  1. Creates the target database if missing.
  2. Creates extensions (pgcrypto; pgvector only if installed on the server).
  3. Creates tables: events, incidents, alerts, detection_state, attack_knowledge.
  4. MIGRATES tables created by older versions of this file (adds the columns the
     detection engine needs, backfills them, converts analysis_raw to TEXT).
  5. Creates indexes.

Dependencies:  pip install "psycopg[binary]"
Environment:   DATABASE_URL  e.g. postgresql://postgres:postgres@localhost:5432/logs
"""

from __future__ import annotations

import logging
import os
from urllib.parse import urlsplit, urlunsplit

import psycopg

log = logging.getLogger("db_setup")

DEFAULT_DSN = "postgresql://postgres:postgres@localhost:5432/logs"

EXTENSIONS = [
    "CREATE EXTENSION IF NOT EXISTS pgcrypto",        # gen_random_uuid()
    "CREATE EXTENSION IF NOT EXISTS vector",          # RAG (skipped if not installed)
]

# Order matters: incidents before alerts (alerts.incident_id references it).
TABLES: list[tuple[str, str]] = [
    ("events", """
        CREATE TABLE IF NOT EXISTS events (
            id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            source        TEXT NOT NULL,
            timestamp     TIMESTAMPTZ NOT NULL,
            event_action  TEXT,
            event_outcome TEXT,
            user_name     TEXT,
            source_ip     INET,
            instance_id   TEXT,
            raw           JSONB NOT NULL,
            s3_key        TEXT NOT NULL DEFAULT '',
            ingest_hash   TEXT NOT NULL UNIQUE,
            seq           BIGSERIAL,                       -- detection engine watermark
            ingested_at   TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """),
    ("incidents", """
        CREATE TABLE IF NOT EXISTS incidents (
            id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            title              TEXT,
            status             TEXT NOT NULL DEFAULT 'open'
                               CHECK (status IN ('open','investigating','contained','closed','false_positive')),
            severity           TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
            attack_tactics     TEXT[] NOT NULL DEFAULT '{}',   -- ordered kill-chain stages (slugs)
            techniques         TEXT[] NOT NULL DEFAULT '{}',
            entity             JSONB NOT NULL DEFAULT '{}',    -- {"users":[],"ips":[],"instances":[]}
            first_seen         TIMESTAMPTZ,
            last_seen          TIMESTAMPTZ,
            alert_count        INT NOT NULL DEFAULT 0,
            signature          TEXT,                           -- changes when alert membership/severity changes
            analyzed_signature TEXT,                           -- RAG worker sets this after analysis
            analysis_status    TEXT NOT NULL DEFAULT 'pending'
                               CHECK (analysis_status IN ('pending','running','done','failed')),
            analysis_started_at TIMESTAMPTZ,
            analysis_attempts  INT NOT NULL DEFAULT 0,
            analysis_next_attempt_at TIMESTAMPTZ,
            analysis_error     TEXT,
            analysis           JSONB,                          -- validated LLM output
            analysis_raw       TEXT,                           -- raw LLM response (debugging)
            analyst_feedback   TEXT,
            created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """),
    ("alerts", """
        CREATE TABLE IF NOT EXISTS alerts (
            id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
            dedup_key      TEXT NOT NULL,                      -- rule | entity hash | time bucket
            rule_id        TEXT NOT NULL,
            rule_name      TEXT NOT NULL,
            description    TEXT,
            technique_id   TEXT,
            technique_name TEXT,
            tactic         TEXT,
            severity       TEXT NOT NULL CHECK (severity IN ('low','medium','high','critical')),
            confidence     NUMERIC(3,2),
            event_ids      UUID[] NOT NULL DEFAULT '{}',
            hit_count      INT NOT NULL DEFAULT 1,
            entity         JSONB NOT NULL DEFAULT '{}',
            details        JSONB NOT NULL DEFAULT '{}',
            first_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
            last_seen      TIMESTAMPTZ NOT NULL DEFAULT now(),
            fired_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
            updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
            incident_id    UUID REFERENCES incidents(id) ON DELETE SET NULL
        )
    """),
    ("detection_state", """
        CREATE TABLE IF NOT EXISTS detection_state (
            name       TEXT PRIMARY KEY,
            value      BIGINT NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """),
    ("attack_knowledge", """
        CREATE TABLE IF NOT EXISTS attack_knowledge (
        id              BIGSERIAL PRIMARY KEY,
        chunk_key       TEXT NOT NULL UNIQUE,
        source_name     TEXT NOT NULL,
        source_version  TEXT NOT NULL,
        source_url      TEXT NOT NULL,
        technique_id    TEXT,
        tactic          TEXT,
        name            TEXT NOT NULL,
        chunk_index     INT NOT NULL,
        content         TEXT NOT NULL,
        embedding_model TEXT NOT NULL,
        embedding       vector(1024)
        )
    """),
]

# Upgrades tables made by the OLD version of this file. Every statement is a no-op
# on a fresh database, so they are always safe to run.
MIGRATIONS = [
    # events
    "ALTER TABLE events ADD COLUMN IF NOT EXISTS seq BIGSERIAL",
    "ALTER TABLE events ADD COLUMN IF NOT EXISTS ingested_at TIMESTAMPTZ NOT NULL DEFAULT now()",
    # incidents
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS alert_count INT NOT NULL DEFAULT 0",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS signature TEXT",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analyzed_signature TEXT",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analysis_status TEXT NOT NULL DEFAULT 'pending' "
    "CHECK (analysis_status IN ('pending','running','done','failed'))",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analysis_started_at TIMESTAMPTZ",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analysis_attempts INT NOT NULL DEFAULT 0",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analysis_next_attempt_at TIMESTAMPTZ",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS analysis_error TEXT",
    "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now()",
    """DO $$ BEGIN
         IF EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_name = 'incidents' AND column_name = 'analysis_raw' AND data_type = 'jsonb') THEN
           ALTER TABLE incidents ALTER COLUMN analysis_raw TYPE TEXT USING analysis_raw::text;
         END IF;
       END $$""",
    # alerts
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS dedup_key TEXT",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS description TEXT",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS tactic TEXT",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS hit_count INT NOT NULL DEFAULT 1",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS details JSONB NOT NULL DEFAULT '{}'",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS first_seen TIMESTAMPTZ",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS last_seen TIMESTAMPTZ",
    "ALTER TABLE alerts ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now()",
    # backfill rows created by the old schema, then tighten constraints
    "UPDATE alerts SET dedup_key = id::text WHERE dedup_key IS NULL",
    "UPDATE alerts SET first_seen = fired_at WHERE first_seen IS NULL",
    "UPDATE alerts SET last_seen = fired_at WHERE last_seen IS NULL",
    "UPDATE alerts SET entity = '{}'::jsonb WHERE entity IS NULL",
    "UPDATE alerts SET severity = 'low' WHERE severity IS NULL",
    "ALTER TABLE alerts ALTER COLUMN dedup_key SET NOT NULL",
    "ALTER TABLE alerts ALTER COLUMN first_seen SET NOT NULL",
    "ALTER TABLE alerts ALTER COLUMN last_seen SET NOT NULL",
    "ALTER TABLE alerts ALTER COLUMN entity SET DEFAULT '{}'::jsonb",
    "ALTER TABLE alerts ALTER COLUMN entity SET NOT NULL",
    "ALTER TABLE alerts ALTER COLUMN severity SET NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_alerts_dedup_key ON alerts (dedup_key)",
    # foreign key alerts.incident_id -> incidents.id (old schema had none)
    "UPDATE alerts SET incident_id = NULL WHERE incident_id IS NOT NULL "
    "AND incident_id NOT IN (SELECT id FROM incidents)",
    """DO $$ BEGIN
         IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alerts_incident_fk') THEN
           ALTER TABLE alerts ADD CONSTRAINT alerts_incident_fk
             FOREIGN KEY (incident_id) REFERENCES incidents(id) ON DELETE SET NULL;
         END IF;
       END $$""",
]

RAG_MIGRATIONS = [
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS chunk_key TEXT",
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS source_name TEXT NOT NULL DEFAULT 'mitre-attack-enterprise'",
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS source_version TEXT NOT NULL DEFAULT 'legacy'",
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS source_url TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS chunk_index INT NOT NULL DEFAULT 0",
    "ALTER TABLE attack_knowledge ADD COLUMN IF NOT EXISTS embedding_model TEXT NOT NULL DEFAULT 'legacy'",
    "UPDATE attack_knowledge SET chunk_key = 'legacy-' || id::text WHERE chunk_key IS NULL",
    "ALTER TABLE attack_knowledge ALTER COLUMN chunk_key SET NOT NULL",
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_attack_knowledge_chunk_key ON attack_knowledge (chunk_key)",
    "CREATE INDEX IF NOT EXISTS idx_attack_knowledge_vec "
    "ON attack_knowledge USING hnsw (embedding vector_cosine_ops)",
]

INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_events_time        ON events (timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_events_action      ON events (event_action)",
    "CREATE INDEX IF NOT EXISTS idx_events_user        ON events (user_name)",
    "CREATE INDEX IF NOT EXISTS idx_events_source      ON events (source)",
    "CREATE INDEX IF NOT EXISTS idx_events_seq         ON events (seq)",
    "CREATE INDEX IF NOT EXISTS idx_events_source_time ON events (source, timestamp)",
    "CREATE INDEX IF NOT EXISTS idx_events_source_ip   ON events (source_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_last_seen   ON alerts (last_seen DESC)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_technique   ON alerts (technique_id)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_incident    ON alerts (incident_id)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_severity    ON alerts (severity)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_rule        ON alerts (rule_id)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_status   ON incidents (status)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_lastseen ON incidents (last_seen DESC)",
    "CREATE INDEX IF NOT EXISTS idx_incidents_updated  ON incidents (updated_at)",
    "CREATE INDEX IF NOT EXISTS idx_attack_knowledge_tech ON attack_knowledge (technique_id)",
]

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _split_dsn(dsn: str) -> tuple[str, str]:
    """Return (dsn-of-maintenance-db, target-dbname)."""
    parts = urlsplit(dsn)
    dbname = (parts.path or "/postgres").lstrip("/") or "postgres"
    maintenance = urlunsplit((parts.scheme, parts.netloc, "/postgres", parts.query, ""))
    return maintenance, dbname

def _db_exists(conn: psycopg.Connection, dbname: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_database WHERE datname = %s", (dbname,))
        return cur.fetchone() is not None

def _vector_available(conn: psycopg.Connection) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM pg_available_extensions WHERE name = 'vector'")
        return cur.fetchone() is not None

# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def ensure_database_ready(dsn: str | None = None) -> psycopg.Connection:
    """Make sure the DB, tables and migrations exist; return a live connection
    (autocommit=False, like before)."""
    dsn = dsn or os.environ.get("DATABASE_URL", DEFAULT_DSN)
    maintenance_dsn, dbname = _split_dsn(dsn)

    with psycopg.connect(maintenance_dsn, autocommit=True) as admin:
        if not _db_exists(admin, dbname):
            log.info("database '%s' not found -> creating", dbname)
            with admin.cursor() as cur:
                cur.execute(f'CREATE DATABASE "{dbname}"')
        else:
            log.info("database '%s' already exists", dbname)

    conn = psycopg.connect(dsn, autocommit=False)
    with conn.cursor() as cur:
        has_vector = _vector_available(conn)
        for stmt in EXTENSIONS:
            if "vector" in stmt and not has_vector:
                log.warning("pgvector is NOT installed on this server; 'attack_knowledge' is skipped. "
                            "Install it before the RAG step (docker image pgvector/pgvector:pg16, "
                            "or apt install postgresql-16-pgvector).")
                continue
            cur.execute(stmt)

        for name, ddl in TABLES:
            if name == "attack_knowledge" and not has_vector:
                continue
            cur.execute(ddl)
            log.info("table ready: %s", name)

        for stmt in MIGRATIONS:                      # upgrade tables from older versions
            cur.execute(stmt)
        log.info("migrations applied (%d statements, all idempotent)", len(MIGRATIONS))

        if has_vector:
            for stmt in RAG_MIGRATIONS:
                cur.execute(stmt)

        for stmt in INDEXES:
            if "attack_knowledge" in stmt and not has_vector:
                continue
            cur.execute(stmt)

    conn.commit()
    log.info("database ready: %s", dbname)
    return conn

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    c = ensure_database_ready()
    c.close()
    print("Done. Database and tables are ready.")