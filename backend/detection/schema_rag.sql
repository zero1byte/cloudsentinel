-- RAG knowledge base. Requires pgvector to be available on the PostgreSQL server.
CREATE EXTENSION IF NOT EXISTS vector;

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
);
CREATE INDEX IF NOT EXISTS idx_attack_knowledge_tech ON attack_knowledge (technique_id);
CREATE INDEX IF NOT EXISTS idx_attack_knowledge_vec
    ON attack_knowledge USING hnsw (embedding vector_cosine_ops);
