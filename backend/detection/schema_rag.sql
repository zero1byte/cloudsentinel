-- RAG knowledge base. Run LATER, when you integrate the RAG worker.
-- Requires pgvector installed on the server (e.g. apt install postgresql-16-pgvector).
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS attack_knowledge (
    id           SERIAL PRIMARY KEY,
    technique_id TEXT,                 -- e.g. T1110
    tactic       TEXT,                 -- e.g. credential-access
    name         TEXT,
    content      TEXT,                 -- chunked description / detection / mitigation text
    embedding    vector(1024)          -- dimension must match your embedding model
);
CREATE INDEX IF NOT EXISTS idx_attack_knowledge_tech ON attack_knowledge (technique_id);
CREATE INDEX IF NOT EXISTS idx_attack_knowledge_vec
    ON attack_knowledge USING hnsw (embedding vector_cosine_ops);
