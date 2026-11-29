# Incident RAG

The detection engine remains rule-based. A separate worker enriches correlated
incidents with MITRE ATT&CK knowledge and a validated LLM-written explanation.
It does not change alert decisions or execute recommended actions.

## Prerequisites

- PostgreSQL with the `pgvector` extension available and enabled.
- The project backend dependencies from `detection/requirements-detection.txt`.
- A Groq API key and a currently supported Groq model ID.
- A local copy of the official MITRE ATT&CK Enterprise STIX bundle.

The default local embedding model is `BAAI/bge-large-en-v1.5` (1024 dimensions),
matching `attack_knowledge.embedding`. FastEmbed downloads its model weights on
first use; incident and ATT&CK text embeddings are computed locally. Any
replacement model must also produce 1024-dimensional vectors unless the schema
and all existing knowledge rows are deliberately migrated and re-indexed.

For Ubuntu with PostgreSQL 18, the pgvector package is `postgresql-18-pgvector`.
Install the package for the installed PostgreSQL major version, then ensure the
database role used by `DATABASE_URL` can create the extension. Database setup
skips the RAG table when pgvector is unavailable.

## Configure the model endpoint

Copy `backend/detection/.env.example` to `backend/detection/.env`. The example is
preconfigured for Groq; create a key in the Groq console and set it locally:

```dotenv
RAG_LLM_BASE_URL=https://api.groq.com/openai/v1
RAG_LLM_MODEL=openai/gpt-oss-120b
RAG_LLM_API_KEY=your-new-groq-key
```

Keep the API key only in the ignored local `.env` or process environment. Never
paste credentials into chat or commit them. The API key may be blank only when
the selected endpoint does not require authentication. Do not put credentials
inside the base URL. The client calls Groq's OpenAI-compatible
`/chat/completions` endpoint; use a model that remains enabled for your Groq
account and check Groq's current model catalog before changing it.

The RAG worker sends a bounded, redacted incident context and selected ATT&CK
chunks to this endpoint. Event identifiers, account/user names, IP addresses,
and asset identifiers can still be present; use only a provider approved for
your telemetry.

## Initialize and ingest ATT&CK

With `DATABASE_URL` available in the environment, run the idempotent database
setup after pgvector is installed:

```bash
cd backend
../.venv/bin/python DB/db_setup.py
```

Download `enterprise-attack.json` from the official
[MITRE ATT&CK STIX data repository](https://github.com/mitre-attack/attack-stix-data),
then ingest it:

```bash
cd backend
../.venv/bin/python -m RAG.knowledge_ingest /absolute/path/to/enterprise-attack.json
```

Ingestion replaces the prior MITRE Enterprise corpus atomically and records the
bundle hash, source URL, technique ID, tactic, and chunk metadata. It fails
without deleting the previous corpus if parsing or embedding fails.

## Run the analysis worker

Run this separately from the detection worker, from the `backend/` directory:

```bash
../.venv/bin/python -m detection.rag_worker
```

For one batch:

```bash
../.venv/bin/python -m detection.rag_worker --once
```

The worker claims open incidents, retrieves exact technique matches before
semantic matches, validates the model response and its event citations, and
saves the analysis. Failed requests retry with backoff up to five times. A
failed analysis can be retried from the incident detail in the Threat Detection
page after the endpoint/configuration problem is fixed.

The incident detail endpoint returns the analysis and status. Analysis output
is advisory; review the cited event IDs and source logs before acting.
