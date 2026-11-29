from __future__ import annotations

import json
from typing import Any, Protocol

from .embeddings import DEFAULT_EMBEDDING_MODEL, get_local_embedder


class Embedder(Protocol):
    model_name: str

    def embed_one(self, text: str) -> list[float]: ...


def _vector_text(values: list[float]) -> str:
    return "[" + ",".join(format(value, ".8g") for value in values) + "]"


def incident_search_text(context: dict[str, Any]) -> str:
    incident = context["incident"]
    return json.dumps({
        "title": incident.get("title"),
        "severity": incident.get("severity"),
        "tactics": incident.get("attack_tactics"),
        "techniques": context.get("detected_techniques"),
        "alerts": context.get("alerts"),
        "evidence": context.get("evidence_events"),
    }, ensure_ascii=True, default=str)


def retrieve_knowledge(
    conn,
    query: str,
    technique_ids: list[str],
    top_k: int = 5,
    embedder: Embedder | None = None,
) -> list[dict]:
    if top_k < 1 or top_k > 20:
        raise ValueError("top_k must be between 1 and 20")
    if embedder is None:
        embedder = get_local_embedder(DEFAULT_EMBEDDING_MODEL)

    exact_rows = []
    if technique_ids:
        exact_rows = conn.execute("""
            SELECT chunk_key, technique_id, tactic, name, content, source_name, source_version, source_url
            FROM attack_knowledge
            WHERE technique_id = ANY(%s) AND embedding_model = %s
            ORDER BY array_position(%s::text[], technique_id), chunk_index
            LIMIT %s
        """, (technique_ids, embedder.model_name, technique_ids, top_k)).fetchall()
    exact_keys = {row["chunk_key"] for row in exact_rows}

    vector = _vector_text(embedder.embed_one(query))
    semantic_rows = conn.execute("""
        SELECT chunk_key, technique_id, tactic, name, content, source_name, source_version, source_url,
               1 - (embedding <=> %s::vector) AS similarity
        FROM attack_knowledge
        WHERE embedding_model = %s
        ORDER BY embedding <=> %s::vector
        LIMIT %s
    """, (vector, embedder.model_name, vector, top_k * 2)).fetchall()

    combined = list(exact_rows)
    combined.extend(row for row in semantic_rows if row["chunk_key"] not in exact_keys)
    return combined[:top_k * 2]
