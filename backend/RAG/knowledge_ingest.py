from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from detection.config import Settings
from detection.db import close_pool, init_pool

from .embeddings import DEFAULT_EMBEDDING_MODEL, LocalEmbedder

log = logging.getLogger("rag.knowledge_ingest")
SOURCE_NAME = "mitre-attack-enterprise"
CHUNK_SIZE = 1800
CHUNK_OVERLAP = 200
EMBED_BATCH_SIZE = 64


@dataclass(frozen=True)
class KnowledgeChunk:
    chunk_key: str
    source_version: str
    source_url: str
    technique_id: str | None
    tactic: str | None
    name: str
    chunk_index: int
    content: str


def _attack_id(stix_object: dict[str, Any]) -> str | None:
    for reference in stix_object.get("external_references") or []:
        if reference.get("source_name") == "mitre-attack" and reference.get("external_id"):
            return str(reference["external_id"])
    return None


def _split_text(text: str, size: int = CHUNK_SIZE, overlap: int = CHUNK_OVERLAP) -> list[str]:
    normalized = " ".join(text.split())
    if not normalized:
        return []
    chunks = []
    start = 0
    while start < len(normalized):
        end = min(start + size, len(normalized))
        if end < len(normalized):
            boundary = normalized.rfind(" ", start + size // 2, end)
            if boundary > start:
                end = boundary
        chunks.append(normalized[start:end].strip())
        if end == len(normalized):
            break
        start = max(start + 1, end - overlap)
    return chunks


def _chunk(
    *,
    source_version: str,
    stix_id: str,
    technique_id: str | None,
    tactic: str | None,
    name: str,
    text: str,
    source_url: str,
) -> list[KnowledgeChunk]:
    chunks = []
    for index, content in enumerate(_split_text(text)):
        key_source = f"{SOURCE_NAME}|{stix_id}|{technique_id or ''}|{index}|{content}"
        chunk_key = hashlib.sha256(key_source.encode("utf-8")).hexdigest()
        chunks.append(KnowledgeChunk(
            chunk_key=chunk_key,
            source_version=source_version,
            source_url=source_url,
            technique_id=technique_id,
            tactic=tactic,
            name=name,
            chunk_index=index,
            content=content,
        ))
    return chunks


def parse_attack_bundle(bundle: dict[str, Any], source_version: str) -> list[KnowledgeChunk]:
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise ValueError("The input must be a STIX bundle")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError("The ATT&CK STIX bundle must contain an 'objects' array")

    techniques: dict[str, dict[str, Any]] = {}
    objects_by_id = {
        item["id"]: item for item in objects
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    mitigations_by_technique: dict[str, list[dict[str, Any]]] = {}
    for item in objects:
        if not isinstance(item, dict) or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        if item.get("type") == "attack-pattern":
            attack_id = _attack_id(item)
            if attack_id:
                techniques[item["id"]] = {**item, "attack_id": attack_id}
        elif item.get("type") == "relationship" and item.get("relationship_type") == "mitigates":
            mitigations_by_technique.setdefault(item.get("target_ref", ""), []).append(item)

    chunks: list[KnowledgeChunk] = []
    for stix_id, technique in techniques.items():
        technique_name = technique.get("name") or technique["attack_id"]
        phases = technique.get("kill_chain_phases") or []
        tactic_names = sorted({
            phase.get("phase_name", "").replace("-", " ")
            for phase in phases
            if isinstance(phase, dict)
            and phase.get("kill_chain_name") == "mitre-attack"
            and phase.get("phase_name")
        })
        tactic = ", ".join(tactic_names) or None
        platforms = technique.get("x_mitre_platforms") or []
        sections = [
            f"MITRE ATT&CK technique: {technique_name}",
            f"Technique ID: {technique['attack_id']}",
            f"Tactic: {tactic or 'not specified'}",
            f"Platforms: {', '.join(str(platform) for platform in platforms)}",
            f"Description: {technique.get('description') or ''}",
            f"Detection guidance: {technique.get('x_mitre_detection') or ''}",
        ]
        chunks.extend(_chunk(
            source_version=source_version,
            stix_id=stix_id,
            technique_id=technique["attack_id"],
            tactic=tactic,
            name=str(technique_name),
            text="\n".join(section for section in sections if section.strip()),
            source_url=f"https://attack.mitre.org/techniques/{technique['attack_id'].replace('.', '/')}/",
        ))

        for relationship in mitigations_by_technique.get(stix_id, []):
            mitigation = objects_by_id.get(relationship.get("source_ref"))
            if mitigation and mitigation.get("type") != "course-of-action":
                mitigation = None
            if mitigation is None or mitigation.get("revoked") or mitigation.get("x_mitre_deprecated"):
                continue
            mitigation_text = (
                f"MITRE ATT&CK mitigation for {technique_name} "
                f"({technique['attack_id']}): {mitigation.get('name', 'Unnamed mitigation')}\n"
                f"Description: {mitigation.get('description') or ''}"
            )
            chunks.extend(_chunk(
                source_version=source_version,
                stix_id=mitigation["id"],
                technique_id=technique["attack_id"],
                tactic=tactic,
                name=str(mitigation.get("name") or "Mitigation"),
                text=mitigation_text,
                source_url=f"https://attack.mitre.org/techniques/{technique['attack_id'].replace('.', '/')}/",
            ))
    if not chunks:
        raise ValueError("No non-deprecated ATT&CK techniques were found in the STIX bundle")
    return chunks


def _vector_text(values: list[float]) -> str:
    return "[" + ",".join(format(value, ".8g") for value in values) + "]"


def ingest_bundle(bundle_path: Path, embedder: LocalEmbedder | None = None) -> int:
    payload = bundle_path.read_bytes()
    bundle = json.loads(payload)
    version = hashlib.sha256(payload).hexdigest()
    chunks = parse_attack_bundle(bundle, version)
    settings = Settings.from_env()
    pool = init_pool(settings)
    try:
        with pool.connection() as conn:
            extension = conn.execute(
                "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') AS ready"
            ).fetchone()["ready"]
            table = conn.execute("SELECT to_regclass('attack_knowledge') AS name").fetchone()["name"]
        if not extension or table is None:
            raise RuntimeError(
                "RAG needs pgvector and attack_knowledge. Run backend/DB/db_setup.py "
                "after enabling pgvector."
            )

        model_name = os.getenv("RAG_EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL).strip()
        model = embedder or LocalEmbedder(model_name or DEFAULT_EMBEDDING_MODEL)
        vectors: list[list[float]] = []
        for offset in range(0, len(chunks), EMBED_BATCH_SIZE):
            batch = chunks[offset:offset + EMBED_BATCH_SIZE]
            vectors.extend(model.embed_many(chunk.content for chunk in batch))
            log.info("embedded %d/%d ATT&CK chunks", len(vectors), len(chunks))
        if len(vectors) != len(chunks):
            raise RuntimeError(f"Generated {len(vectors)} embeddings for {len(chunks)} chunks")

        with pool.connection() as conn:
            with conn.transaction():
                conn.execute("DELETE FROM attack_knowledge WHERE source_name = %s", (SOURCE_NAME,))
                with conn.cursor() as cur:
                    cur.executemany("""
                        INSERT INTO attack_knowledge (
                            chunk_key, source_name, source_version, source_url, technique_id, tactic,
                            name, chunk_index, content, embedding_model, embedding
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::vector)
                    """, [
                        (
                            chunk.chunk_key, SOURCE_NAME, chunk.source_version, chunk.source_url,
                            chunk.technique_id, chunk.tactic, chunk.name, chunk.chunk_index,
                            chunk.content, model.model_name, _vector_text(vector),
                        )
                        for chunk, vector in zip(chunks, vectors, strict=True)
                    ])
    finally:
        close_pool()
    return len(chunks)


def main() -> None:
    parser = argparse.ArgumentParser(description="Index an official MITRE ATT&CK Enterprise STIX bundle")
    parser.add_argument("bundle", type=Path, help="Path to enterprise-attack.json")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    if not args.bundle.is_file():
        raise FileNotFoundError(f"ATT&CK STIX bundle not found: {args.bundle}")
    total = ingest_bundle(args.bundle)
    print(f"Indexed {total} ATT&CK knowledge chunks.")


if __name__ == "__main__":
    main()
