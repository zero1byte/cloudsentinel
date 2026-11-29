from __future__ import annotations

import math
from functools import lru_cache
from typing import Iterable

DEFAULT_EMBEDDING_MODEL = "BAAI/bge-large-en-v1.5"
EMBEDDING_DIMENSIONS = 1024


class LocalEmbedder:
    def __init__(self, model_name: str = DEFAULT_EMBEDDING_MODEL) -> None:
        try:
            from fastembed import TextEmbedding
        except ModuleNotFoundError as exc:
            raise RuntimeError(
                "Local RAG embeddings require FastEmbed. Install backend/detection/"
                "requirements-detection.txt in the active virtual environment."
            ) from exc
        self.model_name = model_name
        self._model = TextEmbedding(model_name=model_name)

    def embed_many(self, texts: Iterable[str]) -> list[list[float]]:
        vectors = []
        for vector in self._model.embed(list(texts)):
            values = [float(value) for value in vector.tolist()]
            if len(values) != EMBEDDING_DIMENSIONS:
                raise ValueError(
                    f"Embedding model {self.model_name!r} returned {len(values)} values; "
                    f"the database schema requires {EMBEDDING_DIMENSIONS}"
                )
            if not all(math.isfinite(value) for value in values):
                raise ValueError("Embedding model returned a non-finite value")
            vectors.append(values)
        return vectors

    def embed_one(self, text: str) -> list[float]:
        vectors = self.embed_many([text])
        if len(vectors) != 1:
            raise RuntimeError(f"Expected one embedding, got {len(vectors)}")
        return vectors[0]


@lru_cache(maxsize=1)
def get_local_embedder(model_name: str = DEFAULT_EMBEDDING_MODEL) -> LocalEmbedder:
    return LocalEmbedder(model_name)
