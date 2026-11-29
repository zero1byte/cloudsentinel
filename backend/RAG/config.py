from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv

from .embeddings import DEFAULT_EMBEDDING_MODEL

load_dotenv(Path(__file__).resolve().parents[1] / "detection" / ".env")


@dataclass(frozen=True)
class RagSettings:
    api_base_url: str
    api_key: str
    model: str
    embedding_model: str = DEFAULT_EMBEDDING_MODEL
    interval_s: int = 30
    batch_size: int = 5
    request_timeout_s: int = 90

    @classmethod
    def from_env(cls) -> RagSettings:
        base_url = os.getenv("RAG_LLM_BASE_URL", "").strip().rstrip("/")
        model = os.getenv("RAG_LLM_MODEL", "").strip()
        if not base_url:
            raise ValueError("RAG_LLM_BASE_URL is not set; configure it in the local .env file")
        if not model:
            raise ValueError("RAG_LLM_MODEL is not set; configure it in the local .env file")

        parsed = urlsplit(base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("RAG_LLM_BASE_URL must be an absolute HTTP(S) URL")
        if parsed.username or parsed.password:
            raise ValueError("Do not put credentials in RAG_LLM_BASE_URL; use RAG_LLM_API_KEY")
        if parsed.query or parsed.fragment:
            raise ValueError("RAG_LLM_BASE_URL must not include a query string or fragment")

        settings = cls(
            api_base_url=base_url,
            api_key=os.getenv("RAG_LLM_API_KEY", "").strip(),
            model=model,
            embedding_model=os.getenv("RAG_EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL).strip(),
            interval_s=int(os.getenv("RAG_INTERVAL_S", "30")),
            batch_size=int(os.getenv("RAG_BATCH_SIZE", "5")),
            request_timeout_s=int(os.getenv("RAG_REQUEST_TIMEOUT_S", "90")),
        )
        if settings.interval_s < 1:
            raise ValueError("RAG_INTERVAL_S must be at least 1")
        if settings.batch_size < 1 or settings.batch_size > 100:
            raise ValueError("RAG_BATCH_SIZE must be between 1 and 100")
        if settings.request_timeout_s < 1:
            raise ValueError("RAG_REQUEST_TIMEOUT_S must be at least 1")
        if not settings.embedding_model:
            raise ValueError("RAG_EMBEDDING_MODEL cannot be empty")
        return settings
