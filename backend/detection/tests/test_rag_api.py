from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.detection import api


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(api.router)
    return TestClient(app)


def test_get_incident_analysis_returns_status_and_validated_analysis(monkeypatch, client):
    incident_id = uuid4()
    result = {
        "id": incident_id,
        "incident_status": "open",
        "analysis_status": "done",
        "analysis_error": None,
        "analysis_attempts": 1,
        "analysis_next_attempt_at": None,
        "analysis": {"title": "Synthetic incident"},
        "updated_at": "2026-11-30T00:00:00Z",
    }
    monkeypatch.setattr(api, "_row", lambda *_args: result)

    response = client.get(f"/incidents/{incident_id}/analysis")

    assert response.status_code == 200
    assert response.json()["analysis"]["title"] == "Synthetic incident"
    assert response.json()["analysis_status"] == "done"


def test_request_incident_analysis_queues_work_for_worker(monkeypatch, client):
    incident_id = uuid4()
    calls = []

    def fake_row(query, params=()):
        calls.append((query, params))
        return {"id": incident_id, "analysis_status": "pending", "updated_at": "2026-11-30T00:00:00Z"}

    monkeypatch.setattr(api, "_row", fake_row)

    response = client.post(f"/incidents/{incident_id}/analysis")

    assert response.status_code == 202
    assert response.json()["queued"] is True
    assert response.json()["analysis_status"] == "pending"
    assert calls[0][1] == (incident_id,)
    assert "analysis_status = 'pending'" in calls[0][0]
    assert "analysis_raw = NULL" in calls[0][0]


def test_request_incident_analysis_distinguishes_missing_and_ineligible(monkeypatch, client):
    incident_id = uuid4()
    responses = iter([None, None])
    monkeypatch.setattr(api, "_row", lambda *_args: next(responses))

    missing = client.post(f"/incidents/{incident_id}/analysis")
    assert missing.status_code == 404

    responses = iter([None, {"status": "closed", "analysis_status": "done"}])
    ineligible = client.post(f"/incidents/{incident_id}/analysis")
    assert ineligible.status_code == 409


def test_request_incident_analysis_rejects_duplicate_running_job(monkeypatch, client):
    incident_id = uuid4()
    responses = iter([None, {"status": "open", "analysis_status": "running"}])
    monkeypatch.setattr(api, "_row", lambda *_args: next(responses))

    response = client.post(f"/incidents/{incident_id}/analysis")

    assert response.status_code == 409
    assert "already running" in response.json()["detail"]


def test_rag_status_reports_vector_corpus_and_llm_configuration(monkeypatch, client):
    class Result:
        def __init__(self, row):
            self.row = row

        def fetchone(self):
            return self.row

    class Connection:
        def execute(self, query):
            if "pg_extension" in query:
                return Result({"enabled": True})
            if "to_regclass" in query:
                return Result({"ready": True})
            return Result({
                "knowledge_chunks": 3504,
                "techniques": 706,
                "embedding_models": ["BAAI/bge-large-en-v1.5"],
            })

    class Pool:
        def connection(self):
            from contextlib import contextmanager

            @contextmanager
            def connection_context():
                yield Connection()

            return connection_context()

    monkeypatch.setattr(api, "get_pool", lambda: Pool())
    monkeypatch.setenv("RAG_LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("RAG_LLM_MODEL", "openai/gpt-oss-120b")
    monkeypatch.setenv("RAG_LLM_API_KEY", "test-key")

    response = client.get("/rag/status")

    assert response.status_code == 200
    assert response.json()["knowledge_ready"] is True
    assert response.json()["knowledge_chunks"] == 3504
    assert response.json()["techniques"] == 706
    assert response.json()["llm_configured"] is True
    assert "test-key" not in response.text

