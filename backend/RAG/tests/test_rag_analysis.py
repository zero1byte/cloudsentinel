import json

import httpx
import pytest

from RAG.config import RagSettings
from RAG.llm_client import OpenAICompatibleClient, _strip_json_fence
from detection.rag_hooks import IncidentAnalysis, _safe_value, mark_failed, pending_incidents
from detection.rag_worker import (
    MAX_ANALYSIS_PROMPT_CHARS,
    MAX_KNOWLEDGE_CONTENT_CHARS,
    NonRetryableAnalysisError,
    _analysis_user_prompt,
    _is_retryable_failure,
    _validate_grounding,
)


def analysis(**overrides):
    values = {
        "title": "Credential access activity",
        "summary": "Multiple failed logins were observed.",
        "kill_chain": [{
            "stage": "credential-access",
            "technique_id": "T1110",
            "technique": "Brute Force",
            "explanation": "Repeated login failures indicate brute-force behavior.",
            "evidence_event_ids": ["event-1"],
        }],
        "severity": "high",
        "severity_rationale": "The correlated incident is high severity.",
        "knowledge_sources": [],
        "confidence": 0.8,
    }
    return IncidentAnalysis(**(values | overrides))


def test_analysis_requires_known_techniques_evidence_and_incident_severity():
    context = {
        "incident": {"severity": "high"},
        "detected_techniques": [("T1110", "Brute Force", "credential-access")],
        "evidence_events": [{"id": "event-1"}],
    }
    _validate_grounding(analysis(), context)

    with pytest.raises(ValueError, match="invented or changed technique"):
        _validate_grounding(analysis(kill_chain=[{
            "stage": "execution",
            "technique_id": "T1059",
            "technique": "Command and Scripting Interpreter",
            "explanation": "not observed",
            "evidence_event_ids": ["event-1"],
        }]), context)
    with pytest.raises(ValueError, match="unknown event IDs"):
        _validate_grounding(analysis(kill_chain=[{
            "stage": "credential-access",
            "technique_id": "T1110",
            "technique": "Brute Force",
            "explanation": "not observed",
            "evidence_event_ids": ["not-an-event"],
        }]), context)
    with pytest.raises(ValueError, match="changed incident severity"):
        _validate_grounding(analysis(severity="critical"), context)


def test_analysis_citations_must_match_retrieved_knowledge():
    context = {
        "incident": {"severity": "high"},
        "detected_techniques": [("T1110", "Brute Force", "credential-access")],
        "evidence_events": [{"id": "event-1"}],
    }
    knowledge = [{
        "source_url": "https://attack.mitre.org/techniques/T1110/",
    }]
    _validate_grounding(
        analysis(knowledge_sources=["https://attack.mitre.org/techniques/T1110/"]),
        context,
        knowledge,
    )
    with pytest.raises(ValueError, match="source that was not retrieved"):
        _validate_grounding(
            analysis(knowledge_sources=["https://invalid.example/"]),
            context,
            knowledge,
        )


def test_incident_evidence_redacts_secrets():
    safe = _safe_value({
        "requestParameters": {"accessKey": "secret-value", "region": "us-east-1"},
        "line": "login token=secret-value failed",
    })

    assert safe["requestParameters"]["accessKey"] == "[REDACTED]"
    assert "secret-value" not in safe["line"]
    json_line = _safe_value('{"password": "hidden value", "result": "failed"}')
    assert "hidden value" not in json_line
    auth_line = _safe_value("Authorization: Bearer abc123")
    assert "abc123" not in auth_line


def test_openai_compatible_client_posts_to_chat_completions(monkeypatch):
    settings = RagSettings(
        api_base_url="https://llm.example/v1",
        api_key="local-test-key",
        model="test-model",
    )
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "```json\n{\"ok\": true}\n```"}}]},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    response = OpenAICompatibleClient(settings).complete("system", "user")

    assert captured["url"] == "https://llm.example/v1/chat/completions"
    assert captured["headers"]["Authorization"] == "Bearer local-test-key"
    assert captured["json"]["model"] == "test-model"
    assert response == '{"ok": true}'


def test_llm_client_honors_retry_after_for_rate_limits(monkeypatch):
    settings = RagSettings(
        api_base_url="https://llm.example/v1",
        api_key="local-test-key",
        model="test-model",
    )
    request = httpx.Request("POST", "https://llm.example/v1/chat/completions")
    responses = iter([
        httpx.Response(429, headers={"Retry-After": "7"}, request=request),
        httpx.Response(
            200,
            json={"choices": [{"message": {"content": '{"ok": true}'}}]},
            request=request,
        ),
    ])
    delays = []
    monkeypatch.setattr(httpx, "post", lambda *_args, **_kwargs: next(responses))
    monkeypatch.setattr("RAG.llm_client.time.sleep", delays.append)

    result = OpenAICompatibleClient(settings).complete("system", "user")

    assert result == '{"ok": true}'
    assert delays == [7.0]


def test_llm_client_does_not_retry_permanent_payload_error(monkeypatch):
    settings = RagSettings(
        api_base_url="https://llm.example/v1",
        api_key="local-test-key",
        model="test-model",
    )
    calls = []

    def fake_post(url, **_kwargs):
        calls.append(url)
        return httpx.Response(413, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", fake_post)

    with pytest.raises(RuntimeError, match="HTTP 413"):
        OpenAICompatibleClient(settings).complete("system", "user")

    assert len(calls) == 1


def test_analysis_prompt_caps_knowledge_and_lists_allowed_sources():
    source = "https://attack.mitre.org/techniques/T1110/"
    prompt = _analysis_user_prompt(
        {"incident": {"severity": "high"}},
        [{
            "technique_id": "T1110",
            "tactic": "credential-access",
            "name": "Brute Force",
            "content": "x" * (MAX_KNOWLEDGE_CONTENT_CHARS + 500),
            "source_name": "MITRE ATT&CK",
            "source_version": "test-version",
            "source_url": source,
        }],
    )
    payload = json.loads(prompt)

    assert len(payload["retrieved_knowledge"][0]["content"]) == MAX_KNOWLEDGE_CONTENT_CHARS
    assert payload["allowed_knowledge_sources"] == [source]


def test_oversized_context_is_a_permanent_failure():
    with pytest.raises(NonRetryableAnalysisError, match="analysis limit"):
        _analysis_user_prompt({"incident": "x" * (MAX_ANALYSIS_PROMPT_CHARS + 1)}, [])

    assert not _is_retryable_failure(NonRetryableAnalysisError("too large"))


def test_only_transient_provider_errors_are_retried():
    request = httpx.Request("POST", "https://llm.example/v1/chat/completions")
    payload_error = httpx.HTTPStatusError(
        "too large",
        request=request,
        response=httpx.Response(413, request=request),
    )
    rate_limit_error = httpx.HTTPStatusError(
        "rate limited",
        request=request,
        response=httpx.Response(429, request=request),
    )

    payload_failure = RuntimeError("HTTP 413")
    payload_failure.__cause__ = payload_error
    rate_limit_failure = RuntimeError("HTTP 429")
    rate_limit_failure.__cause__ = rate_limit_error

    assert not _is_retryable_failure(payload_failure)
    assert _is_retryable_failure(rate_limit_failure)


def test_json_fence_removal_does_not_change_plain_text():
    assert _strip_json_fence('{"ok": true}') == '{"ok": true}'
    assert _strip_json_fence("```json\n{}\n```") == "{}"


def test_groq_configuration_uses_openai_compatible_endpoint(monkeypatch):
    monkeypatch.setenv("RAG_LLM_BASE_URL", "https://api.groq.com/openai/v1")
    monkeypatch.setenv("RAG_LLM_MODEL", "llama-3.3-70b-versatile")
    monkeypatch.setenv("RAG_LLM_API_KEY", "local-test-key")

    settings = RagSettings.from_env()

    assert settings.api_base_url == "https://api.groq.com/openai/v1"
    assert settings.model == "llama-3.3-70b-versatile"
    assert settings.api_key == "local-test-key"


def test_rag_batch_size_defaults_to_one(monkeypatch):
    monkeypatch.setenv("RAG_LLM_BASE_URL", "https://llm.example/v1")
    monkeypatch.setenv("RAG_LLM_MODEL", "test-model")
    monkeypatch.setenv("RAG_LLM_API_KEY", "local-test-key")
    monkeypatch.delenv("RAG_BATCH_SIZE", raising=False)

    assert RagSettings.from_env().batch_size == 1


def test_permanent_analysis_failure_does_not_schedule_a_retry():
    class Connection:
        def execute(self, query, params):
            self.query = query
            self.params = params

    conn = Connection()
    mark_failed(conn, "incident-id", "LLM API returned HTTP 413", retryable=False)

    assert "CASE WHEN %s AND analysis_attempts < 5" in conn.query
    assert conn.params[:3] == (False, "LLM API returned HTTP 413", "incident-id")


def test_failed_permanent_provider_errors_are_not_selected_again():
    class Result:
        def fetchall(self):
            return []

    class Connection:
        def execute(self, query, params):
            self.query = query
            self.params = params
            return Result()

    conn = Connection()
    pending_incidents(conn)

    assert "NOT starts_with(COALESCE(analysis_error, ''), 'LLM API returned HTTP 4')" in conn.query


def test_llm_url_rejects_embedded_credentials(monkeypatch):
    monkeypatch.setenv("RAG_LLM_BASE_URL", "https://user:secret@example.com/v1")
    monkeypatch.setenv("RAG_LLM_MODEL", "test-model")

    with pytest.raises(ValueError, match="Do not put credentials"):
        RagSettings.from_env()

