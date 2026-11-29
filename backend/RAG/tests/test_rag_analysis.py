import httpx
import pytest

from RAG.config import RagSettings
from RAG.llm_client import OpenAICompatibleClient, _strip_json_fence
from detection.rag_hooks import IncidentAnalysis, _safe_value
from detection.rag_worker import _validate_grounding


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


def test_llm_url_rejects_embedded_credentials(monkeypatch):
    monkeypatch.setenv("RAG_LLM_BASE_URL", "https://user:secret@example.com/v1")
    monkeypatch.setenv("RAG_LLM_MODEL", "test-model")

    with pytest.raises(ValueError, match="Do not put credentials"):
        RagSettings.from_env()

