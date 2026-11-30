"""RAG integration points. The detection engine never calls an LLM; a separate worker uses these:

    pending = pending_incidents(conn)                       # signature != analyzed_signature
    ctx     = build_context(conn, incident_id)              # ground-truth IDs + capped evidence
    ... retrieve ATT&CK docs (exact by technique_id, then pgvector), call LLM ...
    analysis = IncidentAnalysis.model_validate_json(llm_json)
    save_analysis(conn, incident_id, analysis, llm_raw, ctx["signature"])
"""
from __future__ import annotations

import json
import re
from typing import Literal

from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field


class KillChainStep(BaseModel):
    stage: str = Field(min_length=1, max_length=100)
    technique_id: str = Field(min_length=1, max_length=32)
    technique: str = Field(min_length=1, max_length=200)
    explanation: str = Field(min_length=1, max_length=2000)
    evidence_event_ids: list[str] = Field(min_length=1)


class IncidentAnalysis(BaseModel):
    """Strict output schema from the guide (Step 5)."""
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    summary: str = Field(min_length=1, max_length=4000)
    kill_chain: list[KillChainStep]
    severity: Literal["low", "medium", "high", "critical"]
    severity_rationale: str = Field(min_length=1, max_length=2000)
    affected_assets: list[str] = Field(default_factory=list, max_length=30)
    recommended_actions: list[str] = Field(default_factory=list, max_length=20)
    knowledge_sources: list[str] = Field(default_factory=list, max_length=10)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_gaps: list[str] = Field(default_factory=list, max_length=30)


def pending_incidents(conn, limit: int = 10) -> list[dict]:
    return conn.execute("""
        SELECT id FROM incidents
        WHERE status IN ('open','investigating')
          AND (signature IS DISTINCT FROM analyzed_signature OR analysis_status = 'pending')
          AND (analysis_status <> 'failed' OR
               (analysis_next_attempt_at IS NOT NULL
                AND NOT starts_with(COALESCE(analysis_error, ''), 'LLM API returned HTTP 4')))
          AND analysis_attempts < 5
          AND (analysis_next_attempt_at IS NULL OR analysis_next_attempt_at <= now())
          AND (analysis_status <> 'running' OR analysis_started_at IS NULL
               OR analysis_started_at < now() - interval '10 minutes')
        ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
                 last_seen DESC
        LIMIT %s""", (limit,)).fetchall()


def claim_incident(conn, incident_id) -> bool:
    """Atomically mark as running so two workers don't analyse the same incident."""
    return conn.execute("""
        UPDATE incidents SET analysis_status = 'running', analysis_started_at = now(),
                             analysis_attempts = analysis_attempts + 1,
                             analysis_next_attempt_at = NULL, analysis_error = NULL
        WHERE id = %s AND (analysis_status <> 'running' OR analysis_started_at IS NULL
                           OR analysis_started_at < now() - interval '10 minutes')
        RETURNING id
    """, (incident_id,)).fetchone() is not None


_SENSITIVE_KEY = re.compile(
    r"(password|secret|token|credential|authorization|api.?key|access.?key|private.?key|cookie)",
    re.I,
)
_SENSITIVE_TEXT = re.compile(
    r"""(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)["']?\s*[:=]\s*)"""
    r"""(?:"[^"]*"|'[^']*'|(?:bearer|basic)\s+\S+|[^,\s;}]+)"""
)


def _safe_value(value, key: str = ""):
    if _SENSITIVE_KEY.search(key):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _safe_value(v, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_safe_value(item) for item in value[:50]]
    if isinstance(value, str):
        text = _SENSITIVE_TEXT.sub(r"\1[REDACTED]", value)
        return text[:500]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:500]


def _slim(ev: dict) -> dict:
    """Keep only fields useful to an LLM; full raw stays in the DB for the UI."""
    raw = ev.get("raw") or {}
    if ev["source"] == "cloudtrail":
        r = raw.get("cloudtrail") or {}
        detail = {k: r.get(k) for k in ("eventName", "eventSource", "awsRegion", "errorCode", "errorMessage") if r.get(k)}
        detail["identity_type"] = (r.get("userIdentity") or {}).get("type")
        params = json.dumps(_safe_value(r.get("requestParameters") or {}))[:300]
        if params != "{}":
            detail["requestParameters"] = params
    elif ev["source"] == "vpc_flow":
        f = raw.get("flow") or {}
        detail = {k: f.get(k) for k in ("srcaddr", "dstaddr", "srcport", "dstport", "protocol", "action", "bytes")}
    else:
        detail = {"line": _safe_value(raw.get("syslog_line", ""))[:300]}
    return {"id": str(ev["id"]), "time": ev["timestamp"].isoformat(), "source": ev["source"],
            "action": ev["event_action"], "outcome": ev["event_outcome"], "user": _safe_value(ev["user_name"]),
            "ip": ev["source_ip"], "instance": ev["instance_id"], "detail": detail}


def _bounded_safe_value(value, max_chars: int = 1200):
    safe = _safe_value(value)
    encoded = json.dumps(safe, ensure_ascii=True, default=str)
    if len(encoded) > max_chars:
        return {"truncated": encoded[:max_chars]}
    return safe


def build_context(
    conn,
    incident_id,
    max_events: int = 8,
    per_alert: int = 2,
    max_alerts: int = 6,
) -> dict:
    inc = conn.execute("SELECT id, title, severity, attack_tactics, techniques, entity, first_seen, "
                       "last_seen, signature FROM incidents WHERE id = %s", (incident_id,)).fetchone()
    if inc is None:
        raise ValueError(f"incident {incident_id} does not exist")
    alerts = conn.execute("""SELECT id, rule_id, rule_name, description, technique_id, technique_name,
                                    tactic, severity, hit_count, first_seen, last_seen, details
                             FROM alerts WHERE incident_id = %s ORDER BY first_seen LIMIT %s""",
                           (incident_id, max_alerts)).fetchall()
    events = conn.execute("""
        SELECT * FROM (
          SELECT e.id, e.source, e.timestamp, e.event_action, e.event_outcome, e.user_name,
                 host(e.source_ip) AS source_ip, e.instance_id, e.raw,
                 row_number() OVER (PARTITION BY a.id ORDER BY e.timestamp DESC) AS rn
          FROM alerts a CROSS JOIN LATERAL unnest(a.event_ids) AS eid
          JOIN events e ON e.id = eid WHERE a.incident_id = %s) t
        WHERE rn <= %s ORDER BY timestamp DESC LIMIT %s""", (incident_id, per_alert, max_events * 2)).fetchall()
    seen, slim = set(), []
    for ev in events:
        if ev["id"] not in seen:
            seen.add(ev["id"])
            slim.append(_slim(ev))
    slim = sorted(slim, key=lambda e: e["time"])[-max_events:]          # newest last
    incident = {
        k: (v.isoformat() if hasattr(v, "isoformat") else v)
        for k, v in inc.items() if k != "signature"
    }
    incident["entity"] = _bounded_safe_value(incident.get("entity"), max_chars=800)
    return {
        "signature": inc["signature"],
        "incident": _safe_value(incident),
        # technique IDs are GROUND TRUTH from detection rules - the LLM must not invent others
        "detected_techniques": sorted({(a["technique_id"], a["technique_name"], a["tactic"]) for a in alerts if a["technique_id"]}),
        "alerts": [{"rule_id": a["rule_id"], "rule_name": a["rule_name"],
                    "description": _safe_value(a["description"]),
                    "technique_id": a["technique_id"], "severity": a["severity"], "hits": a["hit_count"],
                    "details": _bounded_safe_value(a["details"], max_chars=800)} for a in alerts],
        "evidence_events": slim,
    }


def save_analysis(conn, incident_id, analysis: IncidentAnalysis, raw_response: str, signature: str) -> bool:
    row = conn.execute("""UPDATE incidents SET analysis = %s, analysis_raw = %s, analyzed_signature = %s,
                    analysis_status = 'done', analysis_started_at = NULL, analysis_error = NULL,
                    analysis_next_attempt_at = NULL, title = %s, updated_at = now()
                    WHERE id = %s AND signature IS NOT DISTINCT FROM %s RETURNING id""",
                 (Jsonb(analysis.model_dump()), raw_response, signature, analysis.title[:200],
                  incident_id, signature)).fetchone()
    return row is not None


def mark_failed(
    conn,
    incident_id,
    error: str,
    signature: str | None = None,
    retryable: bool = True,
) -> None:
    query = """UPDATE incidents SET analysis_status = 'failed', analysis_started_at = NULL,
                    analysis_next_attempt_at = CASE WHEN %s AND analysis_attempts < 5
                        THEN now() + make_interval(secs => LEAST(3600, 30 * power(2, analysis_attempts - 1))::int)
                        ELSE NULL END,
                    analysis_error = %s, updated_at = now() WHERE id = %s"""
    params: tuple = (retryable, error[:1000], incident_id)
    if signature is not None:
        query += " AND signature IS NOT DISTINCT FROM %s"
        params += (signature,)
    conn.execute(query, params)
