"""RAG integration points. The detection engine never calls an LLM; a separate worker uses these:

    pending = pending_incidents(conn)                       # signature != analyzed_signature
    ctx     = build_context(conn, incident_id)              # ground-truth IDs + capped evidence
    ... retrieve ATT&CK docs (exact by technique_id, then pgvector), call LLM ...
    analysis = IncidentAnalysis.model_validate_json(llm_json)
    save_analysis(conn, incident_id, analysis, llm_raw, ctx["signature"])
"""
from __future__ import annotations

import json
from typing import Literal

from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field


class KillChainStep(BaseModel):
    stage: str
    technique: str
    explanation: str          # must cite event ids


class IncidentAnalysis(BaseModel):
    """Strict output schema from the guide (Step 5)."""
    title: str
    summary: str
    kill_chain: list[KillChainStep]
    severity: Literal["low", "medium", "high", "critical"]
    severity_rationale: str
    affected_assets: list[str] = []
    recommended_actions: list[str] = []
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_gaps: list[str] = []


def pending_incidents(conn, limit: int = 10) -> list[dict]:
    return conn.execute("""
        SELECT id FROM incidents
        WHERE status IN ('open','investigating') AND signature IS DISTINCT FROM analyzed_signature
          AND analysis_status <> 'running'
        ORDER BY CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
                 last_seen DESC
        LIMIT %s""", (limit,)).fetchall()


def claim_incident(conn, incident_id) -> bool:
    """Atomically mark as running so two workers don't analyse the same incident."""
    return conn.execute("UPDATE incidents SET analysis_status = 'running' WHERE id = %s "
                        "AND analysis_status <> 'running' RETURNING id", (incident_id,)).fetchone() is not None


def _slim(ev: dict) -> dict:
    """Keep only fields useful to an LLM; full raw stays in the DB for the UI."""
    raw = ev.get("raw") or {}
    if ev["source"] == "cloudtrail":
        r = raw.get("cloudtrail") or {}
        detail = {k: r.get(k) for k in ("eventName", "eventSource", "awsRegion", "errorCode", "errorMessage") if r.get(k)}
        detail["identity_type"] = (r.get("userIdentity") or {}).get("type")
        params = json.dumps(r.get("requestParameters") or {})[:300]
        if params != "{}":
            detail["requestParameters"] = params
    elif ev["source"] == "vpc_flow":
        f = raw.get("flow") or {}
        detail = {k: f.get(k) for k in ("srcaddr", "dstaddr", "srcport", "dstport", "protocol", "action", "bytes")}
    else:
        detail = {"line": raw.get("syslog_line", "")[:300]}
    return {"id": str(ev["id"]), "time": ev["timestamp"].isoformat(), "source": ev["source"],
            "action": ev["event_action"], "outcome": ev["event_outcome"], "user": ev["user_name"],
            "ip": ev["source_ip"], "instance": ev["instance_id"], "detail": detail}


def build_context(conn, incident_id, max_events: int = 50, per_alert: int = 10) -> dict:
    inc = conn.execute("SELECT id, title, severity, attack_tactics, techniques, entity, first_seen, "
                       "last_seen, signature FROM incidents WHERE id = %s", (incident_id,)).fetchone()
    alerts = conn.execute("""SELECT id, rule_id, rule_name, description, technique_id, technique_name,
                                    tactic, severity, hit_count, first_seen, last_seen, details
                             FROM alerts WHERE incident_id = %s ORDER BY first_seen""", (incident_id,)).fetchall()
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
    return {
        "signature": inc["signature"],
        "incident": {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in inc.items() if k != "signature"},
        # technique IDs are GROUND TRUTH from detection rules - the LLM must not invent others
        "detected_techniques": sorted({(a["technique_id"], a["technique_name"], a["tactic"]) for a in alerts if a["technique_id"]}),
        "alerts": [{"rule_id": a["rule_id"], "rule_name": a["rule_name"], "description": a["description"],
                    "technique_id": a["technique_id"], "severity": a["severity"], "hits": a["hit_count"],
                    "details": a["details"]} for a in alerts],
        "evidence_events": slim,
    }


def save_analysis(conn, incident_id, analysis: IncidentAnalysis, raw_response: str, signature: str) -> None:
    conn.execute("""UPDATE incidents SET analysis = %s, analysis_raw = %s, analyzed_signature = %s,
                    analysis_status = 'done', title = %s, updated_at = now() WHERE id = %s""",
                 (Jsonb(analysis.model_dump()), raw_response, signature, analysis.title[:200], incident_id))


def mark_failed(conn, incident_id, error: str) -> None:
    conn.execute("UPDATE incidents SET analysis_status = 'failed', analysis_raw = %s, updated_at = now() WHERE id = %s",
                 (f"ERROR: {error}"[:4000], incident_id))
