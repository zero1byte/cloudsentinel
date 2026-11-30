"""REST + WebSocket API mounted by backend.main under /api/v1."""
from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal, Optional
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from pydantic import BaseModel, Field

from .config import Settings
from .correlation import Correlator
from .db import close_pool, get_pool
from .engine import DetectionEngine
from .mitre import TACTIC_IDS, TACTIC_ORDER
from .rules import build_rules

log = logging.getLogger("detection.api")
router = APIRouter(tags=["threat-detection"])


@asynccontextmanager
async def lifespan_pool(app):
    """Close the lazily initialized database pool when the shared app stops."""
    try:
        yield
    finally:
        close_pool()


# --------------------------------------------------------------------- helpers
def _rows(sql: str, params: tuple | list = ()) -> list[dict]:
    with get_pool().connection() as conn:
        return conn.execute(sql, params).fetchall()


def _row(sql: str, params: tuple | list = ()) -> Optional[dict]:
    with get_pool().connection() as conn:
        return conn.execute(sql, params).fetchone()


class _Where:
    def __init__(self):
        self.parts: list[str] = []
        self.params: list = []

    def add(self, clause: str, *vals):
        self.parts.append(clause)
        self.params.extend(vals)

    def sql(self) -> str:
        return (" WHERE " + " AND ".join(self.parts)) if self.parts else ""


def _csv(v: Optional[str]) -> Optional[list[str]]:
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


ALERT_COLS = """id, rule_id, rule_name, description, technique_id, technique_name, tactic,
    severity, confidence, hit_count, cardinality(event_ids) AS event_count, entity, details,
    first_seen, last_seen, fired_at, incident_id"""
INCIDENT_COLS = """id, title, status, severity, attack_tactics, techniques, entity, first_seen,
    last_seen, alert_count, analysis_status, (analysis IS NOT NULL) AS has_analysis,
    created_at, updated_at"""
EVENT_COLS = """e.id, e.source, e.timestamp, e.event_action, e.event_outcome, e.user_name,
    host(e.source_ip) AS source_ip, e.instance_id, e.s3_key"""


def _events_query(where: str, raw: bool) -> str:
    cols = EVENT_COLS + (", e.raw" if raw else "")
    return f"SELECT {cols} FROM events e WHERE {where} ORDER BY e.timestamp, e.id LIMIT %s OFFSET %s"


# ---------------------------------------------------------------------- alerts
@router.get("/alerts")
def list_alerts(
    severity: Optional[str] = Query(None, description="comma list: low,medium,high,critical"),
    technique_id: Optional[str] = None, rule_id: Optional[str] = None,
    tactic: Optional[str] = None, incident_id: Optional[UUID] = None,
    unassigned: bool = False, since: Optional[datetime] = None, until: Optional[datetime] = None,
    q: Optional[str] = Query(None, description="substring of rule name / entity"),
    limit: int = Query(50, ge=1, le=500), offset: int = Query(0, ge=0),
):
    w = _Where()
    if sev := _csv(severity): w.add("severity = ANY(%s)", sev)
    if technique_id: w.add("technique_id = %s", technique_id)
    if rule_id: w.add("rule_id = %s", rule_id)
    if tactic: w.add("tactic = %s", tactic)
    if incident_id: w.add("incident_id = %s", incident_id)
    if unassigned: w.add("incident_id IS NULL")
    if since: w.add("last_seen >= %s", since)
    if until: w.add("last_seen <= %s", until)
    if q: w.add("(rule_name ILIKE %s OR entity::text ILIKE %s)", f"%{q}%", f"%{q}%")
    total = _row(f"SELECT count(*) AS n FROM alerts{w.sql()}", w.params)["n"]
    items = _rows(f"SELECT {ALERT_COLS} FROM alerts{w.sql()} ORDER BY last_seen DESC LIMIT %s OFFSET %s",
                  [*w.params, limit, offset])
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/alerts/{alert_id}")
def get_alert(alert_id: UUID):
    row = _row(f"SELECT {ALERT_COLS} FROM alerts WHERE id = %s", (alert_id,))
    if not row:
        raise HTTPException(404, "alert not found")
    return row


@router.get("/alerts/{alert_id}/events")
def alert_events(alert_id: UUID, include_raw: bool = False,
                 limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    row = _row("SELECT event_ids FROM alerts WHERE id = %s", (alert_id,))
    if not row:
        raise HTTPException(404, "alert not found")
    items = _rows(_events_query("e.id = ANY(%s)", include_raw), [row["event_ids"], limit, offset])
    return {"total": len(row["event_ids"]), "limit": limit, "offset": offset, "items": items}


# ------------------------------------------------------------------- incidents
@router.get("/incidents")
def list_incidents(
    severity: Optional[str] = None, status: Optional[str] = None, tactic: Optional[str] = None,
    technique_id: Optional[str] = None, since: Optional[datetime] = None, until: Optional[datetime] = None,
    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
):
    w = _Where()
    if sev := _csv(severity): w.add("severity = ANY(%s)", sev)
    if st := _csv(status): w.add("status = ANY(%s)", st)
    if tactic: w.add("%s = ANY(attack_tactics)", tactic)
    if technique_id: w.add("%s = ANY(techniques)", technique_id)
    if since: w.add("last_seen >= %s", since)
    if until: w.add("last_seen <= %s", until)
    total = _row(f"SELECT count(*) AS n FROM incidents{w.sql()}", w.params)["n"]
    items = _rows(f"SELECT {INCIDENT_COLS} FROM incidents{w.sql()} ORDER BY last_seen DESC LIMIT %s OFFSET %s",
                  [*w.params, limit, offset])
    return {"total": total, "limit": limit, "offset": offset, "items": items,
            "tactic_ids": TACTIC_IDS}


@router.get("/incidents/{incident_id}")
def get_incident(incident_id: UUID):
    inc = _row("SELECT *, (analysis IS NOT NULL) AS has_analysis FROM incidents WHERE id = %s", (incident_id,))
    if not inc:
        raise HTTPException(404, "incident not found")
    inc.pop("analysis_raw", None)
    inc["alerts"] = _rows(f"SELECT {ALERT_COLS} FROM alerts WHERE incident_id = %s ORDER BY first_seen",
                          (incident_id,))
    return inc


@router.get("/incidents/{incident_id}/analysis")
def get_incident_analysis(incident_id: UUID):
    row = _row("""SELECT id, status AS incident_status, analysis_status, analysis_error,
                         analysis_attempts, analysis_next_attempt_at, analysis, updated_at
                  FROM incidents WHERE id = %s""", (incident_id,))
    if not row:
        raise HTTPException(404, "incident not found")
    return row


@router.post("/incidents/{incident_id}/analysis", status_code=202)
@router.post("/incidents/{incident_id}/analysis/retry", status_code=202, include_in_schema=False)
def request_incident_analysis(incident_id: UUID):
    row = _row("""UPDATE incidents SET analysis_status = 'pending', analyzed_signature = NULL,
                    analysis_attempts = 0, analysis_started_at = NULL, analysis_next_attempt_at = NULL,
                    analysis_error = NULL, analysis = NULL, analysis_raw = NULL, updated_at = now()
                  WHERE id = %s AND status IN ('open','investigating') AND analysis_status <> 'running'
                  RETURNING id, analysis_status, updated_at""", (incident_id,))
    if row:
        return {**row, "queued": True}
    incident = _row("SELECT status, analysis_status FROM incidents WHERE id = %s", (incident_id,))
    if not incident:
        raise HTTPException(404, "incident not found")
    if incident["analysis_status"] == "running":
        raise HTTPException(409, "incident analysis is already running")
    raise HTTPException(409, "analysis can only be queued for an open or investigating incident")


@router.get("/rag/status")
def rag_status():
    with get_pool().connection() as conn:
        vector_enabled = conn.execute(
            "SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') AS enabled"
        ).fetchone()["enabled"]
        table_exists = conn.execute(
            "SELECT to_regclass('attack_knowledge') IS NOT NULL AS ready"
        ).fetchone()["ready"]
        stats = {"knowledge_chunks": 0, "techniques": 0, "embedding_models": []}
        if table_exists:
            row = conn.execute("""
                SELECT count(*) AS knowledge_chunks,
                       count(DISTINCT technique_id) AS techniques,
                       COALESCE(array_agg(DISTINCT embedding_model)
                           FILTER (WHERE embedding_model IS NOT NULL), '{}') AS embedding_models
                FROM attack_knowledge
            """).fetchone()
            stats = row
    return {
        "knowledge_ready": bool(vector_enabled and table_exists and stats["knowledge_chunks"] > 0),
        "pgvector_enabled": vector_enabled,
        "knowledge_table_exists": table_exists,
        **stats,
        "llm_configured": bool(
            os.getenv("RAG_LLM_BASE_URL")
            and os.getenv("RAG_LLM_MODEL")
            and os.getenv("RAG_LLM_API_KEY")
        ),
    }


@router.get("/incidents/{incident_id}/events")
def incident_events(incident_id: UUID, include_raw: bool = False,
                    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    where = "e.id IN (SELECT unnest(event_ids) FROM alerts WHERE incident_id = %s)"
    total = _row("SELECT count(DISTINCT x) AS n FROM alerts, unnest(event_ids) x WHERE incident_id = %s",
                 (incident_id,))["n"]
    items = _rows(_events_query(where, include_raw), [incident_id, limit, offset])
    return {"total": total, "limit": limit, "offset": offset, "items": items}


class StatusBody(BaseModel):
    status: Literal["open", "investigating", "contained", "closed", "false_positive"]
    note: Optional[str] = Field(None, max_length=4000)


class FeedbackBody(BaseModel):
    note: str = Field(min_length=1, max_length=4000)


@router.post("/incidents/{incident_id}/status")
def set_status(incident_id: UUID, body: StatusBody):
    note = f"[{body.status}] {body.note}" if body.note else None
    row = _row("""UPDATE incidents SET status = %s, updated_at = now(),
                    analyst_feedback = CASE WHEN %s::text IS NULL THEN analyst_feedback
                        ELSE COALESCE(analyst_feedback || E'\\n', '') || %s::text END
                  WHERE id = %s RETURNING id, status""", (body.status, note, note, incident_id))
    if not row:
        raise HTTPException(404, "incident not found")
    return row


@router.post("/incidents/{incident_id}/feedback")
def add_feedback(incident_id: UUID, body: FeedbackBody):
    row = _row("""UPDATE incidents SET updated_at = now(),
                    analyst_feedback = COALESCE(analyst_feedback || E'\\n', '') || %s
                  WHERE id = %s RETURNING id, analyst_feedback""", (body.note, incident_id))
    if not row:
        raise HTTPException(404, "incident not found")
    return row


# ---------------------------------------------------------- coverage / summary
@router.get("/attack/coverage")
def attack_coverage(days: int = Query(30, ge=1, le=365)):
    """Observed technique counts for the ATT&CK matrix heatmap."""
    techniques = _rows("""
        SELECT technique_id, max(technique_name) AS technique_name, max(tactic) AS tactic,
               count(*) AS alerts, sum(hit_count)::int AS hits,
               max(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS max_severity_rank,
               max(last_seen) AS last_seen
        FROM alerts
        WHERE technique_id IS NOT NULL AND last_seen >= now() - make_interval(days => %s)
        GROUP BY technique_id ORDER BY hits DESC""", (days,))
    return {"days": days,
            "tactics": [{"slug": t, "id": TACTIC_IDS[t]} for t in TACTIC_ORDER],
            "techniques": techniques}


@router.get("/stats/summary")
def summary():
    return {
        "open_incidents_by_severity": {r["severity"]: r["n"] for r in _rows(
            "SELECT severity, count(*) AS n FROM incidents WHERE status IN ('open','investigating') GROUP BY 1")},
        "alerts_last_24h_by_severity": {r["severity"]: r["n"] for r in _rows(
            "SELECT severity, count(*) AS n FROM alerts WHERE last_seen >= now() - interval '24 hours' GROUP BY 1")},
        "top_rules_7d": _rows("""SELECT rule_id, max(rule_name) AS rule_name, count(*) AS alerts
                                 FROM alerts WHERE last_seen >= now() - interval '7 days'
                                 GROUP BY 1 ORDER BY alerts DESC LIMIT 10"""),
        "events": _row("SELECT count(*) AS total, max(timestamp) AS latest_event, max(ingested_at) AS latest_ingest FROM events"),
    }


@router.get("/rules")
def list_rules():
    return [r.meta() for r in build_rules(Settings.from_env())]


@router.post("/detection/run")
def run_detection():
    """Run one detection + correlation cycle now (dev/testing). Protect with auth in production."""
    s, pool = Settings.from_env(), get_pool()
    return {"detection": DetectionEngine(pool, s).run_once(), "correlation": Correlator(pool, s).run_once()}


# ------------------------------------------------------------------- websocket
@router.websocket("/ws/incidents")
async def ws_incidents(ws: WebSocket, poll_seconds: float = 5.0):
    """Pushes new/updated incidents. Polls `updated_at`; swap for LISTEN/NOTIFY or Redis pub/sub at scale."""
    await ws.accept()
    last = datetime.now(timezone.utc)
    try:
        while True:
            rows = await asyncio.to_thread(
                _rows, f"SELECT {INCIDENT_COLS} FROM incidents WHERE updated_at > %s ORDER BY updated_at", (last,))
            for r in rows:
                await ws.send_json(jsonable_encoder({"type": "incident", "data": r}))
                last = max(last, r["updated_at"])
            await asyncio.sleep(poll_seconds)
    except WebSocketDisconnect:
        pass
