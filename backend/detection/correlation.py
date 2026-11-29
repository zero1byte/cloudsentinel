"""Correlation: group alerts into incidents (PDF Step 3).

Grouping : alerts sharing a user / ip / instance whose time ranges are within
           CORR_WINDOW_MINUTES of each other (transitive).
Ordering : tactics sorted in kill-chain order.
Severity : max alert severity; >=2 tactics -> one level up; any critical -> critical;
           >=3 tactics -> at least high.
`cluster_alerts` and `summarize` are pure functions (unit-tested without a DB).
"""
from __future__ import annotations

import hashlib
import logging
from collections import Counter, defaultdict
from datetime import timedelta

from psycopg.types.json import Jsonb

from .config import Settings
from .db import ConnectionPool
from .mitre import RANK_SEVERITY, SEVERITY_RANK, tactic_index

log = logging.getLogger("detection.correlation")

FETCH_SQL = """
    SELECT a.id, a.rule_id, a.rule_name, a.technique_id, a.technique_name, a.tactic,
           a.severity, a.entity, a.first_seen, a.last_seen, a.hit_count, a.incident_id
    FROM alerts a LEFT JOIN incidents i ON i.id = a.incident_id
    WHERE (a.last_seen >= now() - make_interval(hours => %s) OR i.id IS NOT NULL)
      AND (i.id IS NULL OR i.status NOT IN ('closed', 'false_positive'))
"""


def entity_keys(entity: dict) -> list[tuple]:
    return [(k, v) for k, v in (entity or {}).items() if v]


def cluster_alerts(alerts: list[dict], window_minutes: int) -> list[list[dict]]:
    parent = {a["id"]: a["id"] for a in alerts}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    gap = timedelta(minutes=window_minutes)
    by_key: dict[tuple, list[dict]] = defaultdict(list)
    for a in alerts:
        for k in entity_keys(a["entity"]):
            by_key[k].append(a)
    for group in by_key.values():
        group.sort(key=lambda a: a["first_seen"])
        anchor, seg_end = group[0], group[0]["last_seen"]
        for cur in group[1:]:
            if cur["first_seen"] - seg_end <= gap:
                union(anchor["id"], cur["id"])
                seg_end = max(seg_end, cur["last_seen"])
            else:
                anchor, seg_end = cur, cur["last_seen"]
    # alerts already in the same incident stay together
    first_by_incident: dict = {}
    for a in alerts:
        if a["incident_id"]:
            union(first_by_incident.setdefault(a["incident_id"], a["id"]), a["id"])

    comps: dict = defaultdict(list)
    for a in alerts:
        comps[find(a["id"])].append(a)
    return list(comps.values())


def summarize(cluster: list[dict]) -> dict:
    tactics = sorted({a["tactic"] for a in cluster if a["tactic"]}, key=tactic_index)
    techniques = sorted({a["technique_id"] for a in cluster if a["technique_id"]})
    base_rank = max(SEVERITY_RANK[a["severity"]] for a in cluster)
    rank = base_rank
    if len(tactics) >= 2:
        rank = min(rank + 1, 4)
    if base_rank == 4:
        rank = 4
    if len(tactics) >= 3:
        rank = max(rank, 3)

    ent = {"users": set(), "ips": set(), "instances": set()}
    for a in cluster:
        e = a["entity"] or {}
        if e.get("user"): ent["users"].add(e["user"])
        if e.get("ip"): ent["ips"].add(e["ip"])
        if e.get("instance"): ent["instances"].add(e["instance"])
    entity = {k: sorted(v)[:20] for k, v in ent.items()}

    who = (entity["users"] or entity["ips"] or entity["instances"] or ["unknown"])[0]
    if len(cluster) == 1:
        title = f"{cluster[0]['rule_name']} ({who})"
    else:
        stages = " \u2192 ".join(t.replace("-", " ").title() for t in tactics) or "Multiple alerts"
        title = f"{stages} involving {who}"

    sev = RANK_SEVERITY[rank]
    sig_basis = ",".join(sorted(str(a["id"]) for a in cluster)) + "|" + sev
    return {
        "title": title[:200], "severity": sev, "base_rank": base_rank,
        "attack_tactics": tactics, "techniques": techniques, "entity": entity,
        "first_seen": min(a["first_seen"] for a in cluster),
        "last_seen": max(a["last_seen"] for a in cluster),
        "alert_count": len(cluster),
        "signature": hashlib.sha1(sig_basis.encode()).hexdigest(),
    }


class Correlator:
    def __init__(self, pool: ConnectionPool, settings: Settings):
        self.pool = pool
        self.s = settings
        self.min_single_rank = SEVERITY_RANK.get(settings.incident_min_single_severity, 3)

    def run_once(self) -> dict:
        stats: Counter = Counter()
        with self.pool.connection() as conn:
            alerts = conn.execute(FETCH_SQL, (self.s.corr_lookback_hours,)).fetchall()
            stats["alerts_considered"] = len(alerts)
            for cluster in cluster_alerts(alerts, self.s.corr_window_minutes):
                info = summarize(cluster)
                if len(cluster) < 2 and info["base_rank"] < self.min_single_rank:
                    continue    # a lone low-severity alert is not an incident
                with conn.transaction():
                    self._persist(conn, cluster, info, stats)
        log.info("correlation cycle: %s", dict(stats))
        return dict(stats)

    def _persist(self, conn, cluster: list[dict], info: dict, stats: Counter) -> None:
        alert_ids = [a["id"] for a in cluster]
        existing = list({a["incident_id"] for a in cluster if a["incident_id"]})
        if existing:
            rows = conn.execute("SELECT id FROM incidents WHERE id = ANY(%s) ORDER BY created_at",
                                (existing,)).fetchall()
            primary, others = rows[0]["id"], [r["id"] for r in rows[1:]]
            if others:                              # merge duplicates into the oldest incident
                conn.execute("UPDATE alerts SET incident_id = %s WHERE incident_id = ANY(%s)", (primary, others))
                conn.execute("UPDATE incidents SET status = 'closed', updated_at = now(), "
                             "analyst_feedback = COALESCE(analyst_feedback || E'\\n', '') || %s "
                             "WHERE id = ANY(%s)", (f"Merged into {primary}", others))
                stats["incidents_merged"] += len(others)
            updated = conn.execute("""
                UPDATE incidents SET
                    title = CASE WHEN signature IS DISTINCT FROM %(signature)s OR analysis IS NULL
                                 THEN %(title)s ELSE title END,
                    severity = %(severity)s, attack_tactics = %(tactics)s::text[],
                    techniques = %(techniques)s::text[], entity = %(entity)s,
                    first_seen = %(first_seen)s, last_seen = %(last_seen)s,
                    alert_count = %(alert_count)s, signature = %(signature)s,
                    analyzed_signature = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                              THEN NULL ELSE analyzed_signature END,
                    analysis = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                    THEN NULL ELSE analysis END,
                    analysis_raw = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                        THEN NULL ELSE analysis_raw END,
                    analysis_status = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                           THEN 'pending' ELSE analysis_status END,
                    analysis_started_at = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                               THEN NULL ELSE analysis_started_at END,
                    analysis_attempts = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                             THEN 0 ELSE analysis_attempts END,
                    analysis_next_attempt_at = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                                    THEN NULL ELSE analysis_next_attempt_at END,
                    analysis_error = CASE WHEN signature IS DISTINCT FROM %(signature)s
                                          THEN NULL ELSE analysis_error END,
                    updated_at = now()
                WHERE id = %(id)s AND (signature IS DISTINCT FROM %(signature)s
                                       OR last_seen IS DISTINCT FROM %(last_seen)s
                                       OR alert_count IS DISTINCT FROM %(alert_count)s
                                       OR severity IS DISTINCT FROM %(severity)s)
                RETURNING id
            """, self._params(info, primary)).fetchone()
            if updated:
                stats["incidents_updated"] += 1
        else:
            primary = conn.execute("""
                INSERT INTO incidents (title, severity, attack_tactics, techniques, entity,
                                       first_seen, last_seen, alert_count, signature)
                VALUES (%(title)s, %(severity)s, %(tactics)s::text[], %(techniques)s::text[],
                        %(entity)s, %(first_seen)s, %(last_seen)s, %(alert_count)s, %(signature)s)
                RETURNING id
            """, self._params(info, None)).fetchone()["id"]
            stats["incidents_created"] += 1
            log.info("NEW INCIDENT %s [%s] %s", primary, info["severity"], info["title"])
        conn.execute("UPDATE alerts SET incident_id = %s WHERE id = ANY(%s) AND incident_id IS DISTINCT FROM %s",
                     (primary, alert_ids, primary))

    @staticmethod
    def _params(info: dict, incident_id) -> dict:
        return {
            "id": incident_id, "title": info["title"], "severity": info["severity"],
            "tactics": info["attack_tactics"], "techniques": info["techniques"],
            "entity": Jsonb(info["entity"]), "first_seen": info["first_seen"],
            "last_seen": info["last_seen"], "alert_count": info["alert_count"],
            "signature": info["signature"],
        }
