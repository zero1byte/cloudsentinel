"""Detection engine: runs rules over `events` and upserts rows into `alerts`.

* EventRules      scan only events NEW since the last run (events.seq watermark).
* ThresholdRules  re-aggregate the last DETECT_LOOKBACK_MINUTES of event time every
                  cycle (so late-arriving S3 logs are still caught). Re-evaluation is
                  idempotent: alerts are upserted on `dedup_key` = rule|entity|bucket.
                  Two staggered window grids are used so a burst that straddles one
                  grid's boundary still lands fully inside the other.
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Optional

from psycopg.types.json import Jsonb

from .config import Settings
from .db import ConnectionPool
from .rules import build_rules
from .rules.base import ENTITY_KEY, EventRule, Rule, ThresholdRule

log = logging.getLogger("detection.engine")
EVENT_CAP = 200   # max event ids stored per alert

EVENT_BATCH_SQL = """
    SELECT id, seq, source, timestamp, event_action, event_outcome, user_name,
           host(source_ip) AS source_ip, instance_id, raw
    FROM events WHERE seq > %s ORDER BY seq LIMIT %s
"""

UPSERT_SQL = """
    INSERT INTO alerts (dedup_key, rule_id, rule_name, description, technique_id, technique_name,
                        tactic, severity, confidence, event_ids, hit_count, entity, details,
                        first_seen, last_seen)
    VALUES (%(dedup_key)s, %(rule_id)s, %(rule_name)s, %(description)s, %(technique_id)s,
            %(technique_name)s, %(tactic)s, %(severity)s, %(confidence)s, %(event_ids)s,
            %(hit_count)s, %(entity)s, %(details)s, %(first_seen)s, %(last_seen)s)
    ON CONFLICT (dedup_key) DO UPDATE SET
        event_ids  = (SELECT COALESCE(array_agg(x), '{}'::uuid[])
                      FROM (SELECT DISTINCT x FROM unnest(alerts.event_ids || EXCLUDED.event_ids) x
                            LIMIT %(cap)s) s),
        hit_count  = CASE WHEN %(additive)s THEN alerts.hit_count + EXCLUDED.hit_count
                          ELSE GREATEST(alerts.hit_count, EXCLUDED.hit_count) END,
        first_seen = LEAST(alerts.first_seen, EXCLUDED.first_seen),
        last_seen  = GREATEST(alerts.last_seen, EXCLUDED.last_seen),
        details    = EXCLUDED.details,
        updated_at = now()
    WHERE %(additive)s
       OR EXCLUDED.last_seen > alerts.last_seen
       OR EXCLUDED.hit_count > alerts.hit_count
    RETURNING (xmax = 0) AS inserted
"""


def entity_hash(entity: dict) -> str:
    return hashlib.sha1(json.dumps(entity, sort_keys=True).encode()).hexdigest()[:16]


class DetectionEngine:
    def __init__(self, pool: ConnectionPool, settings: Settings, rules: Optional[list[Rule]] = None):
        self.pool = pool
        self.s = settings
        all_rules = rules if rules is not None else build_rules(settings)
        self.event_rules = [r for r in all_rules if isinstance(r, EventRule) and r.enabled]
        self.threshold_rules = [r for r in all_rules if isinstance(r, ThresholdRule) and r.enabled]
        log.info("loaded %d event rules, %d threshold rules (disabled: %s)",
                 len(self.event_rules), len(self.threshold_rules),
                 [r.id for r in all_rules if not r.enabled] or "none")

    # ------------------------------------------------------------------ public
    def run_once(self) -> dict:
        t0 = time.perf_counter()
        stats: Counter = Counter()
        self._run_event_rules(stats)
        self._run_threshold_rules(stats)
        stats["seconds"] = round(time.perf_counter() - t0, 2)
        log.info("detection cycle: %s", dict(stats))
        return dict(stats)

    # ------------------------------------------------------------ event rules
    def _watermark(self, conn) -> int:
        row = conn.execute("SELECT value FROM detection_state WHERE name = 'events_seq'").fetchone()
        if row:
            return row["value"]
        start = 0
        if self.s.start_from == "now":
            start = conn.execute("SELECT COALESCE(max(seq), 0) AS m FROM events").fetchone()["m"]
        conn.execute("INSERT INTO detection_state (name, value) VALUES ('events_seq', %s) "
                     "ON CONFLICT (name) DO NOTHING", (start,))
        log.info("watermark initialised at seq=%d (start_from=%s)", start, self.s.start_from)
        return start

    def _run_event_rules(self, stats: Counter) -> None:
        if not self.event_rules:
            return
        with self.pool.connection() as conn:
            wm = self._watermark(conn)
            while True:
                rows = conn.execute(EVENT_BATCH_SQL, (wm, self.s.event_batch_size)).fetchall()
                if not rows:
                    break
                pending: dict[str, dict] = {}
                for ev in rows:
                    for rule in self.event_rules:
                        if ev["source"] not in rule.sources:
                            continue
                        try:
                            matched = rule.predicate(ev)
                        except Exception:
                            stats["rule_errors"] += 1
                            log.exception("rule %s crashed on event %s", rule.id, ev["id"])
                            continue
                        if matched:
                            log.debug("rule %s matched event %s (%s)", rule.id, ev["id"], ev["event_action"])
                            self._collect_event_hit(pending, rule, ev)
                wm = rows[-1]["seq"]
                with conn.transaction():
                    for alert in pending.values():
                        self._upsert(conn, alert, additive=True, stats=stats)
                    conn.execute("UPDATE detection_state SET value = %s, updated_at = now() "
                                 "WHERE name = 'events_seq'", (wm,))
                stats["events_scanned"] += len(rows)

    @staticmethod
    def _collect_event_hit(pending: dict, rule: EventRule, ev: dict) -> None:
        entity = {k: v for k, v in (("user", ev["user_name"]), ("ip", ev["source_ip"]),
                                    ("instance", ev["instance_id"])) if v}
        ts: datetime = ev["timestamp"]
        width = rule.bucket_minutes * 60
        bucket = int(ts.timestamp() // width) * width
        key = f"{rule.id}|{entity_hash(entity)}|{bucket}"
        a = pending.get(key)
        if a is None:
            pending[key] = {
                "rule": rule, "dedup_key": key, "entity": entity, "event_ids": [ev["id"]],
                "hit_count": 1, "first_seen": ts, "last_seen": ts, "details": {},
            }
        else:
            if len(a["event_ids"]) < EVENT_CAP:
                a["event_ids"].append(ev["id"])
            a["hit_count"] += 1
            a["first_seen"] = min(a["first_seen"], ts)
            a["last_seen"] = max(a["last_seen"], ts)

    # -------------------------------------------------------- threshold rules
    def _threshold_sql(self, r: ThresholdRule) -> str:
        grp = "host(source_ip)" if r.group_by == "source_ip" else r.group_by
        metric = f"count(DISTINCT {r.distinct})" if r.distinct else "count(*)"
        w, half = int(r.window_seconds), int(r.window_seconds) // 2
        return f"""
            SELECT {grp} AS entity_value,
                   floor((extract(epoch FROM timestamp) - o.shift) / {w}) * {w} + o.shift AS bucket,
                   {metric} AS hits,
                   min(timestamp) AS first_seen, max(timestamp) AS last_seen,
                   (array_agg(id ORDER BY timestamp))[1:{EVENT_CAP}] AS event_ids
            FROM events CROSS JOIN (VALUES (0), ({half})) AS o(shift)
            WHERE timestamp >= now() - interval '{int(self.s.lookback_minutes)} minutes'
              AND ({r.where})
              AND {grp} IS NOT NULL
            GROUP BY 1, 2
            HAVING {metric} >= {int(r.threshold)}
        """

    def _run_threshold_rules(self, stats: Counter) -> None:
        with self.pool.connection() as conn:
            for rule in self.threshold_rules:
                try:
                    rows = conn.execute(self._threshold_sql(rule)).fetchall()
                except Exception:
                    stats["rule_errors"] += 1
                    log.exception("threshold rule %s failed", rule.id)
                    continue
                if not rows:
                    continue
                merged: dict[str, dict] = {}
                key_name = ENTITY_KEY[rule.group_by]
                for row in rows:
                    entity = {key_name: row["entity_value"]}
                    dedup_w = rule.dedup_minutes * 60
                    bucket = int(row["first_seen"].timestamp() // dedup_w) * dedup_w
                    key = f"{rule.id}|{entity_hash(entity)}|{bucket}"
                    m = merged.get(key)
                    if m is None:
                        merged[key] = {
                            "rule": rule, "dedup_key": key, "entity": entity,
                            "event_ids": list(row["event_ids"]), "hit_count": row["hits"],
                            "first_seen": row["first_seen"], "last_seen": row["last_seen"],
                            "details": {"hits": row["hits"], "threshold": rule.threshold,
                                        "window_seconds": rule.window_seconds,
                                        "distinct": bool(rule.distinct)},
                        }
                    else:   # both window grids saw the same burst
                        m["event_ids"] = list(dict.fromkeys(m["event_ids"] + list(row["event_ids"])))[:EVENT_CAP]
                        m["hit_count"] = max(m["hit_count"], row["hits"])
                        m["first_seen"] = min(m["first_seen"], row["first_seen"])
                        m["last_seen"] = max(m["last_seen"], row["last_seen"])
                        m["details"]["hits"] = m["hit_count"]
                with conn.transaction():
                    for alert in merged.values():
                        self._upsert(conn, alert, additive=False, stats=stats)

    # ------------------------------------------------------------------ upsert
    def _upsert(self, conn, a: dict, additive: bool, stats: Counter) -> None:
        r: Rule = a["rule"]
        row = conn.execute(UPSERT_SQL, {
            "dedup_key": a["dedup_key"], "rule_id": r.id, "rule_name": r.name,
            "description": r.description, "technique_id": r.technique_id,
            "technique_name": r.technique_name, "tactic": r.tactic, "severity": r.severity,
            "confidence": r.confidence, "event_ids": a["event_ids"][:EVENT_CAP],
            "hit_count": a["hit_count"], "entity": Jsonb(a["entity"]),
            "details": Jsonb(a["details"]), "first_seen": a["first_seen"],
            "last_seen": a["last_seen"], "cap": EVENT_CAP, "additive": additive,
        }).fetchone()
        if row is None:
            return                      # existing alert, nothing new
        if row["inserted"]:
            stats["alerts_created"] += 1
            log.info("NEW ALERT %s [%s] %s entity=%s hits=%s", r.id, r.severity, r.name,
                     a["entity"], a["hit_count"])
        else:
            stats["alerts_updated"] += 1
            log.debug("alert updated %s entity=%s", r.id, a["entity"])
