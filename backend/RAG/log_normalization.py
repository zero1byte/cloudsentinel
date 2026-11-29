"""
log_normalization.py
====================
Log normalization layer for the AWS log-analysis platform (cloudsentinel).

Converts three raw log sources into one common schema (NormalizedEvent):

  1. VPC Flow Logs    (S3 objects, space-delimited default format)
  2. CloudTrail logs  (S3 objects, JSON gzip with a Records array)
  3. EC2 system logs  (syslog / auth.log style text lines)

Also includes the SQS ingestion loop that receives S3 event notifications,
downloads new objects, normalizes them, and batches them into PostgreSQL.

Environment variables (.env):
    SQS_LOG_EVENTS_URL   SQS queue URL
    DATABASE_URL         postgresql://user:pass@host/logs
    LOG_LEVEL            DEBUG | INFO | WARNING (default INFO)
    MAX_RECEIVE_WARN     warn loudly when a message was received this many times (default 5)

Dependencies:
    pip install boto3 pydantic "psycopg[binary]" python-dotenv

DB (one-time):
    CREATE EXTENSION IF NOT EXISTS pgcrypto;
    CREATE TABLE events (
        id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        source        TEXT NOT NULL,
        timestamp     TIMESTAMPTZ NOT NULL,
        event_action  TEXT,
        event_outcome TEXT,
        user_name     TEXT,
        source_ip     INET,
        instance_id   TEXT,
        raw           JSONB NOT NULL,
        s3_key        TEXT NOT NULL,
        ingest_hash   TEXT NOT NULL UNIQUE
    );
    CREATE INDEX idx_events_time   ON events (timestamp);
    CREATE INDEX idx_events_action ON events (event_action);
    CREATE INDEX idx_events_user   ON events (user_name);

Changes vs. the previous version
--------------------------------
* source_ip is validated: CloudTrail often reports service names such as
  "resource-explorer-2.amazonaws.com" (not an IP) -> stored as NULL, original
  value stays in `raw`. This was the root cause of the INET insert error.
* Each batch is written in its own transaction. A failure no longer leaves the
  connection in "current transaction is aborted" state.
* On batch failure we fall back to row-by-row inserts, log each bad row, and
  skip only that row instead of poisoning the whole SQS message.
* CloudTrail-Digest files are skipped intentionally (no Records array).
* Structured logging, per-object stats, SQS receive counts, timing, graceful
  Ctrl+C and reconnect with backoff.
"""

from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from functools import lru_cache
from typing import Iterable, Iterator, Optional
from urllib.parse import unquote_plus

import psycopg
from dotenv import load_dotenv
from pydantic import BaseModel, Field, field_validator

load_dotenv()

# ---------------------------------------------------------------------------
# 0. Logging setup
# ---------------------------------------------------------------------------

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s %(levelname)-7s %(name)s:%(lineno)d  %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("normalizer")
# botocore/urllib3 are very chatty at DEBUG; keep them quiet.
for noisy in ("botocore", "boto3", "urllib3", "s3transfer"):
    logging.getLogger(noisy).setLevel(logging.WARNING)

# Make the backend package directory importable for package and direct runs.
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from cloud.cloud_manager import cloud_manager  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Common normalized schema
# ---------------------------------------------------------------------------

class NormalizedEvent(BaseModel):
    """The single schema every log source is mapped into.

    `raw` always keeps the original record so analysts can drill back to
    evidence.
    """
    source: str                      # vpc_flow | cloudtrail | ec2
    timestamp: datetime
    event_action: str = "unknown"
    event_outcome: str = "success"   # success | failure | unknown
    user_name: Optional[str] = None
    source_ip: Optional[str] = None
    instance_id: Optional[str] = None
    raw: dict = Field(default_factory=dict)
    s3_key: str = ""

    @field_validator("source_ip", mode="before")
    @classmethod
    def _only_real_ips(cls, v):
        """Postgres INET only accepts IPs. CloudTrail also sends values like
        'resource-explorer-2.amazonaws.com' or 'AWS Internal' -> store NULL
        (the original stays in `raw`)."""
        if v in (None, ""):
            return None
        try:
            return str(ipaddress.ip_address(str(v).strip()))
        except ValueError:
            log.debug("non-IP source_ip dropped (kept in raw): %r", v)
            return None

    def ingest_hash(self) -> str:
        """Stable content hash for dedup across re-delivered S3 objects."""
        basis = json.dumps({
            "source": self.source,
            "ts": self.timestamp.isoformat(),
            "action": self.event_action,
            "ip": self.source_ip,
            "raw": self.raw,
        }, sort_keys=True, default=str)
        return hashlib.sha256(basis.encode()).hexdigest()


# ---------------------------------------------------------------------------
# 2. Source parsers
# ---------------------------------------------------------------------------

# 2a. VPC Flow Logs ------------------------------------------------------
VPC_FLOW_FIELDS = [
    "version", "account-id", "interface-id", "srcaddr", "dstaddr",
    "srcport", "dstport", "protocol", "packets", "bytes",
    "start", "end", "action", "log-status",
]
PROTO_NAMES = {1: "icmp", 6: "tcp", 17: "udp"}


def parse_vpc_flow_line(line: str, s3_key: str) -> Optional[NormalizedEvent]:
    parts = line.split()
    if len(parts) < len(VPC_FLOW_FIELDS):          # not a flow line
        return None
    rec = dict(zip(VPC_FLOW_FIELDS, parts))
    if rec.get("log-status") != "OK":              # header / NODATA / SKIPDATA
        log.debug("vpc_flow skipped (log-status=%s)", rec.get("log-status"))
        return None
    try:
        ts = datetime.fromtimestamp(int(rec["start"]), tz=timezone.utc)
        proto_num = int(rec.get("protocol", 0))
    except (ValueError, KeyError) as exc:
        log.debug("vpc_flow bad numeric field (%s): %r", exc, line[:200])
        return None
    return NormalizedEvent(
        source="vpc_flow",
        timestamp=ts,
        event_action="flow_" + PROTO_NAMES.get(proto_num, str(proto_num)),
        event_outcome="success" if rec.get("action") == "ACCEPT" else "failure",
        source_ip=rec.get("srcaddr") or None,
        raw={"flow": rec},
        s3_key=s3_key,
    )


# 2b. CloudTrail ---------------------------------------------------------
CLOUDTRAIL_ACTIONS = {
    "StopLogging": "logging_disabled",
    "DeleteTrail": "logging_disabled",
    "CreateTrail": "logging_created",
    "ConsoleLogin": "console_login",
    "AssumeRole": "assume_role",
    "CreateUser": "iam_user_created",
    "CreateAccessKey": "iam_key_created",
    "GetSecretValue": "secret_accessed",
    "RunInstances": "instance_started",
    "TerminateInstances": "instance_terminated",
    "AuthorizeSecurityGroupIngress": "sg_rule_added",
    "PutBucketPolicy": "bucket_policy_changed",
    "DeleteBucketPolicy": "bucket_policy_changed",
}


def _ct_user_name(record: dict) -> Optional[str]:
    ui = record.get("userIdentity", {}) or {}
    name = ui.get("userName")
    if name:
        return name
    arn = ui.get("arn", "") or ""
    return arn.split("/")[-1] or None


def _ct_instance_id(record: dict) -> Optional[str]:
    for res in record.get("resources", []) or []:
        if res.get("type") == "AWS::EC2::Instance" and str(res.get("ARN", "")).startswith("arn:aws:ec2"):
            return res["ARN"].split("/")[-1]
    return None


def parse_cloudtrail_record(record: dict, s3_key: str) -> Optional[NormalizedEvent]:
    try:
        ts = datetime.fromisoformat(record["eventTime"].replace("Z", "+00:00"))
    except (KeyError, ValueError, AttributeError) as exc:
        log.debug("cloudtrail record dropped, bad eventTime (%s)", exc)
        return None
    name = record.get("eventName", "unknown")
    failed = bool(record.get("errorCode") or record.get("errorMessage"))
    return NormalizedEvent(
        source="cloudtrail",
        timestamp=ts,
        event_action=CLOUDTRAIL_ACTIONS.get(name, name),
        event_outcome="failure" if failed else "success",
        user_name=_ct_user_name(record),
        source_ip=record.get("sourceIPAddress") or None,   # validated by model
        instance_id=_ct_instance_id(record),
        raw={"cloudtrail": record},
        s3_key=s3_key,
    )


# 2c. EC2 system logs ----------------------------------------------------
SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
AUTH_FAIL_RE = re.compile(
    r"(?:Failed password|Invalid user|authentication failure).*?(?:from|by)\s+(?P<ip>[\da-fA-F:.]+)?",
    re.I,
)
SUDO_RE = re.compile(r"(?P<user>\S+)\s*:\s+.*?COMMAND=(?P<cmd>.*)")
NGINX_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})(?:\s|$)'
)
SSH_SUCCESS_RE = re.compile(r"\b(?:Accepted (?:password|publickey)|session opened for user)\b", re.I)
EC2_INSTANCE_RE = re.compile(r"(?:^|/)(i-[0-9a-f]{8,17})(?:/|$)", re.I)
EC2_SERVICE_RE = re.compile(r"cloudsentinel_ec2_([^/]+)", re.I)


def parse_ec2_log_line(line: str, s3_key: str) -> Optional[NormalizedEvent]:
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    msg = m.group("msg")
    proc = m.group("proc").strip()
    now = datetime.now(timezone.utc)   # syslog has no year; assume current
    try:
        ts = datetime.strptime(
            f"{now.year} {m.group('month')} {m.group('day')} {m.group('time')}",
            "%Y %b %d %H:%M:%S",
        ).replace(tzinfo=timezone.utc)
    except ValueError:
        return None

    action, outcome, ip, user = "syslog", "success", None, None
    if proc in ("sshd", "sudo", "su", "login") or "password" in msg.lower():
        am = AUTH_FAIL_RE.search(msg)
        sm = SUDO_RE.search(msg)
        if am:
            action, outcome, ip = "auth_failure", "failure", am.group("ip")
        elif sm:
            action, user = "sudo_command", sm.group("user")
        elif "session opened" in msg:
            action = "session_opened"
    return NormalizedEvent(
        source="ec2",
        timestamp=ts,
        event_action=action,
        event_outcome=outcome,
        user_name=user,
        source_ip=ip,
        instance_id=m.group("host"),
        raw={"syslog_line": line.rstrip("\n"), "process": proc},
        s3_key=s3_key,
    )


def _ec2_object_context(s3_key: str) -> tuple[Optional[str], Optional[str]]:
    instance = EC2_INSTANCE_RE.search(s3_key)
    service = EC2_SERVICE_RE.search(s3_key)
    return (
        instance.group(1) if instance else None,
        service.group(1).lower() if service else None,
    )


def _parse_event_timestamp(value: object) -> Optional[datetime]:
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, (int, float)):
        epoch = value / 1000 if value > 100_000_000_000 else value
        try:
            parsed = datetime.fromtimestamp(epoch, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    elif isinstance(value, str):
        parsed = None
        for date_format in (
            None,
            "%d/%b/%Y:%H:%M:%S %z",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                parsed = (
                    datetime.fromisoformat(value.replace("Z", "+00:00"))
                    if date_format is None
                    else datetime.strptime(value, date_format)
                )
                break
            except ValueError:
                continue
        if parsed is None:
            return None
    else:
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _record_value(record: dict, *keys: str) -> object:
    for key in keys:
        value = record.get(key)
        if value is not None and value != "":
            return value
    return None


def _normalize_ec2_message(
    message: str,
    s3_key: str,
    instance_id: Optional[str],
    service: Optional[str],
    timestamp: Optional[datetime] = None,
    source_ip: Optional[str] = None,
    record: Optional[dict] = None,
) -> NormalizedEvent:
    parsed = parse_ec2_log_line(message, s3_key)
    if parsed:
        raw = {**parsed.raw, "ec2_record": record} if record else parsed.raw
        return NormalizedEvent(
            source=parsed.source,
            timestamp=parsed.timestamp,
            event_action=parsed.event_action,
            event_outcome=parsed.event_outcome,
            user_name=parsed.user_name,
            source_ip=source_ip or parsed.source_ip,
            instance_id=instance_id or parsed.instance_id,
            raw=raw,
            s3_key=s3_key,
        )

    nginx = NGINX_ACCESS_RE.match(message)
    if nginx:
        status = int(nginx.group("status"))
        raw = {"ec2_record": record, "nginx_access": message} if record else {"nginx_access": message}
        return NormalizedEvent(
            source="ec2",
            timestamp=_parse_event_timestamp(nginx.group("timestamp")) or timestamp or datetime.now(timezone.utc),
            event_action="nginx_access",
            event_outcome="failure" if status >= 400 else "success",
            source_ip=source_ip or nginx.group("ip"),
            instance_id=instance_id,
            raw=raw,
            s3_key=s3_key,
        )

    auth_failure = AUTH_FAIL_RE.search(message)
    if auth_failure:
        raw = {"ec2_record": record, "message": message} if record else {"message": message}
        return NormalizedEvent(
            source="ec2",
            timestamp=timestamp or datetime.now(timezone.utc),
            event_action="auth_failure",
            event_outcome="failure",
            source_ip=source_ip or auth_failure.group("ip"),
            instance_id=instance_id,
            raw=raw,
            s3_key=s3_key,
        )

    if SSH_SUCCESS_RE.search(message):
        raw = {"ec2_record": record, "message": message} if record else {"message": message}
        return NormalizedEvent(
            source="ec2",
            timestamp=timestamp or datetime.now(timezone.utc),
            event_action="ssh_login",
            event_outcome="success",
            source_ip=source_ip,
            instance_id=instance_id,
            raw=raw,
            s3_key=s3_key,
        )

    raw = {"ec2_record": record, "message": message} if record else {"message": message}
    return NormalizedEvent(
        source="ec2",
        timestamp=timestamp or datetime.now(timezone.utc),
        event_action="nginx_access" if service and "nginx" in service else "ec2_log",
        event_outcome="unknown",
        source_ip=source_ip,
        instance_id=instance_id,
        raw=raw,
        s3_key=s3_key,
    )


def _normalize_ec2_json_record(
    record: object,
    s3_key: str,
    instance_id: Optional[str],
    service: Optional[str],
) -> Iterator[NormalizedEvent]:
    if isinstance(record, list):
        for item in record:
            yield from _normalize_ec2_json_record(item, s3_key, instance_id, service)
        return

    if isinstance(record, str):
        for line in record.splitlines():
            if line.strip():
                yield _normalize_ec2_message(line, s3_key, instance_id, service)
        return

    if not isinstance(record, dict):
        return

    for collection_key in ("Records", "records", "events", "logEvents", "logs"):
        items = record.get(collection_key)
        if isinstance(items, list):
            for item in items:
                yield from _normalize_ec2_json_record(item, s3_key, instance_id, service)
            return

    event_time = _parse_event_timestamp(
        _record_value(record, "timestamp", "@timestamp", "time", "datetime", "eventTime", "time_local")
    )
    event_ip = _record_value(
        record, "source_ip", "sourceIp", "remote_addr", "remoteAddress", "client_ip", "clientIp", "srcaddr"
    )
    message = _record_value(record, "message", "log", "line", "msg", "log_message")
    if isinstance(message, (dict, list)):
        yield from _normalize_ec2_json_record(message, s3_key, instance_id, service)
        return
    if isinstance(message, str):
        event = _normalize_ec2_message(
            message, s3_key, instance_id, service, event_time,
            str(event_ip) if event_ip is not None else None, record,
        )
        if event.event_action == "nginx_access" and event.event_outcome == "unknown":
            status_value = _record_value(record, "status", "status_code", "statusCode")
            try:
                status = int(status_value) if status_value is not None else None
            except (TypeError, ValueError):
                status = None
            if status is not None:
                event = event.model_copy(
                    update={"event_outcome": "failure" if status >= 400 else "success"}
                )
        yield event
        return

    request = _record_value(record, "request", "request_uri", "requestUri", "httpRequest")
    status_value = _record_value(record, "status", "status_code", "statusCode")
    is_nginx_record = bool(service and "nginx" in service) or request is not None or status_value is not None
    if is_nginx_record:
        try:
            status = int(status_value) if status_value is not None else None
        except (TypeError, ValueError):
            status = None
        outcome = "failure" if status is not None and status >= 400 else "success" if status is not None else "unknown"
        yield NormalizedEvent(
            source="ec2",
            timestamp=event_time or datetime.now(timezone.utc),
            event_action="nginx_access",
            event_outcome=outcome,
            source_ip=str(event_ip) if event_ip is not None else None,
            instance_id=instance_id,
            raw={"ec2_record": record},
            s3_key=s3_key,
        )
        return

    action = _record_value(record, "event_action", "eventAction", "action", "event_type", "eventType")
    outcome_value = _record_value(record, "event_outcome", "eventOutcome", "outcome")
    outcome = str(outcome_value).lower() if outcome_value is not None else "unknown"
    if outcome in ("failure", "failed", "error", "denied", "blocked", "false"):
        outcome = "failure"
    elif outcome in ("success", "succeeded", "ok", "passed", "true"):
        outcome = "success"
    else:
        outcome = "unknown"
    if isinstance(action, str) and action:
        event_action = action.strip().lower().replace(" ", "_")
        if event_action in ("auth_failure", "ssh_auth_failure", "login_failed", "failed_login"):
            event_action, outcome = "auth_failure", "failure"
    else:
        event_action = "ec2_log"
    yield NormalizedEvent(
        source="ec2",
        timestamp=event_time or datetime.now(timezone.utc),
        event_action=event_action,
        event_outcome=outcome,
        source_ip=str(event_ip) if event_ip is not None else None,
        instance_id=instance_id,
        raw={"ec2_record": record},
        s3_key=s3_key,
    )


def normalize_ec2_log_object(text: str, s3_key: str) -> Iterator[NormalizedEvent]:
    """Normalize compressed or plain EC2 text, JSON, or JSON-lines log objects."""
    instance_id, service = _ec2_object_context(s3_key)
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    else:
        yield from _normalize_ec2_json_record(payload, s3_key, instance_id, service)
        return

    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            yield _normalize_ec2_message(line, s3_key, instance_id, service)
        else:
            yield from _normalize_ec2_json_record(record, s3_key, instance_id, service)


# ---------------------------------------------------------------------------
# 3. Router: S3 object -> stream of NormalizedEvents
# ---------------------------------------------------------------------------

def normalize_s3_object(key: str, body: bytes) -> Iterator[NormalizedEvent]:
    """Dispatch on the object key/content. Adjust to your bucket layout."""
    lower = key.lower()

    # CloudTrail digest files are integrity checksums, not events.
    if "cloudtrail-digest" in lower:
        log.debug("skipping CloudTrail digest file: %s", key)
        return

    if lower.endswith(".gz"):
        body = gzip.decompress(body)
    text = body.decode("utf-8", errors="replace")

    if lower.startswith(("ec2/", "simulated/ec2/")):
        yield from normalize_ec2_log_object(text, key)
        return

    # CloudTrail deliverables are JSON with a Records array
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("Records"), list):
        log.debug("cloudtrail object %s: %d records", key, len(payload["Records"]))
        for rec in payload["Records"]:
            if ev := parse_cloudtrail_record(rec, key):
                yield ev
        return

    if "flowlogs" in lower or key.endswith(".log") or key.endswith(".log.gz"):
        for line in text.splitlines():
            ev = parse_vpc_flow_line(line, key) or parse_ec2_log_line(line, key)
            if ev:
                yield ev
        return

    log.warning("no parser matched for s3 key: %s", key)


# ---------------------------------------------------------------------------
# 4. Postgres writer (batched, idempotent, isolates bad rows)
# ---------------------------------------------------------------------------

INSERT_SQL = """
    INSERT INTO events (source, timestamp, event_action, event_outcome,
                        user_name, source_ip, instance_id, raw, s3_key, ingest_hash)
    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
    ON CONFLICT (ingest_hash) DO NOTHING
"""


def _row(ev: NormalizedEvent) -> tuple:
    # Postgres JSONB rejects NUL characters; strip them defensively.
    raw_json = json.dumps(ev.raw, default=str).replace("\\u0000", "")
    return (
        ev.source, ev.timestamp, ev.event_action, ev.event_outcome,
        ev.user_name, ev.source_ip, ev.instance_id,
        raw_json, ev.s3_key, ev.ingest_hash(),
    )


def write_events(conn: psycopg.Connection,
                 events: Iterable[NormalizedEvent]) -> tuple[int, int, int]:
    """Insert events. Returns (inserted, duplicates_or_unknown, failed_rows).

    Fast path: one transaction for the whole batch.
    Fallback: if the batch fails, retry row by row so one bad row doesn't
    take the whole message down. The connection must be autocommit=True so
    `conn.transaction()` controls BEGIN/COMMIT/ROLLBACK itself.
    """
    rows = [_row(ev) for ev in events]
    if not rows:
        return 0, 0, 0

    try:
        with conn.transaction():
            with conn.cursor() as cur:
                cur.executemany(INSERT_SQL, rows)
                inserted = cur.rowcount if cur.rowcount >= 0 else len(rows)
        return inserted, len(rows) - inserted, 0
    except psycopg.Error as exc:
        log.warning("batch insert failed (%d rows): %s -- retrying row by row",
                    len(rows), str(exc).splitlines()[0])

    inserted = failed = 0
    for row in rows:
        try:
            with conn.transaction():             # savepoint-like isolation
                with conn.cursor() as cur:
                    cur.execute(INSERT_SQL, row)
                    inserted += max(cur.rowcount, 0)
        except psycopg.Error as exc:
            failed += 1
            log.error(
                "BAD ROW skipped | source=%s action=%s ip=%r user=%r s3_key=%s | %s",
                row[0], row[2], row[5], row[4], row[8], str(exc).splitlines()[0],
            )
    return inserted, len(rows) - inserted - failed, failed


# ---------------------------------------------------------------------------
# 5. SQS ingestion loop (S3 event notifications -> normalize -> DB)
# ---------------------------------------------------------------------------

QUEUE_URL = os.getenv("SQS_LOG_EVENTS_URL")
DB_DSN = os.getenv("DATABASE_URL")
MAX_RECEIVE_WARN = int(os.getenv("MAX_RECEIVE_WARN", "5"))

@lru_cache(maxsize=1)
def _aws_clients():
    return (
        cloud_manager.get_aws_client(service_name="s3", region="us-east-1"),
        cloud_manager.get_aws_client(service_name="sqs", region="us-east-1"),
    )


def extract_s3_keys_from_message(msg_body: str) -> list[tuple[str, str]]:
    """S3 -> SQS notification payload may be flat or SNS-wrapped."""
    body = json.loads(msg_body)
    if "Records" in body:
        recs = body["Records"]
    elif "Message" in body:                  # SNS-wrapped notification
        recs = json.loads(body["Message"]).get("Records", [])
    else:
        log.debug("message has no Records/Message (test event?): %.200s", msg_body)
        return []
    out = []
    for r in recs:
        if r.get("eventSource") == "aws:s3":
            bucket = r["s3"]["bucket"]["name"]
            key = unquote_plus(r["s3"]["object"]["key"])
            out.append((bucket, key))
    return out


def process_batch(conn: psycopg.Connection) -> Counter:
    """Poll one SQS batch, normalize, persist. Returns stats."""
    stats: Counter = Counter()
    s3_client, sqs_client = _aws_clients()
    resp = sqs_client.receive_message(
        QueueUrl=QUEUE_URL,
        MaxNumberOfMessages=10,
        WaitTimeSeconds=10,                              # long polling
        AttributeNames=["ApproximateReceiveCount"],
    )
    messages = resp.get("Messages", [])
    if not messages:
        log.debug("queue empty")
        return stats
    log.info("received %d SQS message(s)", len(messages))

    for msg in messages:
        t0 = time.perf_counter()
        receives = int(msg.get("Attributes", {}).get("ApproximateReceiveCount", 1))
        if receives >= MAX_RECEIVE_WARN:
            log.error("message %s received %d times -- likely poison message "
                      "(configure a DLQ with maxReceiveCount)",
                      msg["MessageId"], receives)
        try:
            for bucket, key in extract_s3_keys_from_message(msg["Body"]):
                log.debug("fetching s3://%s/%s", bucket, key)
                obj = s3_client.get_object(Bucket=bucket, Key=key)
                raw_bytes = obj["Body"].read()

                events = list(normalize_s3_object(key, raw_bytes))
                by_source = Counter(e.source for e in events)
                inserted, dupes, failed = write_events(conn, events)

                stats["objects"] += 1
                stats["parsed"] += len(events)
                stats["inserted"] += inserted
                stats["duplicates"] += dupes
                stats["failed_rows"] += failed
                log.info("%s | bytes=%d parsed=%d %s inserted=%d dup=%d failed=%d",
                         key.rsplit("/", 1)[-1], len(raw_bytes), len(events),
                         dict(by_source), inserted, dupes, failed)

            sqs_client.delete_message(QueueUrl=QUEUE_URL,
                                      ReceiptHandle=msg["ReceiptHandle"])
            log.debug("message %s done in %.2fs", msg["MessageId"],
                      time.perf_counter() - t0)
        except psycopg.OperationalError:
            raise                                         # connection issue -> reconnect in main()
        except Exception:
            stats["message_errors"] += 1
            log.exception("failed processing message %s (receive #%d); "
                          "leaving in queue for retry", msg["MessageId"], receives)
            # Not deleted: it reappears after the visibility timeout.
    return stats


def main() -> None:
    if not QUEUE_URL or not DB_DSN:
        log.critical("SQS_LOG_EVENTS_URL and DATABASE_URL must be set in .env")
        sys.exit(1)

    log.info("starting | queue=%s | log_level=%s", QUEUE_URL, LOG_LEVEL)
    total: Counter = Counter()
    backoff = 1

    try:
        while True:
            try:
                # autocommit=True: conn.transaction() manages each transaction.
                with psycopg.connect(DB_DSN, autocommit=True) as conn:
                    log.info("connected to PostgreSQL")
                    backoff = 1
                    while True:
                        stats = process_batch(conn)
                        total.update(stats)
                        if stats.get("parsed") or stats.get("failed_rows"):
                            log.info("batch: %s | running total: %s",
                                     dict(stats), dict(total))
            except psycopg.OperationalError as exc:
                log.error("database connection problem: %s -- reconnecting in %ds",
                          exc, backoff)
                time.sleep(backoff)
                backoff = min(backoff * 2, 60)
    except KeyboardInterrupt:
        log.info("stopped by user | totals: %s", dict(total))


if __name__ == "__main__":
    main()