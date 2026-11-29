"""Insert synthetic events that form a realistic attack so you can test the whole pipeline
without waiting for real logs:   python -m detection.seed_demo   (then run the worker with --once)

Story: brute force on console from 203.0.113.7 -> success without MFA as 'deploy-bot' ->
access key created for 'admin-svc' -> CloudTrail stopped.  Plus an unrelated SSH brute force.

All rows are synthetic and inserted directly into the local events table; no cloud APIs are called.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import psycopg
from psycopg.types.json import Jsonb

from .config import Settings

ATTACKER, USER, SSH_ATTACKER = "203.0.113.7", "deploy-bot", "198.51.100.9"
INSERT = """INSERT INTO events (source, timestamp, event_action, event_outcome, user_name, source_ip,
                               instance_id, raw, s3_key, ingest_hash)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)"""


def ct(ts, name, action, outcome="success", user=USER, ip=ATTACKER, **extra):
    rec = {"eventTime": ts.isoformat(), "eventName": name, "sourceIPAddress": ip, "awsRegion": "us-east-1",
           "userIdentity": {"type": "IAMUser", "userName": user}, **extra}
    return ("cloudtrail", ts, action, outcome, user, ip, None, Jsonb({"cloudtrail": rec}), "demo/ct.json.gz", uuid.uuid4().hex)


def main() -> None:
    now = datetime.now(timezone.utc)
    rows = []
    for i in range(14):   # 14 failed logins inside ~70 seconds
        rows.append(ct(now - timedelta(minutes=12) + timedelta(seconds=5 * i), "ConsoleLogin", "console_login",
                       "failure", errorMessage="Failed authentication"))
    rows.append(ct(now - timedelta(minutes=10), "ConsoleLogin", "console_login",
                   additionalEventData={"MFAUsed": "No"}, responseElements={"ConsoleLogin": "Success"}))
    rows.append(ct(now - timedelta(minutes=8), "CreateAccessKey", "iam_key_created",
                   requestParameters={"userName": "admin-svc"}))
    rows.append(ct(now - timedelta(minutes=6), "StopLogging", "logging_disabled",
                   requestParameters={"name": "management-trail"}))
    for i in range(15):   # unrelated SSH brute force on an EC2 host
        ts = now - timedelta(minutes=3) + timedelta(seconds=4 * i)
        line = f"{ts:%b %d %H:%M:%S} ip-10-0-1-23 sshd[411]: Failed password for root from {SSH_ATTACKER} port 4{i}22 ssh2"
        rows.append(("ec2", ts, "auth_failure", "failure", None, SSH_ATTACKER, "ip-10-0-1-23",
                     Jsonb({"syslog_line": line, "process": "sshd"}), "demo/auth.log.gz", uuid.uuid4().hex))
    with psycopg.connect(Settings.from_env().database_url) as conn:
        conn.execute(
            """INSERT INTO detection_state (name, value)
               SELECT 'events_seq', COALESCE(max(seq), 0) FROM events
               ON CONFLICT (name) DO NOTHING"""
        )
        conn.cursor().executemany(INSERT, rows)
    print(f"inserted {len(rows)} demo events")


if __name__ == "__main__":
    main()
