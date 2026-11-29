import gzip
import json
from datetime import datetime, timezone

from RAG.log_normalization import normalize_s3_object

EC2_KEY = (
    "ec2/720538231401/us-east-1/i-0c778b01da1fe11b1/"
    "cloudsentinel_ec2_nginx_access/2026/11/29/i-0c778b01da1fe11b1/event.json.gz"
)


def test_ec2_gzipped_json_access_record():
    record = {
        "timestamp": "2026-11-29T23:13:20Z",
        "remote_addr": "198.51.100.8",
        "request": "GET /missing HTTP/1.1",
        "status": 404,
    }

    events = list(normalize_s3_object(EC2_KEY, gzip.compress(json.dumps(record).encode())))

    assert len(events) == 1
    event = events[0]
    assert event.source == "ec2"
    assert event.event_action == "nginx_access"
    assert event.event_outcome == "failure"
    assert event.source_ip == "198.51.100.8"
    assert event.instance_id == "i-0c778b01da1fe11b1"
    assert event.raw["ec2_record"] == record


def test_ec2_json_message_uses_http_status():
    record = {
        "timestamp": "2026-11-29T23:13:20Z",
        "remote_addr": "198.51.100.8",
        "message": "GET /missing HTTP/1.1",
        "status": 404,
    }

    events = list(normalize_s3_object(EC2_KEY, gzip.compress(json.dumps(record).encode())))

    assert len(events) == 1
    assert events[0].event_action == "nginx_access"
    assert events[0].event_outcome == "failure"
    assert events[0].source_ip == "198.51.100.8"


def test_ec2_json_lines_extract_ssh_failures():
    record = {
        "timestamp": "2026-11-29T23:13:20Z",
        "message": "Failed password for root from 198.51.100.9 port 22 ssh2",
    }
    key = EC2_KEY.replace("nginx_access", "ssh_auth").replace(".json.gz", ".json")

    events = list(normalize_s3_object(key, (json.dumps(record) + "\n").encode()))

    assert len(events) == 1
    assert events[0].event_action == "auth_failure"
    assert events[0].event_outcome == "failure"
    assert events[0].source_ip == "198.51.100.9"


def test_ec2_syslog_and_unrecognized_text_are_retained():
    now = datetime.now(timezone.utc)
    ssh_line = (
        f"{now:%b %d %H:%M:%S} ip-10-0-1-23 sshd[411]: "
        "Failed password for root from 198.51.100.10 port 22 ssh2"
    )
    plain_key = EC2_KEY.replace("nginx_access", "ssh_auth")
    ssh_events = list(normalize_s3_object(plain_key, gzip.compress(ssh_line.encode())))

    assert len(ssh_events) == 1
    assert ssh_events[0].event_action == "auth_failure"
    assert ssh_events[0].source_ip == "198.51.100.10"
    assert ssh_events[0].instance_id == "i-0c778b01da1fe11b1"

    unknown_events = list(
        normalize_s3_object(EC2_KEY, gzip.compress(b"unstructured nginx service log"))
    )
    assert len(unknown_events) == 1
    assert unknown_events[0].event_action == "nginx_access"
    assert unknown_events[0].event_outcome == "unknown"
    assert unknown_events[0].raw["message"] == "unstructured nginx service log"


def test_cloudtrail_records_keep_the_existing_parser_route():
    record = {
        "eventTime": "2026-11-29T23:13:20Z",
        "eventName": "StopLogging",
        "sourceIPAddress": "203.0.113.7",
        "userIdentity": {"type": "IAMUser", "userName": "demo-user"},
    }
    body = gzip.compress(json.dumps({"Records": [record]}).encode())

    events = list(normalize_s3_object("cloudtrail/account/record.json.gz", body))

    assert len(events) == 1
    assert events[0].source == "cloudtrail"
    assert events[0].event_action == "logging_disabled"
