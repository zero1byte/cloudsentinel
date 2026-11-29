"""CloudTrail detections."""
from __future__ import annotations

import json

from ..config import Settings
from .base import EventRule, Rule, ThresholdRule, load_bad_ips


def _ct(ev: dict) -> dict:
    return (ev.get("raw") or {}).get("cloudtrail") or {}


def _success(ev: dict) -> bool:
    return ev.get("event_outcome") == "success"


def rules(s: Settings) -> list[Rule]:
    log_buckets = set(s.log_buckets)
    allowed_regions = set(s.allowed_regions)
    bad_ips = load_bad_ips(s.bad_ips_file)

    def console_login_no_mfa(ev):
        r = _ct(ev)
        ui = r.get("userIdentity") or {}
        return (ev["event_action"] == "console_login" and _success(ev)
                and (r.get("additionalEventData") or {}).get("MFAUsed") == "No"
                and ui.get("type") in ("IAMUser", "Root"))   # federated/SSO logins are noisy

    def root_usage(ev):
        r = _ct(ev)
        ui = r.get("userIdentity") or {}
        return (ui.get("type") == "Root" and r.get("eventType") != "AwsServiceEvent"
                and not ui.get("invokedBy"))

    def key_for_other_user(ev):
        target = (_ct(ev).get("requestParameters") or {}).get("userName")
        return (ev["event_action"] == "iam_key_created" and _success(ev)
                and bool(target) and target != ev.get("user_name"))

    def log_bucket_policy_changed(ev):
        bucket = (_ct(ev).get("requestParameters") or {}).get("bucketName")
        return ev["event_action"] == "bucket_policy_changed" and bucket in log_buckets

    def sg_open_to_world(ev):
        r = _ct(ev)
        if r.get("eventName") != "AuthorizeSecurityGroupIngress" or not _success(ev):
            return False
        blob = json.dumps(r.get("requestParameters") or {})
        return "0.0.0.0/0" in blob or "::/0" in blob

    def instance_in_unusual_region(ev):
        return (ev["event_action"] == "instance_started" and _success(ev)
                and _ct(ev).get("awsRegion") not in allowed_regions)

    def api_from_bad_ip(ev):
        return ev.get("source_ip") in bad_ips

    return [
        EventRule(
            id="CT-001", name="CloudTrail logging disabled or trail deleted",
            description="StopLogging/DeleteTrail was called; attackers disable logging to hide activity.",
            technique_id="T1562.008", technique_name="Impair Defenses: Disable or Modify Cloud Logs",
            tactic="defense-evasion", severity="critical", confidence=0.95,
            sources=("cloudtrail",), predicate=lambda ev: ev["event_action"] == "logging_disabled",
            bucket_minutes=10),
        EventRule(
            id="CT-002", name="Console login without MFA",
            description="Successful console login by an IAM user/root with MFA not used.",
            technique_id="T1078.004", technique_name="Valid Accounts: Cloud Accounts",
            tactic="initial-access", severity="medium", confidence=0.6,
            sources=("cloudtrail",), predicate=console_login_no_mfa),
        EventRule(
            id="CT-003", name="Root account activity",
            description="API/console activity performed by the AWS root user.",
            technique_id="T1078.004", technique_name="Valid Accounts: Cloud Accounts",
            tactic="initial-access", severity="high", confidence=0.8,
            sources=("cloudtrail",), predicate=root_usage),
        EventRule(
            id="CT-004", name="Access key created for another user",
            description="CreateAccessKey where the target user differs from the caller (persistence/backdoor).",
            technique_id="T1098.001", technique_name="Account Manipulation: Additional Cloud Credentials",
            tactic="persistence", severity="high", confidence=0.8,
            sources=("cloudtrail",), predicate=key_for_other_user),
        EventRule(
            id="CT-005", name="IAM user created",
            description="A new IAM user was created.",
            technique_id="T1136.003", technique_name="Create Account: Cloud Account",
            tactic="persistence", severity="medium", confidence=0.6,
            sources=("cloudtrail",), predicate=lambda ev: ev["event_action"] == "iam_user_created" and _success(ev)),
        EventRule(
            id="CT-006", name="Bucket policy changed on a log bucket",
            description="PutBucketPolicy/DeleteBucketPolicy on a bucket listed in LOG_BUCKETS.",
            technique_id="T1562.008", technique_name="Impair Defenses: Disable or Modify Cloud Logs",
            tactic="defense-evasion", severity="high", confidence=0.85,
            sources=("cloudtrail",), predicate=log_bucket_policy_changed, enabled=bool(log_buckets)),
        EventRule(
            id="CT-007", name="Security group opened to the internet",
            description="AuthorizeSecurityGroupIngress with 0.0.0.0/0 or ::/0.",
            technique_id="T1562.007", technique_name="Impair Defenses: Disable or Modify Cloud Firewall",
            tactic="defense-evasion", severity="high", confidence=0.6,
            sources=("cloudtrail",), predicate=sg_open_to_world),
        EventRule(
            id="CT-008", name="EC2 instance launched in an unexpected region",
            description="RunInstances outside ALLOWED_REGIONS (common with stolen keys / cryptomining).",
            technique_id="T1578.002", technique_name="Modify Cloud Compute Infrastructure: Create Cloud Instance",
            tactic="defense-evasion", severity="medium", confidence=0.5,
            sources=("cloudtrail",), predicate=instance_in_unusual_region, enabled=bool(allowed_regions)),
        EventRule(
            id="CT-009", name="AWS API activity from a known-malicious IP",
            description="CloudTrail event whose source IP is in the threat-intel list.",
            technique_id="T1078.004", technique_name="Valid Accounts: Cloud Accounts",
            tactic="initial-access", severity="high", confidence=0.8,
            sources=("cloudtrail",), predicate=api_from_bad_ip, enabled=bool(bad_ips)),

        ThresholdRule(
            id="CT-101", name="Console brute force (many failed logins from one IP)",
            description=">=10 failed console logins from one IP within 5 minutes.",
            technique_id="T1110", technique_name="Brute Force",
            tactic="credential-access", severity="high", confidence=0.8,
            where="source = 'cloudtrail' AND event_action = 'console_login' AND event_outcome = 'failure'",
            group_by="source_ip", window_seconds=300, threshold=10),
        ThresholdRule(
            id="CT-102", name="Burst of denied API calls by one principal",
            description=">=20 AccessDenied/Unauthorized API calls by one principal within 10 minutes (permission probing).",
            technique_id="T1580", technique_name="Cloud Infrastructure Discovery",
            tactic="discovery", severity="medium", confidence=0.5,
            where="source = 'cloudtrail' AND event_outcome = 'failure' "
                  "AND (raw->'cloudtrail'->>'errorCode') ~* 'accessdenied|unauthorized'",
            group_by="user_name", window_seconds=600, threshold=20),
        ThresholdRule(
            id="CT-103", name="Secrets Manager read burst",
            description=">=50 GetSecretValue calls by one principal within 10 minutes.",
            technique_id="T1555.006", technique_name="Credentials from Password Stores: Cloud Secrets Management Stores",
            tactic="credential-access", severity="high", confidence=0.7,
            where="source = 'cloudtrail' AND event_action = 'secret_accessed'",
            group_by="user_name", window_seconds=600, threshold=50),
    ]
