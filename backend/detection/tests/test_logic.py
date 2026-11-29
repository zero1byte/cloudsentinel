"""Pure-logic tests (no database):  cd backend && pytest detection/tests -q"""
from datetime import datetime, timedelta, timezone

from backend.detection.config import Settings
from backend.detection.correlation import cluster_alerts, summarize
from backend.detection.rules import EventRule, ThresholdRule, build_rules

S = Settings(database_url="postgresql://unused")
RULES = {r.id: r for r in build_rules(S)}
T0 = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


def ev(action, outcome="success", user="alice", **raw):
    return {"id": "x", "source": "cloudtrail", "event_action": action, "event_outcome": outcome,
            "user_name": user, "source_ip": "1.2.3.4", "raw": {"cloudtrail": raw}}


def test_console_login_without_mfa():
    r = RULES["CT-002"].predicate
    base = dict(additionalEventData={"MFAUsed": "No"}, userIdentity={"type": "IAMUser"})
    assert r(ev("console_login", **base))
    assert not r(ev("console_login", **{**base, "userIdentity": {"type": "AssumedRole"}}))
    assert not r(ev("console_login", outcome="failure", **base))


def test_key_for_other_user_only():
    r = RULES["CT-004"].predicate
    assert r(ev("iam_key_created", requestParameters={"userName": "bob"}))
    assert not r(ev("iam_key_created", requestParameters={"userName": "alice"}))
    assert not r(ev("iam_key_created"))


def test_sg_open_world():
    r = RULES["CT-007"].predicate
    params = {"ipPermissions": {"items": [{"ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}
    assert r(ev("sg_rule_added", eventName="AuthorizeSecurityGroupIngress", requestParameters=params))
    assert not r(ev("sg_rule_added", eventName="AuthorizeSecurityGroupIngress", requestParameters={"x": "10.0.0.0/8"}))


def test_cloudtrail_stop_logging():
    assert RULES["CT-001"].predicate(ev("logging_disabled"))


def test_rule_registry_returns_engine_rule_types():
    rules = build_rules(S)
    assert any(isinstance(rule, EventRule) for rule in rules)
    assert any(isinstance(rule, ThresholdRule) for rule in rules)


def alert(i, tactic, sev, minutes, user="alice", ip=None, incident=None):
    start = T0 + timedelta(minutes=minutes)
    return {"id": i, "rule_id": f"R{i}", "rule_name": f"rule {i}", "technique_id": f"T{i}", "technique_name": "n",
            "tactic": tactic, "severity": sev, "entity": {"user": user, "ip": ip}, "first_seen": start,
            "last_seen": start + timedelta(minutes=1), "hit_count": 1, "incident_id": incident}


def test_cluster_same_entity_within_window_and_split_on_gap():
    alerts = [alert(1, "credential-access", "high", 0), alert(2, "persistence", "high", 20),
              alert(3, "defense-evasion", "high", 200), alert(4, "discovery", "low", 5, user="bob")]
    sizes = sorted(len(c) for c in cluster_alerts(alerts, 60))
    assert sizes == [1, 1, 2]


def test_cluster_links_through_shared_ip():
    alerts = [alert(1, "credential-access", "high", 0, user=None, ip="9.9.9.9"),
              alert(2, "initial-access", "medium", 5, user="alice", ip="9.9.9.9"),
              alert(3, "persistence", "high", 10, user="alice")]
    assert len(cluster_alerts(alerts, 60)) == 1


def test_severity_escalation_rules():
    two = summarize([alert(1, "credential-access", "medium", 0), alert(2, "persistence", "medium", 1)])
    assert two["severity"] == "high"                       # >=2 tactics: bumped one level
    crit = summarize([alert(1, "defense-evasion", "critical", 0)])
    assert crit["severity"] == "critical"
    three = summarize([alert(1, "credential-access", "low", 0), alert(2, "persistence", "low", 1),
                       alert(3, "discovery", "low", 2)])
    assert three["severity"] == "high" and three["attack_tactics"] == ["persistence", "credential-access", "discovery"]
