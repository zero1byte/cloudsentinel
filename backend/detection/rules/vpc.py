"""VPC Flow Log detections. Normalized vpc_flow events: source_ip = srcaddr,
outcome success = ACCEPT / failure = REJECT, full record in raw->'flow'."""
from __future__ import annotations

from ..config import Settings
from .base import EventRule, Rule, ThresholdRule, load_bad_ips

# distinct public IPv4 destinations only (regex guard avoids inet casts on '-' values)
_PUBLIC_DST = (
    r"CASE WHEN (raw->'flow'->>'dstaddr') ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "
    r"AND NOT (raw->'flow'->>'dstaddr') ~ '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.)' "
    r"THEN raw->'flow'->>'dstaddr' END"
)
_INTERNAL_SRC = (r"source_ip IS NOT NULL AND (source_ip << inet '10.0.0.0/8' OR "
                 r"source_ip << inet '172.16.0.0/12' OR source_ip << inet '192.168.0.0/16')")


def rules(s: Settings) -> list[Rule]:
    bad_ips = load_bad_ips(s.bad_ips_file)

    def touches_bad_ip(ev):
        flow = (ev.get("raw") or {}).get("flow") or {}
        return ev.get("source_ip") in bad_ips or flow.get("dstaddr") in bad_ips

    return [
        EventRule(
            id="VPC-001", name="Network traffic involving a known-malicious IP",
            description="A flow record whose source or destination is in the threat-intel list.",
            technique_id="T1071", technique_name="Application Layer Protocol",
            tactic="command-and-control", severity="high", confidence=0.7,
            sources=("vpc_flow",), predicate=touches_bad_ip, enabled=bool(bad_ips)),
        ThresholdRule(
            id="VPC-101", name="Port scan (rejected flows to many ports)",
            description="One source IP had rejected flows to >=20 distinct destination ports within 5 minutes.",
            technique_id="T1595", technique_name="Active Scanning",
            tactic="reconnaissance", severity="medium", confidence=0.6,
            where="source = 'vpc_flow' AND event_outcome = 'failure'",
            distinct="raw->'flow'->>'dstport'",
            group_by="source_ip", window_seconds=300, threshold=20),
        ThresholdRule(
            id="VPC-102", name="Internal host contacting many external IPs",
            description="One internal source talked to >=100 distinct public IPs within 10 minutes (C2/exfil/scanning pattern).",
            technique_id="T1071", technique_name="Application Layer Protocol",
            tactic="command-and-control", severity="medium", confidence=0.4,
            where=f"source = 'vpc_flow' AND event_outcome = 'success' AND {_INTERNAL_SRC}",
            distinct=_PUBLIC_DST,
            group_by="source_ip", window_seconds=600, threshold=100),
        ThresholdRule(
            id="VPC-103", name="Outbound SMTP burst (possible spam/bot)",
            description=">=20 accepted flows to port 25 from one host within 10 minutes.",
            technique_id="T1071.003", technique_name="Application Layer Protocol: Mail Protocols",
            tactic="command-and-control", severity="medium", confidence=0.5,
            where="source = 'vpc_flow' AND event_outcome = 'success' AND raw->'flow'->>'dstport' = '25'",
            group_by="source_ip", window_seconds=600, threshold=20),
    ]
