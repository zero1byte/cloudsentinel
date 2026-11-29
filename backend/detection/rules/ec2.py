"""EC2 system-log (syslog/auth.log) detections."""
from __future__ import annotations

import re

from ..config import Settings
from .base import EventRule, Rule, ThresholdRule

SUSPICIOUS_SUDO = re.compile(
    r"(useradd|usermod\s+-a?G\s*\S*sudo|visudo|chmod\s+(-R\s+)?[0-7]*777|"
    r"(curl|wget)[^|]*\|\s*(ba)?sh|nc\s+-e|/etc/shadow|authorized_keys)", re.I)


def rules(s: Settings) -> list[Rule]:
    def suspicious_sudo(ev):
        line = (ev.get("raw") or {}).get("syslog_line", "")
        return ev["event_action"] == "sudo_command" and bool(SUSPICIOUS_SUDO.search(line))

    return [
        EventRule(
            id="EC2-001", name="Suspicious sudo command",
            description="sudo used for account/ssh-key manipulation, shadow access or pipe-to-shell.",
            technique_id="T1548.003", technique_name="Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
            tactic="privilege-escalation", severity="medium", confidence=0.5,
            sources=("ec2",), predicate=suspicious_sudo),
        ThresholdRule(
            id="EC2-101", name="SSH/auth brute force",
            description=">=10 authentication failures from one IP within 5 minutes.",
            technique_id="T1110", technique_name="Brute Force",
            tactic="credential-access", severity="high", confidence=0.8,
            where="source = 'ec2' AND event_action = 'auth_failure'",
            group_by="source_ip", window_seconds=300, threshold=10),
    ]
