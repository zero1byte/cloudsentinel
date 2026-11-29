"""Rule registry. Add new rules in cloudtrail.py / vpc.py / ec2.py (or a new module + list it here)."""
from __future__ import annotations

from ..config import Settings
from detection.rules import cloudtrail, ec2, vpc
from .base import EventRule, Rule, ThresholdRule


def build_rules(settings: Settings) -> list[Rule]:
    all_rules = [*cloudtrail.rules(settings), *vpc.rules(settings), *ec2.rules(settings)]
    ids = [r.id for r in all_rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate rule ids: {sorted(dupes)}")
    return all_rules


__all__ = ["build_rules", "Rule", "EventRule", "ThresholdRule"]
