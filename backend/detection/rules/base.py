"""Rule definitions. Technique IDs live here (ground truth), never from an LLM."""
from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Callable, ClassVar, Optional

log = logging.getLogger("detection.rules")

# normalized events column -> key used inside alert.entity
ENTITY_KEY = {"source_ip": "ip", "user_name": "user", "instance_id": "instance"}


@dataclass(kw_only=True)
class Rule:
    id: str
    name: str
    description: str
    technique_id: Optional[str]
    technique_name: Optional[str]
    tactic: Optional[str]            # ATT&CK tactic slug, e.g. "credential-access"
    severity: str                    # low | medium | high | critical
    confidence: float = 0.7          # 0.00 - 1.00
    enabled: bool = True
    kind: ClassVar[str] = "base"

    def meta(self) -> dict:
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "technique_id": self.technique_id, "technique_name": self.technique_name,
            "tactic": self.tactic, "severity": self.severity,
            "confidence": self.confidence, "enabled": self.enabled, "kind": self.kind,
        }


@dataclass(kw_only=True)
class EventRule(Rule):
    """Fires on ONE normalized event (dict with id, source, timestamp, event_action,
    event_outcome, user_name, source_ip, instance_id, raw)."""
    kind: ClassVar[str] = "event"
    sources: tuple
    predicate: Callable[[dict], bool]
    bucket_minutes: int = 15         # same rule+entity within a bucket -> one alert row


@dataclass(kw_only=True)
class ThresholdRule(Rule):
    """Fires when >= `threshold` events (or distinct values) of one entity fall in `window_seconds`.
    `where` and `distinct` are TRUSTED SQL fragments written in this repo (never user input)."""
    kind: ClassVar[str] = "threshold"
    where: str
    group_by: str                    # source_ip | user_name | instance_id
    window_seconds: int
    threshold: int
    distinct: Optional[str] = None   # SQL expression; counts distinct values instead of rows
    dedup_minutes: int = 60          # one alert row per entity per this many minutes

    def meta(self) -> dict:
        m = super().meta()
        m.update(window_seconds=self.window_seconds, threshold=self.threshold)
        return m


def load_bad_ips(path: str) -> set:
    """Threat-intel list: one IP per line, '#' comments allowed."""
    out: set = set()
    if not path:
        return out
    try:
        with open(path) as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line:
                    continue
                try:
                    out.add(str(ipaddress.ip_address(line)))
                except ValueError:
                    log.warning("bad_ips_file: ignoring invalid entry %r", line)
    except OSError as exc:
        log.warning("cannot read BAD_IPS_FILE %s: %s", path, exc)
    return out
