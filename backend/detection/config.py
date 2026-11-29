"""Central configuration, read from environment / .env."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Tuple

from dotenv import load_dotenv

load_dotenv()


def _csv(name: str, default: str = "") -> Tuple[str, ...]:
    return tuple(x.strip() for x in os.getenv(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    database_url: str
    # --- worker ---
    detect_interval_s: int = 30          # seconds between detection+correlation cycles
    lookback_minutes: int = 180          # threshold rules re-scan this much event time (covers late S3 delivery)
    event_batch_size: int = 5000         # events scanned per batch by single-event rules
    start_from: str = "beginning"        # "beginning" | "now": where single-event rules start on first run
    # --- correlation ---
    corr_window_minutes: int = 60        # max gap between related alerts of one entity
    corr_lookback_hours: int = 48        # alerts older than this are ignored (unless in an open incident)
    incident_min_single_severity: str = "high"   # a lone alert opens an incident only at/above this
    # --- environment-specific rule inputs ---
    log_buckets: Tuple[str, ...] = ()    # S3 buckets holding your logs (policy changes on them = tampering)
    allowed_regions: Tuple[str, ...] = ()  # RunInstances outside these regions alerts (empty = rule off)
    bad_ips_file: str = ""               # text file, one IP per line (threat-intel list; empty = rules off)

    @classmethod
    def from_env(cls) -> "Settings":
        dsn = os.getenv("DATABASE_URL")
        if not dsn:
            raise ValueError("DATABASE_URL is not set (see .env)")
        return cls(
            database_url=dsn,
            detect_interval_s=int(os.getenv("DETECT_INTERVAL_S", "30")),
            lookback_minutes=int(os.getenv("DETECT_LOOKBACK_MINUTES", "180")),
            event_batch_size=int(os.getenv("DETECT_BATCH_SIZE", "5000")),
            start_from=os.getenv("DETECT_START_FROM", "beginning"),
            corr_window_minutes=int(os.getenv("CORR_WINDOW_MINUTES", "60")),
            corr_lookback_hours=int(os.getenv("CORR_LOOKBACK_HOURS", "48")),
            incident_min_single_severity=os.getenv("INCIDENT_MIN_SINGLE_SEVERITY", "high"),
            log_buckets=_csv("LOG_BUCKETS"),
            allowed_regions=_csv("ALLOWED_REGIONS"),
            bad_ips_file=os.getenv("BAD_IPS_FILE", ""),
        )
