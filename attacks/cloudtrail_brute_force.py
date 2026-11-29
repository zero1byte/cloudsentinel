from datetime import datetime, timedelta, timezone

from backend.RAG.log_normalization import NormalizedEvent

from .common import cloudtrail_event


def generate_events() -> list[NormalizedEvent]:
    now = datetime.now(timezone.utc)
    return [
        cloudtrail_event(
            "ConsoleLogin",
            now - timedelta(seconds=5 * (13 - index)),
            "simulated/cloudtrail/console-brute-force.json",
            errorMessage="Synthetic failed authentication",
        )
        for index in range(14)
    ]
