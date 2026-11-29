from datetime import datetime, timezone

from backend.RAG.log_normalization import NormalizedEvent

from .common import cloudtrail_event


def generate_events() -> list[NormalizedEvent]:
    return [
        cloudtrail_event(
            "StopLogging",
            datetime.now(timezone.utc),
            "simulated/cloudtrail/stop-logging.json",
            requestParameters={"name": "demo-trail"},
        )
    ]
