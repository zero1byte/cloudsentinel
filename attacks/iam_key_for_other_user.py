from datetime import datetime, timedelta, timezone

from backend.RAG.log_normalization import NormalizedEvent

from .common import cloudtrail_event


def generate_events() -> list[NormalizedEvent]:
    return [
        cloudtrail_event(
            "CreateAccessKey",
            datetime.now(timezone.utc) - timedelta(seconds=10),
            "simulated/cloudtrail/create-key-for-other-user.json",
            requestParameters={"userName": "demo-target-user"},
        )
    ]
