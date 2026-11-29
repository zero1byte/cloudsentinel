from datetime import datetime, timedelta, timezone

from backend.RAG.log_normalization import NormalizedEvent

from .common import cloudtrail_event


def generate_events() -> list[NormalizedEvent]:
    return [
        cloudtrail_event(
            "ConsoleLogin",
            datetime.now(timezone.utc) - timedelta(seconds=20),
            "simulated/cloudtrail/login-without-mfa.json",
            additionalEventData={"MFAUsed": "No"},
            responseElements={"ConsoleLogin": "Success"},
        )
    ]
