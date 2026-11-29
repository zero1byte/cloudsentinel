from datetime import datetime

from backend.RAG.log_normalization import NormalizedEvent, parse_cloudtrail_record

DEMO_USER = "demo-analyst"
DEMO_SOURCE_IP = "203.0.113.7"


def cloudtrail_event(
    event_name: str,
    timestamp: datetime,
    s3_key: str,
    **details: object,
) -> NormalizedEvent:
    record = {
        "eventTime": timestamp.isoformat(),
        "eventName": event_name,
        "sourceIPAddress": DEMO_SOURCE_IP,
        "awsRegion": "us-east-1",
        "userIdentity": {"type": "IAMUser", "userName": DEMO_USER},
        **details,
    }
    event = parse_cloudtrail_record(record, s3_key)
    if event is None:
        raise ValueError(f"Unable to normalize synthetic CloudTrail event {event_name}")
    return event
