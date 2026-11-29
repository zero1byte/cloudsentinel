import gzip
from datetime import datetime, timedelta, timezone

from backend.RAG.log_normalization import NormalizedEvent, normalize_s3_object

DEMO_SOURCE_IP = "198.51.100.9"
SIMULATED_INSTANCE_ID = "i-00000000000000000"


def generate_events() -> list[NormalizedEvent]:
    now = datetime.now(timezone.utc)
    lines = []
    for index in range(15):
        timestamp = now - timedelta(seconds=4 * (14 - index))
        lines.append(
            f"{timestamp:%b %d %H:%M:%S} demo-ec2 sshd[411]: "
            f"Failed password for root from {DEMO_SOURCE_IP} port {42000 + index} ssh2"
        )
    lines.append(
        f"{now:%b %d %H:%M:%S} demo-ec2 sudo[412]: "
        "demo-user : TTY=pts/0 ; PWD=/home/demo-user ; USER=root ; COMMAND=/usr/sbin/useradd demo-only"
    )
    s3_key = (
        f"simulated/ec2/000000000000/us-east-1/{SIMULATED_INSTANCE_ID}/"
        f"cloudsentinel_ec2_ssh_auth/{now:%Y/%m/%d}/{SIMULATED_INSTANCE_ID}/auth.json.gz"
    )
    return list(normalize_s3_object(s3_key, gzip.compress("\n".join(lines).encode())))
