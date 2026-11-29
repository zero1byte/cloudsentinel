"""Insert offline synthetic logs and run one local detection/correlation cycle.

Run from the repository root with: python -m attacks.run
"""
from backend.RAG.log_normalization import write_events
from backend.detection.config import Settings
from backend.detection.correlation import Correlator
from backend.detection.db import close_pool, init_pool
from backend.detection.engine import DetectionEngine

from .cloudtrail_brute_force import generate_events as cloudtrail_brute_force
from .cloudtrail_login_without_mfa import generate_events as login_without_mfa
from .cloudtrail_stop_logging import generate_events as stop_logging
from .ec2_ssh_brute_force import SIMULATED_INSTANCE_ID, generate_events as ec2_ssh_brute_force
from .iam_key_for_other_user import generate_events as iam_key_for_other_user

EXPECTED_RULES = {"CT-001", "CT-002", "CT-004", "CT-101", "EC2-001", "EC2-101"}
SCENARIOS = (
    cloudtrail_brute_force,
    login_without_mfa,
    stop_logging,
    ec2_ssh_brute_force,
    iam_key_for_other_user,
)


def main() -> None:
    settings = Settings.from_env()
    events = [event for scenario in SCENARIOS for event in scenario()]
    pool = init_pool(settings)
    try:
        engine = DetectionEngine(pool, settings)
        if not engine.event_rules and not engine.threshold_rules:
            raise RuntimeError("No enabled detection rules are loaded; refusing to insert test events")
        with pool.connection() as conn:
            conn.execute(
                """INSERT INTO detection_state (name, value)
                   SELECT 'events_seq', COALESCE(max(seq), 0) FROM events
                   ON CONFLICT (name) DO NOTHING"""
            )
            inserted, duplicates, failed = write_events(conn, events)
        if failed:
            raise RuntimeError(f"Failed to store {failed} synthetic event(s)")

        detection_stats = engine.run_once()
        correlation_stats = Correlator(pool, settings).run_once()
        with pool.connection() as conn:
            rows = conn.execute(
                """SELECT DISTINCT a.rule_id, a.rule_name, a.severity, a.technique_id, a.entity
                   FROM alerts a
                   JOIN events e ON e.id = ANY(a.event_ids)
                   WHERE e.s3_key LIKE 'simulated/%'
                   ORDER BY a.rule_id"""
            ).fetchall()
    finally:
        close_pool()

    detected_rules = {row["rule_id"] for row in rows}
    missing_rules = EXPECTED_RULES - detected_rules
    print(f"Inserted {inserted} synthetic events ({duplicates} duplicate(s), {failed} failed).")
    print(f"Detection cycle: {detection_stats}")
    print(f"Correlation cycle: {correlation_stats}")
    print("Detected rules:")
    for row in rows:
        print(
            f"  {row['rule_id']} | {row['severity']} | {row['technique_id']} | "
            f"{row['rule_name']} | entity={row['entity']}"
        )
    if missing_rules:
        raise RuntimeError(f"Expected rules did not fire: {', '.join(sorted(missing_rules))}")
    if not any(
        row["rule_id"] == "EC2-001" and row["entity"].get("instance") == SIMULATED_INSTANCE_ID
        for row in rows
    ):
        raise RuntimeError(f"EC2-001 did not identify simulated instance {SIMULATED_INSTANCE_ID}")


if __name__ == "__main__":
    main()
