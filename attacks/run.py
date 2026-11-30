"""Insert selected offline synthetic logs and run one local detection cycle.

Run from the repository root with: python -m attacks.run
Interactive runs offer a scenario menu and hidden PostgreSQL URL/password prompts.
The scenarios only write synthetic records to the configured database; they do
not connect to cloud accounts or target real hosts.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from dataclasses import dataclass, replace
from typing import Callable

from psycopg import ProgrammingError
from psycopg.conninfo import conninfo_to_dict, make_conninfo

from backend.RAG.log_normalization import NormalizedEvent, write_events
from backend.detection.config import Settings
from backend.detection.correlation import Correlator
from backend.detection.db import close_pool, init_pool
from backend.detection.engine import DetectionEngine

from .cloudtrail_brute_force import generate_events as cloudtrail_brute_force
from .cloudtrail_login_without_mfa import generate_events as login_without_mfa
from .cloudtrail_stop_logging import generate_events as stop_logging
from .ec2_ssh_brute_force import (
    SIMULATED_INSTANCE_ID,
    generate_events as ec2_ssh_brute_force,
)
from .iam_key_for_other_user import generate_events as iam_key_for_other_user


@dataclass(frozen=True)
class Scenario:
    key: str
    label: str
    generate_events: Callable[[], list[NormalizedEvent]]
    expected_rules: frozenset[str]
    expected_instance_id: str | None = None


SCENARIOS = (
    Scenario(
        "cloudtrail-brute-force",
        "CloudTrail console brute force",
        cloudtrail_brute_force,
        frozenset({"CT-101"}),
    ),
    Scenario(
        "login-without-mfa",
        "Console login without MFA",
        login_without_mfa,
        frozenset({"CT-002"}),
    ),
    Scenario(
        "stop-logging",
        "Disable CloudTrail logging",
        stop_logging,
        frozenset({"CT-001"}),
    ),
    Scenario(
        "ec2-ssh-brute-force",
        "EC2 SSH brute force",
        ec2_ssh_brute_force,
        frozenset({"EC2-001", "EC2-101"}),
        SIMULATED_INSTANCE_ID,
    ),
    Scenario(
        "iam-key-for-other-user",
        "Create an IAM access key for another user",
        iam_key_for_other_user,
        frozenset({"CT-004"}),
    ),
)
SCENARIO_BY_KEY = {scenario.key: scenario for scenario in SCENARIOS}


def prompt_scenarios(
    read: Callable[[str], str] = input,
    write: Callable[[str], None] = print,
) -> tuple[Scenario, ...]:
    write("Choose offline synthetic scenario(s):")
    write("  1) All scenarios")
    for option, scenario in enumerate(SCENARIOS, start=2):
        write(f"  {option}) {scenario.label}")

    while True:
        answer = read("Selection (comma-separated numbers, default 1): ").strip()
        if not answer or answer.lower() == "all" or answer == "1":
            return SCENARIOS
        try:
            options = [int(value.strip()) for value in answer.split(",")]
        except ValueError:
            options = []
        if options and all(2 <= option <= len(SCENARIOS) + 1 for option in options):
            selected = set(options)
            return tuple(
                scenario
                for option, scenario in enumerate(SCENARIOS, start=2)
                if option in selected
            )
        write("Invalid selection. Choose 1 or a comma-separated list from 2 to "
              f"{len(SCENARIOS) + 1}.")


def prompt_database_password(settings: Settings) -> Settings:
    target = conninfo_to_dict(settings.database_url)
    user = target.get("user", "database user")
    host = target.get("host", "database host")
    database = target.get("dbname", "database")
    password = getpass.getpass(
        f"PostgreSQL password for {user}@{host}/{database} "
        "(press Enter to use DATABASE_URL): "
    )
    if not password:
        return settings
    return replace(
        settings,
        database_url=make_conninfo(settings.database_url, password=password),
    )


def prompt_database_connection(settings: Settings) -> Settings:
    database_url = getpass.getpass(
        "PostgreSQL DATABASE_URL (hidden; press Enter to use the configured URL): "
    )
    if not database_url:
        return prompt_database_password(settings)

    try:
        target = conninfo_to_dict(database_url)
    except ProgrammingError as exc:
        raise ValueError(
            "Could not parse DATABASE_URL. Use a PostgreSQL connection URL; "
            "if its password has special characters, omit the password and enter it at the next prompt."
        ) from exc

    if not target.get("password"):
        password = getpass.getpass(
            f"PostgreSQL password for {target.get('user', 'database user')}@"
            f"{target.get('host', 'database host')}/{target.get('dbname', 'database')}: "
        )
        if password:
            database_url = make_conninfo(database_url, password=password)

    return replace(settings, database_url=database_url)


def _arguments(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run offline synthetic detection scenarios against the configured database."
    )
    parser.add_argument(
        "--scenario",
        action="append",
        choices=tuple(SCENARIO_BY_KEY),
        help="scenario key; repeat to run multiple scenarios",
    )
    parser.add_argument("--all", action="store_true", help="run all scenarios without the menu")
    parser.add_argument(
        "--no-database-prompt",
        "--no-password-prompt",
        action="store_true",
        dest="no_database_prompt",
        help="use DATABASE_URL as configured without prompting",
    )
    args = parser.parse_args(argv)
    if args.all and args.scenario:
        parser.error("--all cannot be combined with --scenario")
    return args


def main() -> None:
    args = _arguments()
    if args.scenario:
        scenarios = tuple(SCENARIO_BY_KEY[key] for key in dict.fromkeys(args.scenario))
    elif args.all or not sys.stdin.isatty():
        scenarios = SCENARIOS
    else:
        scenarios = prompt_scenarios()

    settings = Settings.from_env()
    if sys.stdin.isatty() and not args.no_database_prompt:
        settings = prompt_database_connection(settings)

    print("Selected scenarios: " + ", ".join(scenario.label for scenario in scenarios))
    events = [event for scenario in scenarios for event in scenario.generate_events()]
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
                   WHERE e.s3_key = ANY(%s)
                   ORDER BY a.rule_id""",
                ([event.s3_key for event in events],),
            ).fetchall()
    finally:
        close_pool()

    expected_rules = set().union(*(scenario.expected_rules for scenario in scenarios))
    detected_rules = {row["rule_id"] for row in rows}
    missing_rules = expected_rules - detected_rules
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

    expected_instances = {
        scenario.expected_instance_id
        for scenario in scenarios
        if scenario.expected_instance_id is not None
    }
    if expected_instances and not any(
        row["rule_id"] == "EC2-001"
        and row["entity"].get("instance") in expected_instances
        for row in rows
    ):
        raise RuntimeError(
            "EC2-001 did not identify the simulated instance "
            + ", ".join(sorted(expected_instances))
        )


if __name__ == "__main__":
    main()
