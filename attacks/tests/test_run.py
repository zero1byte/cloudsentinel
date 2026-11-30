from psycopg.conninfo import conninfo_to_dict

from backend.detection.config import Settings
from attacks.run import (
    SCENARIOS,
    prompt_database_connection,
    prompt_database_password,
    prompt_scenarios,
)


def test_scenario_prompt_retries_invalid_choice_then_selects_requested_scenarios():
    answers = iter(["not-an-option", "2,5"])
    messages = []

    def read_selection(prompt):
        messages.append(prompt)
        return next(answers)

    selected = prompt_scenarios(
        read=read_selection,
        write=messages.append,
    )

    assert [scenario.key for scenario in selected] == [
        "cloudtrail-brute-force",
        "ec2-ssh-brute-force",
    ]
    assert any("Invalid selection" in message for message in messages)


def test_scenario_prompt_defaults_to_all_synthetic_scenarios():
    def read_blank(prompt):
        assert prompt.startswith("Selection")
        return ""

    def discard_menu(message):
        assert message

    selected = prompt_scenarios(read=read_blank, write=discard_menu)

    assert selected == SCENARIOS


def test_password_prompt_overrides_url_password_without_printing_or_mutating_it(monkeypatch):
    settings = Settings(
        database_url="postgresql://postgres:old%40password@localhost:5432/logs",
    )

    def enter_password(prompt):
        assert prompt.startswith("PostgreSQL password")
        return "new:@/password"

    monkeypatch.setattr("attacks.run.getpass.getpass", enter_password)

    updated = prompt_database_password(settings)

    assert conninfo_to_dict(updated.database_url)["password"] == "new:@/password"
    assert conninfo_to_dict(updated.database_url)["dbname"] == "logs"
    assert "old%40password" in settings.database_url


def test_empty_password_prompt_uses_database_url_as_configured(monkeypatch):
    settings = Settings(database_url="postgresql://postgres:configured@localhost:5432/logs")

    def leave_password_blank(prompt):
        assert prompt.startswith("PostgreSQL password")
        return ""

    monkeypatch.setattr("attacks.run.getpass.getpass", leave_password_blank)

    assert prompt_database_password(settings) is settings


def test_full_database_url_can_be_entered_securely(monkeypatch):
    settings = Settings(database_url="postgresql://postgres:old@localhost:5432/old_db")

    def enter_url(prompt):
        assert prompt.startswith("PostgreSQL DATABASE_URL")
        return "postgresql://postgres:new%40password@127.0.0.1:5432/logs"

    monkeypatch.setattr("attacks.run.getpass.getpass", enter_url)

    updated = prompt_database_connection(settings)

    assert conninfo_to_dict(updated.database_url) == {
        "user": "postgres",
        "password": "new@password",
        "host": "127.0.0.1",
        "port": "5432",
        "dbname": "logs",
    }


def test_full_database_url_without_password_prompts_for_it(monkeypatch):
    settings = Settings(database_url="postgresql://postgres:old@localhost:5432/old_db")
    answers = iter([
        "postgresql://postgres@127.0.0.1:5432/logs",
        "new:@/password",
    ])

    def enter_url_or_password(prompt):
        assert prompt.startswith(("PostgreSQL DATABASE_URL", "PostgreSQL password"))
        return next(answers)

    monkeypatch.setattr("attacks.run.getpass.getpass", enter_url_or_password)

    updated = prompt_database_connection(settings)

    parsed = conninfo_to_dict(updated.database_url)
    assert parsed["password"] == "new:@/password"
    assert parsed["dbname"] == "logs"


def test_blank_database_url_uses_configured_url_then_password_prompt(monkeypatch):
    settings = Settings(database_url="postgresql://postgres:old@localhost:5432/logs")
    answers = iter(["", "new-password"])

    def enter_url_or_password(prompt):
        assert prompt.startswith(("PostgreSQL DATABASE_URL", "PostgreSQL password"))
        return next(answers)

    monkeypatch.setattr("attacks.run.getpass.getpass", enter_url_or_password)

    updated = prompt_database_connection(settings)

    assert conninfo_to_dict(updated.database_url)["password"] == "new-password"
