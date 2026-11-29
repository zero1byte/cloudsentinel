from attacks.ec2_ssh_brute_force import SIMULATED_INSTANCE_ID, generate_events
from backend.detection.config import Settings
from backend.detection.rules import build_rules


def test_ec2_scenario_normalizes_for_detection_without_targeting_a_host():
    events = generate_events()
    rules = {rule.id: rule for rule in build_rules(Settings(database_url="unused"))}
    ssh_failures = [event for event in events if event.event_action == "auth_failure"]
    sudo_event = next(event for event in events if event.event_action == "sudo_command")

    assert len(ssh_failures) == 15
    assert all(event.source_ip == "198.51.100.9" for event in ssh_failures)
    assert all(event.instance_id == SIMULATED_INSTANCE_ID for event in events)
    assert rules["EC2-001"].predicate(sudo_event.model_dump())
    assert all(event.event_outcome == "failure" for event in ssh_failures)
