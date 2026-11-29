from RAG.knowledge_ingest import parse_attack_bundle


def test_parse_attack_bundle_indexes_technique_and_linked_mitigation():
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Brute Force",
                "description": "Repeated authentication attempts.",
                "x_mitre_detection": "Monitor failed logins.",
                "x_mitre_platforms": ["Linux"],
                "kill_chain_phases": [
                    {"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}
                ],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "T1110"}
                ],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--1",
                "name": "Limit login attempts",
                "description": "Apply rate limits to authentication.",
            },
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "mitigates",
                "source_ref": "course-of-action--1",
                "target_ref": "attack-pattern--1",
            },
        ]
    }

    chunks = parse_attack_bundle(bundle, "test-version")

    assert len(chunks) == 2
    assert {chunk.technique_id for chunk in chunks} == {"T1110"}
    assert all(chunk.source_version == "test-version" for chunk in chunks)
    assert all(chunk.source_url == "https://attack.mitre.org/techniques/T1110/" for chunk in chunks)
    assert any("Monitor failed logins" in chunk.content for chunk in chunks)
    assert any("Limit login attempts" in chunk.content for chunk in chunks)
    assert all(chunk.chunk_key for chunk in chunks)


def test_parse_attack_bundle_rejects_empty_or_non_attack_data():
    try:
        parse_attack_bundle({"type": "bundle", "objects": []}, "test-version")
    except ValueError as exc:
        assert "No non-deprecated ATT&CK techniques" in str(exc)
    else:
        raise AssertionError("bundle without ATT&CK techniques should fail")

