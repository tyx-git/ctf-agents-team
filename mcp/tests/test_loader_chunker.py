from pathlib import Path

from ctf_vector_db.chunker import chunk_records, slugify, technique_tags
from ctf_vector_db.loader import load_exp_records


REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def test_loads_current_exp_records():
    records, warnings = load_exp_records(EXP_DIR)

    assert len(records) == 34
    assert any("forensics.jsonl" in warning and "empty file" in warning for warning in warnings)
    assert all(record.failed_attempts for record in records)


def test_chunks_current_exp_records_to_expected_counts():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_records(records, version=1)

    assert len([chunk for chunk in chunks if chunk.kind == "record"]) == 34
    assert len([chunk for chunk in chunks if chunk.kind == "access"]) == 188
    assert len([chunk for chunk in chunks if chunk.kind == "fail"]) == 52
    assert len(chunks) == 274


def test_chunk_ids_match_required_access_and_fail_format():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_records(records, version=1)
    ids = {chunk.id for chunk in chunks}

    assert "exp:pwn:deepvoid" in ids
    assert "exp:pwn:deepvoid:access-0" in ids
    assert "exp:pwn:deepvoid:fail-0" in ids


def test_artifacts_only_appear_in_record_content_not_metadata():
    records, _ = load_exp_records(EXP_DIR)
    chunks = chunk_records(records, version=1)

    artifact_record_chunks = [chunk for chunk in chunks if chunk.kind == "record" and "参数快照:" in chunk.content]
    assert len(artifact_record_chunks) == 9

    for chunk in chunks:
        assert not hasattr(chunk, "artifacts")


def test_technique_tags_are_structured_from_plus_separator():
    assert technique_tags("Canary Leak + ret2libc + Format String") == [
        "canary leak",
        "ret2libc",
        "format string",
    ]


def test_slugify_matches_user_expected_deepvoid_id():
    assert slugify("DeepVoid") == "deepvoid"
