from pathlib import Path

from ctf_vector_db.loader import load_exp_records
from ctf_vector_db.manifest import (
    build_manifest,
    diff_manifest,
    load_manifest,
    manifest_to_dict,
    save_manifest,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def test_build_manifest_for_current_exp_records():
    records, _ = load_exp_records(EXP_DIR)
    manifest = build_manifest(
        records,
        embedding_model="BAAI/bge-m3",
        embedding_dim=1024,
        chunker_version=1,
    )

    assert len(manifest.records) == 34
    assert manifest.records["exp:pwn:deepvoid"].chunk_ids[0] == "exp:pwn:deepvoid"
    assert "exp:pwn:deepvoid:access-0" in manifest.records["exp:pwn:deepvoid"].chunk_ids
    assert "exp:pwn:deepvoid:fail-0" in manifest.records["exp:pwn:deepvoid"].chunk_ids


def test_diff_manifest_detects_initial_adds():
    records, _ = load_exp_records(EXP_DIR)
    desired = build_manifest(records, embedding_model="BAAI/bge-m3", embedding_dim=1024, chunker_version=1)

    diff = diff_manifest(None, desired)

    assert len(diff.added) == 34
    assert diff.changed_count == 34
    assert not diff.requires_rebuild


def test_diff_manifest_detects_deleted_record():
    records, _ = load_exp_records(EXP_DIR)
    current = build_manifest(records, embedding_model="BAAI/bge-m3", embedding_dim=1024, chunker_version=1)
    desired = build_manifest(records[1:], embedding_model="BAAI/bge-m3", embedding_dim=1024, chunker_version=1)

    diff = diff_manifest(current, desired)

    assert len(diff.deleted) == 1
    assert diff.changed_count == 1


def test_diff_manifest_requires_rebuild_when_model_changes():
    records, _ = load_exp_records(EXP_DIR)
    current = build_manifest(records, embedding_model="BAAI/bge-m3", embedding_dim=1024, chunker_version=1)
    desired = build_manifest(records, embedding_model="Qwen/Qwen3-Embedding-0.6B", embedding_dim=1024, chunker_version=1)

    diff = diff_manifest(current, desired)

    assert diff.requires_rebuild
    assert diff.rebuild_reason == "embedding model changed"


def test_manifest_round_trips_to_disk(tmp_path):
    records, _ = load_exp_records(EXP_DIR)
    manifest = build_manifest(records, embedding_model="BAAI/bge-m3", embedding_dim=1024, chunker_version=1)
    path = tmp_path / "index_manifest.json"

    save_manifest(path, manifest)
    loaded = load_manifest(path)

    assert loaded == manifest
    assert manifest_to_dict(loaded)["embedding_model"] == "BAAI/bge-m3"
