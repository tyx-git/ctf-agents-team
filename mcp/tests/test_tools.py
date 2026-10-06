import json
import shutil
from pathlib import Path

from ctf_vector_db.config import Settings
from ctf_vector_db.embeddings import DeterministicEmbeddingProvider
from ctf_vector_db.tools import (
    build_exp_index,
    get_exp_record,
    index_status,
    list_exp_filters,
    search_exp,
    search_failures,
    search_success,
    update_exp_index,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
EXP_DIR = REPO_ROOT / "exp"


def make_settings(tmp_path):
    return Settings(
        exp_dir=EXP_DIR,
        index_dir=tmp_path / "lancedb",
        manifest_path=tmp_path / "index_manifest.json",
        embedding_model_path=tmp_path / "embedding_model" / "bge-m3",
        embedding_model_name="BAAI/bge-m3",
        chunker_version=1,
    )


class FakeStore:
    def __init__(self):
        self.rows = []
        self.deleted = []

    def replace_all(self, rows):
        self.rows = list(rows)
        return len(rows)

    def add_rows(self, rows):
        self.rows.extend(rows)
        return len(rows)

    def delete_ids(self, ids):
        self.deleted.extend(ids)
        id_set = set(ids)
        self.rows = [row for row in self.rows if row["id"] not in id_set]
        return len(ids)

    def count_rows(self):
        return len(self.rows)

    def all_rows(self):
        return list(self.rows)


def test_build_exp_index_dry_run_reports_expected_counts(tmp_path):
    result = build_exp_index(dry_run=True, settings=make_settings(tmp_path))

    assert result["dry_run"] is True
    assert result["record_count"] == 34
    assert result["chunk_count"] == 274
    assert result["chunks_by_kind"] == {"record": 34, "access": 188, "fail": 52}
    assert result["embedding_model"] == "BAAI/bge-m3"


def test_index_status_reports_missing_manifest(tmp_path):
    result = index_status(settings=make_settings(tmp_path))

    assert result["exists"] is False


def test_index_status_check_exp_reports_pending_adds_without_manifest(tmp_path):
    result = index_status(check_exp=True, settings=make_settings(tmp_path))

    assert result["exists"] is False
    assert result["stale"] is True
    assert result["pending"]["added"] == 34
    assert result["pending"]["updated"] == 0
    assert result["pending"]["deleted"] == 0


def test_update_exp_index_dry_run_reports_initial_adds(tmp_path):
    result = update_exp_index(dry_run=True, settings=make_settings(tmp_path))

    assert result["dry_run"] is True
    assert result["changed_count"] == 34
    assert len(result["added"]) == 34
    assert not result["requires_rebuild"]


def test_update_exp_index_writes_manifest_when_not_dry_run(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)

    first = update_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)
    second = update_exp_index(dry_run=True, settings=settings, embedding_provider=provider)

    assert first["changed_count"] == 34
    assert settings.manifest_path.exists()
    assert second["changed_count"] == 0
    assert second["unchanged_count"] == 34


def test_build_exp_index_writes_rows_with_injected_store_and_provider(tmp_path):
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)

    result = build_exp_index(
        dry_run=False,
        settings=make_settings(tmp_path),
        embedding_provider=provider,
        store=store,
    )

    assert result["rows_written"] == 274
    assert result["embedding_dim"] == 32
    assert store.count_rows() == 274
    assert store.rows[0]["vector"]


def test_update_exp_index_initial_apply_writes_rows_with_injected_store_and_provider(tmp_path):
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)

    result = update_exp_index(
        dry_run=False,
        settings=make_settings(tmp_path),
        embedding_provider=provider,
        store=store,
    )

    assert result["changed_count"] == 34
    assert result["rows_written"] == 274
    assert result["rows_deleted"] == 0
    assert store.count_rows() == 274


def test_search_tools_use_injected_store_and_provider(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    all_results = search_exp(query="canary", challenge="Pwn", settings=settings, embedding_provider=provider, store=store)
    success_results = search_success(query="canary", challenge="Pwn", settings=settings, embedding_provider=provider, store=store)
    failure_results = search_failures(query="失败", settings=settings, embedding_provider=provider, store=store)

    assert all_results["count"] > 0
    assert success_results["count"] > 0
    assert all(result["kind"] == "access" for result in success_results["results"])
    assert failure_results["count"] > 0
    assert all(result["kind"] == "fail" for result in failure_results["results"])


def test_list_exp_filters_aggregates_store_rows(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    filters = list_exp_filters(store=store, settings=settings)

    assert "Pwn" in filters["challenge"]
    assert "solved" in filters["status"]
    assert filters["kind"] == ["access", "fail", "record"]
    assert filters["name_count"] == 34


def test_get_exp_record_by_id_and_name(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    by_id = get_exp_record(id="exp:pwn:deepvoid", store=store, settings=settings)
    by_name = get_exp_record(name="DeepVoid", challenge="Pwn", store=store, settings=settings)

    assert by_id["count"] == 1
    assert by_id["records"][0]["name"] == "DeepVoid"
    assert by_name["count"] == 1
    assert by_name["records"][0]["id"] == "exp:pwn:deepvoid"


def test_update_exp_index_deletes_removed_record_chunks(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    exp_copy = tmp_path / "exp_copy"
    shutil.copytree(EXP_DIR, exp_copy)
    pwn_path = exp_copy / "pwn" / "pwn.jsonl"
    lines = pwn_path.read_text(encoding="utf-8").splitlines()
    pwn_path.write_text("\n".join(line for line in lines if '"name": "DeepVoid"' not in line) + "\n", encoding="utf-8")

    result = update_exp_index(
        exp_dir=exp_copy,
        dry_run=False,
        settings=settings,
        embedding_provider=provider,
        store=store,
    )

    assert "exp:pwn:deepvoid" in result["deleted"]
    assert result["rows_deleted"] == 9
    assert store.count_rows() == 265
    assert not any(row["id"].startswith("exp:pwn:deepvoid") for row in store.rows)


def test_update_exp_index_replaces_modified_record_chunks(tmp_path):
    settings = make_settings(tmp_path)
    store = FakeStore()
    provider = DeterministicEmbeddingProvider(dim=32)
    build_exp_index(dry_run=False, settings=settings, embedding_provider=provider, store=store)

    exp_copy = tmp_path / "exp_copy"
    shutil.copytree(EXP_DIR, exp_copy)
    crypto_path = exp_copy / "crypto" / "crypto.jsonl"
    record = json.loads(crypto_path.read_text(encoding="utf-8").splitlines()[0])
    record["experience"][0] = record["experience"][0] + " 增量更新测试。"
    crypto_path.write_text(json.dumps(record, ensure_ascii=False) + "\n", encoding="utf-8")

    result = update_exp_index(
        exp_dir=exp_copy,
        dry_run=False,
        settings=settings,
        embedding_provider=provider,
        store=store,
    )

    assert result["updated"] == ["exp:crypto:maybeeasyrsa"]
    assert result["rows_deleted"] == 5
    assert result["rows_written"] == 5
    assert store.count_rows() == 274
    assert any("增量更新测试" in row["content"] for row in store.rows if row["id"] == "exp:crypto:maybeeasyrsa")
