"""Business functions used by MCP tool registrations."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from .cache import get_cached_provider
from .chunker import chunk_record, chunk_records
from .config import Settings, get_settings
from .embeddings import BgeM3EmbeddingProvider, EmbeddingProvider
from .loader import load_exp_records
from .manifest import build_manifest, diff_manifest, load_manifest, save_manifest
from .search import memory_search, rows_to_results
from .store import LanceDbStore, chunks_to_rows


class StoreLike(Protocol):
    def replace_all(self, rows: list[dict[str, Any]]) -> int: ...
    def add_rows(self, rows: list[dict[str, Any]]) -> int: ...
    def delete_ids(self, ids: list[str]) -> int: ...
    def count_rows(self) -> int: ...
    def all_rows(self) -> list[dict[str, Any]]: ...


def index_status(*, check_exp: bool = False, settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or get_settings()
    manifest = load_manifest(settings.manifest_path)
    result: dict[str, Any] = {
        "exists": manifest is not None,
        "manifest_path": str(settings.manifest_path),
        "index_dir": str(settings.index_dir),
    }
    if manifest is not None:
        result.update(
            {
                "embedding_model": manifest.embedding_model,
                "embedding_dim": manifest.embedding_dim,
                "chunker_version": manifest.chunker_version,
                "record_count": len(manifest.records),
                "chunk_count": sum(len(record.chunk_ids) for record in manifest.records.values()),
            }
        )
    if check_exp:
        records, warnings = load_exp_records(settings.exp_dir)
        desired = build_manifest(
            records,
            embedding_model=settings.embedding_model_name,
            embedding_dim=1024,
            chunker_version=settings.chunker_version,
        )
        diff = diff_manifest(manifest, desired)
        result.update(
            {
                "stale": diff.changed_count > 0 or diff.requires_rebuild,
                "requires_rebuild": diff.requires_rebuild,
                "rebuild_reason": diff.rebuild_reason,
                "pending": {
                    "added": len(diff.added),
                    "updated": len(diff.updated),
                    "deleted": len(diff.deleted),
                    "unchanged": len(diff.unchanged),
                },
                "warnings": warnings,
            }
        )
    return result


def build_exp_index(
    *,
    exp_dir: str | Path | None = None,
    dry_run: bool = False,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    store: StoreLike | None = None,
) -> dict[str, Any]:
    """Build the full index. `dry_run=True` skips embedding and store writes."""

    settings = settings or get_settings()
    source_dir = Path(exp_dir) if exp_dir is not None else settings.exp_dir
    records, warnings = load_exp_records(source_dir)
    provider = embedding_provider
    embedding_dim = 1024 if provider is None else provider.dim
    chunks = chunk_records(records, version=settings.chunker_version)
    manifest = build_manifest(
        records,
        embedding_model=settings.embedding_model_name if provider is None else provider.name,
        embedding_dim=embedding_dim,
        chunker_version=settings.chunker_version,
    )

    rows_written = 0
    if not dry_run:
        provider = provider or get_cached_provider(settings.embedding_model_path)
        vectors = provider.encode([chunk.content for chunk in chunks])
        rows = chunks_to_rows(chunks, vectors)
        target_store = store or LanceDbStore(settings.index_dir)
        rows_written = target_store.replace_all(rows)
        save_manifest(settings.manifest_path, manifest)

    return {
        "dry_run": dry_run,
        "record_count": len(records),
        "chunk_count": len(chunks),
        "chunks_by_kind": _chunks_by_kind(chunks),
        "embedding_model": manifest.embedding_model,
        "embedding_dim": manifest.embedding_dim,
        "chunker_version": manifest.chunker_version,
        "rows_written": rows_written,
        "warnings": warnings,
    }


def update_exp_index(
    *,
    exp_dir: str | Path | None = None,
    dry_run: bool = False,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    store: StoreLike | None = None,
) -> dict[str, Any]:
    """Compute or apply an incremental index update."""

    settings = settings or get_settings()
    source_dir = Path(exp_dir) if exp_dir is not None else settings.exp_dir
    records, warnings = load_exp_records(source_dir)
    provider = embedding_provider
    embedding_dim = 1024 if provider is None else provider.dim
    current = load_manifest(settings.manifest_path)
    desired = build_manifest(
        records,
        embedding_model=settings.embedding_model_name if provider is None else provider.name,
        embedding_dim=embedding_dim,
        chunker_version=settings.chunker_version,
    )
    diff = diff_manifest(current, desired)

    rows_written = 0
    rows_deleted = 0
    if not dry_run and not diff.requires_rebuild:
        provider = provider or get_cached_provider(settings.embedding_model_path)
        target_store = store or LanceDbStore(settings.index_dir)
        record_by_id = _records_by_id(records, settings.chunker_version)
        ids_to_delete = []
        if current is not None:
            for record_id in diff.updated + diff.deleted:
                ids_to_delete.extend(current.records[record_id].chunk_ids)
        rows_deleted = target_store.delete_ids(ids_to_delete)

        chunks_to_add = []
        for record_id in diff.added + diff.updated:
            chunks_to_add.extend(chunk_record(record_by_id[record_id], version=settings.chunker_version))
        if chunks_to_add:
            vectors = provider.encode([chunk.content for chunk in chunks_to_add])
            rows_written = target_store.add_rows(chunks_to_rows(chunks_to_add, vectors))
        save_manifest(settings.manifest_path, desired)

    return {
        "dry_run": dry_run,
        "requires_rebuild": diff.requires_rebuild,
        "rebuild_reason": diff.rebuild_reason,
        "added": diff.added,
        "updated": diff.updated,
        "deleted": diff.deleted,
        "unchanged_count": len(diff.unchanged),
        "changed_count": diff.changed_count,
        "record_count": len(records),
        "rows_written": rows_written,
        "rows_deleted": rows_deleted,
        "warnings": warnings,
    }


def search_exp(
    *,
    query: str,
    challenge: str | None = None,
    technique_tag: list[str] | None = None,
    status: str | None = None,
    limit: int = 5,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    store: StoreLike | None = None,
) -> dict[str, Any]:
    return _search(
        query=query,
        challenge=challenge,
        technique_tag=technique_tag,
        status=status,
        kind=None,
        limit=limit,
        settings=settings,
        embedding_provider=embedding_provider,
        store=store,
    )


def search_success(
    *,
    query: str,
    challenge: str | None = None,
    technique_tag: list[str] | None = None,
    status: str | None = None,
    limit: int = 5,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    store: StoreLike | None = None,
) -> dict[str, Any]:
    return _search(
        query=query,
        challenge=challenge,
        technique_tag=technique_tag,
        status=status,
        kind="access",
        limit=limit,
        settings=settings,
        embedding_provider=embedding_provider,
        store=store,
    )


def search_failures(
    *,
    query: str,
    challenge: str | None = None,
    technique_tag: list[str] | None = None,
    status: str | None = None,
    limit: int = 5,
    settings: Settings | None = None,
    embedding_provider: EmbeddingProvider | None = None,
    store: StoreLike | None = None,
) -> dict[str, Any]:
    return _search(
        query=query,
        challenge=challenge,
        technique_tag=technique_tag,
        status=status,
        kind="fail",
        limit=limit,
        settings=settings,
        embedding_provider=embedding_provider,
        store=store,
    )


def get_exp_record(
    *,
    id: str | None = None,
    name: str | None = None,
    challenge: str | None = None,
    store: StoreLike | None = None,
    settings: Settings | None = None,
) -> dict[str, Any]:
    """Return a full record chunk by id or by name/challenge."""

    if not id and not name:
        raise ValueError("id or name is required")
    settings = settings or get_settings()
    rows = (store or LanceDbStore(settings.index_dir)).all_rows()
    matches = []
    for row in rows:
        if row.get("kind") != "record":
            continue
        if id and row.get("id") != id:
            continue
        if name and row.get("name") != name:
            continue
        if challenge and row.get("challenge") != challenge:
            continue
        matches.append(row)
    return {"count": len(matches), "records": [_record_result(row) for row in matches]}


def list_exp_filters(*, store: StoreLike | None = None, settings: Settings | None = None) -> dict[str, Any]:
    settings = settings or get_settings()
    rows = (store or LanceDbStore(settings.index_dir)).all_rows()
    tags = set()
    for row in rows:
        tags.update(part.strip() for part in str(row.get("technique_tag", "")).split(",") if part.strip())
    return {
        "challenge": sorted({row.get("challenge", "") for row in rows if row.get("challenge")}),
        "status": sorted({row.get("status", "") for row in rows if row.get("status")}),
        "kind": sorted({row.get("kind", "") for row in rows if row.get("kind")}),
        "technique_tag": sorted(tags),
        "name_count": len({row.get("name", "") for row in rows if row.get("name")}),
    }


def _search(
    *,
    query: str,
    challenge: str | None,
    technique_tag: list[str] | None,
    status: str | None,
    kind: str | None,
    limit: int,
    settings: Settings | None,
    embedding_provider: EmbeddingProvider | None,
    store: StoreLike | None,
) -> dict[str, Any]:
    settings = settings or get_settings()
    provider = embedding_provider or get_cached_provider(settings.embedding_model_path)
    target_store = store or LanceDbStore(settings.index_dir)
    query_vector = provider.encode([query])[0]
    if hasattr(target_store, "hybrid_search"):
        rows = target_store.hybrid_search(
            query=query,
            vector=query_vector,
            challenge=challenge,
            status=status,
            technique_tag=technique_tag,
            kind=kind,
            limit=limit,
        )
        results = rows_to_results(rows)
    else:
        rows = target_store.all_rows()
        results = memory_search(
            rows,
            query=query,
            query_vector=query_vector,
            challenge=challenge,
            status=status,
            technique_tag=technique_tag,
            kind=kind,
            limit=limit,
        )
    return {"query": query, "count": len(results), "results": results}


def _record_result(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row.get("id", ""),
        "challenge": row.get("challenge", ""),
        "name": row.get("name", ""),
        "technique": row.get("technique", ""),
        "status": row.get("status", ""),
        "technique_tag": row.get("technique_tag", ""),
        "content": row.get("content", ""),
    }


def _records_by_id(records, version: int) -> dict[str, Any]:
    return {chunk_record(record, version=version)[0].id: record for record in records}


def _chunks_by_kind(chunks) -> dict[str, int]:
    counts = {"record": 0, "access": 0, "fail": 0}
    for chunk in chunks:
        counts[chunk.kind] += 1
    return counts
