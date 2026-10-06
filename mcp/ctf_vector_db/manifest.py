"""Index manifest helpers for incremental updates."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .chunker import chunk_record, record_hash
from .models import ExpRecord

SCHEMA_VERSION = 1


@dataclass(frozen=True)
class ManifestRecord:
    file: str
    line: int
    hash: str
    chunk_ids: list[str]


@dataclass(frozen=True)
class IndexManifest:
    schema_version: int
    embedding_model: str
    embedding_dim: int
    chunker_version: int
    records: dict[str, ManifestRecord] = field(default_factory=dict)


@dataclass(frozen=True)
class IndexDiff:
    added: list[str]
    updated: list[str]
    deleted: list[str]
    unchanged: list[str]
    requires_rebuild: bool = False
    rebuild_reason: str = ""

    @property
    def changed_count(self) -> int:
        return len(self.added) + len(self.updated) + len(self.deleted)


def load_manifest(path: str | Path) -> IndexManifest | None:
    manifest_path = Path(path)
    if not manifest_path.exists():
        return None
    with manifest_path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return manifest_from_dict(data)


def save_manifest(path: str | Path, manifest: IndexManifest) -> None:
    manifest_path = Path(path)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    with manifest_path.open("w", encoding="utf-8") as handle:
        json.dump(manifest_to_dict(manifest), handle, ensure_ascii=False, indent=2, sort_keys=True)
        handle.write("\n")


def build_manifest(
    records: list[ExpRecord],
    *,
    embedding_model: str,
    embedding_dim: int,
    chunker_version: int,
) -> IndexManifest:
    manifest_records: dict[str, ManifestRecord] = {}
    for record in records:
        chunks = chunk_record(record, version=chunker_version)
        record_id = chunks[0].id
        manifest_records[record_id] = ManifestRecord(
            file=record.file,
            line=record.line,
            hash=record_hash(record),
            chunk_ids=[chunk.id for chunk in chunks],
        )

    return IndexManifest(
        schema_version=SCHEMA_VERSION,
        embedding_model=embedding_model,
        embedding_dim=embedding_dim,
        chunker_version=chunker_version,
        records=manifest_records,
    )


def diff_manifest(
    current: IndexManifest | None,
    desired: IndexManifest,
) -> IndexDiff:
    if current is None:
        return IndexDiff(
            added=sorted(desired.records),
            updated=[],
            deleted=[],
            unchanged=[],
        )

    rebuild_reason = _rebuild_reason(current, desired)
    if rebuild_reason:
        return IndexDiff(
            added=[],
            updated=[],
            deleted=[],
            unchanged=[],
            requires_rebuild=True,
            rebuild_reason=rebuild_reason,
        )

    current_ids = set(current.records)
    desired_ids = set(desired.records)
    added = sorted(desired_ids - current_ids)
    deleted = sorted(current_ids - desired_ids)
    updated = sorted(
        record_id
        for record_id in current_ids & desired_ids
        if current.records[record_id].hash != desired.records[record_id].hash
        or current.records[record_id].chunk_ids != desired.records[record_id].chunk_ids
    )
    unchanged = sorted((current_ids & desired_ids) - set(updated))

    return IndexDiff(added=added, updated=updated, deleted=deleted, unchanged=unchanged)


def manifest_to_dict(manifest: IndexManifest) -> dict[str, Any]:
    return {
        "schema_version": manifest.schema_version,
        "embedding_model": manifest.embedding_model,
        "embedding_dim": manifest.embedding_dim,
        "chunker_version": manifest.chunker_version,
        "records": {
            record_id: {
                "file": record.file,
                "line": record.line,
                "hash": record.hash,
                "chunk_ids": record.chunk_ids,
            }
            for record_id, record in sorted(manifest.records.items())
        },
    }


def manifest_from_dict(data: dict[str, Any]) -> IndexManifest:
    records = {
        record_id: ManifestRecord(
            file=value["file"],
            line=int(value["line"]),
            hash=value["hash"],
            chunk_ids=list(value["chunk_ids"]),
        )
        for record_id, value in data.get("records", {}).items()
    }
    return IndexManifest(
        schema_version=int(data["schema_version"]),
        embedding_model=str(data["embedding_model"]),
        embedding_dim=int(data["embedding_dim"]),
        chunker_version=int(data["chunker_version"]),
        records=records,
    )


def _rebuild_reason(current: IndexManifest, desired: IndexManifest) -> str:
    if current.schema_version != desired.schema_version:
        return "manifest schema version changed"
    if current.embedding_model != desired.embedding_model:
        return "embedding model changed"
    if current.embedding_dim != desired.embedding_dim:
        return "embedding dimension changed"
    if current.chunker_version != desired.chunker_version:
        return "chunker version changed"
    return ""
