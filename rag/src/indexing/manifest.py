"""索引 manifest：记录构建版本、embedding 指纹、记录/chunk 映射与统计。"""

from __future__ import annotations

import hashlib
import json
import os
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from contracts import CHUNK_SCHEMA_VERSION, CHUNKER_VERSION, Chunk
from embeddings.base import EmbeddingProvider
from tagging import TAG_TAXONOMY_VERSION

# manifest 自身的 JSON 结构版本；字段增删/语义变化时递增。
# 2: 增加可选的 FTS 索引信息。
MANIFEST_SCHEMA_VERSION = 2


@dataclass(frozen=True)
class EmbeddingInfo:
    """构建索引时实际使用的 embedding 配置。"""

    provider: str
    model: str
    dim: int
    normalize: bool
    fingerprint: str


@dataclass(frozen=True)
class FtsInfo:
    """构建索引时实际使用的 FTS 配置；旧索引没有该字段。"""

    field: str
    index_name: str
    tokenizer: str
    language: str
    created_at: str


@dataclass(frozen=True)
class RecordInfo:
    """一个 record/document 在索引中的归属信息。"""

    source_type: str
    source_path: str
    record_hash: str
    chunk_ids: tuple[str, ...]


@dataclass(frozen=True)
class IndexManifest:
    """可写入 JSON 的索引快照。"""

    schema_version: int
    chunk_schema_version: int
    chunker_version: str
    tag_taxonomy_version: str
    created_at: str
    table: str
    index_hash: str
    embedding: EmbeddingInfo
    counts: dict[str, Any]
    sources: dict[str, dict[str, Any]]
    records: dict[str, RecordInfo]
    fts: FtsInfo | None = None


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _percentile(values: list[int], percent: int) -> int:
    if not values:
        return 0
    ordered = sorted(values)
    index = round((len(ordered) - 1) * percent / 100)
    return ordered[min(len(ordered) - 1, max(0, index))]


def _build_records(chunks: Iterable[Chunk]) -> dict[str, RecordInfo]:
    grouped: dict[str, list[Chunk]] = {}
    for chunk in chunks:
        grouped.setdefault(chunk.record_id, []).append(chunk)

    records: dict[str, RecordInfo] = {}
    for record_id in sorted(grouped):
        record_chunks = grouped[record_id]
        first = record_chunks[0]
        if any(
            chunk.source_type != first.source_type or chunk.source_path != first.source_path
            for chunk in record_chunks
        ):
            raise ValueError(f"record {record_id} 的 source_type/source_path 不一致")
        if any(chunk.record_hash != first.record_hash for chunk in record_chunks):
            raise ValueError(f"record {record_id} 的 record_hash 不一致")
        records[record_id] = RecordInfo(
            source_type=first.source_type,
            source_path=first.source_path,
            record_hash=first.record_hash,
            chunk_ids=tuple(sorted(chunk.chunk_id for chunk in record_chunks)),
        )
    return records


def _build_sources(records: dict[str, RecordInfo]) -> dict[str, dict[str, Any]]:
    grouped: dict[str, list[tuple[str, RecordInfo]]] = {}
    for record_id, record in records.items():
        grouped.setdefault(record.source_type, []).append((record_id, record))

    sources: dict[str, dict[str, Any]] = {}
    for source_type in sorted(grouped):
        items = grouped[source_type]
        fingerprint_payload = "\n".join(
            f"{record_id}:{record.record_hash}" for record_id, record in sorted(items)
        )
        sources[source_type] = {
            "record_count": len(items),
            "chunk_count": sum(len(record.chunk_ids) for _, record in items),
            "source_paths": sorted({record.source_path for _, record in items}),
            "fingerprint": _sha256(fingerprint_payload),
        }
    return sources


def build_manifest(
    chunks: Iterable[Chunk],
    *,
    provider: EmbeddingProvider,
    table: str,
    created_at: str | None = None,
    fts: FtsInfo | None = None,
) -> IndexManifest:
    """根据本次实际写入的 chunks 生成 manifest。"""

    chunk_list = list(chunks)
    if not chunk_list:
        raise ValueError("cannot build manifest for empty chunks")

    records = _build_records(chunk_list)
    sources = _build_sources(records)
    by_source = Counter(chunk.source_type for chunk in chunk_list)
    by_kind = Counter(chunk.kind for chunk in chunk_list)
    by_role = Counter(chunk.evidence_role for chunk in chunk_list)

    ordered_for_hash = sorted(chunk_list, key=lambda chunk: chunk.chunk_id)
    hash_payload = "\n".join(
        f"{chunk.chunk_id}:{chunk.chunk_hash}" for chunk in ordered_for_hash
    )
    index_hash = _sha256(f"{hash_payload}\n{provider.fingerprint()}")

    tokens = [chunk.token_count for chunk in chunk_list]
    counts: dict[str, Any] = {
        "record_count": len(records),
        "chunk_count": len(chunk_list),
        "by_source": dict(sorted(by_source.items())),
        "by_kind": dict(sorted(by_kind.items())),
        "by_evidence_role": dict(sorted(by_role.items())),
        "token_p50": _percentile(tokens, 50),
        "token_p95": _percentile(tokens, 95),
        "token_max": max(tokens),
    }

    return IndexManifest(
        schema_version=MANIFEST_SCHEMA_VERSION,
        chunk_schema_version=CHUNK_SCHEMA_VERSION,
        chunker_version=CHUNKER_VERSION,
        tag_taxonomy_version=TAG_TAXONOMY_VERSION,
        created_at=created_at or datetime.now(timezone.utc).isoformat(),
        table=table,
        index_hash=index_hash,
        embedding=EmbeddingInfo(
            provider=provider.name,
            model=provider.model,
            dim=provider.dim,
            normalize=provider.normalize,
            fingerprint=provider.fingerprint(),
        ),
        counts=counts,
        sources=sources,
        records=records,
        fts=fts,
    )


def manifest_to_dict(manifest: IndexManifest) -> dict[str, Any]:
    """展开成可 JSON 序列化的普通 dict。"""

    return {
        "schema_version": manifest.schema_version,
        "chunk_schema_version": manifest.chunk_schema_version,
        "chunker_version": manifest.chunker_version,
        "tag_taxonomy_version": manifest.tag_taxonomy_version,
        "created_at": manifest.created_at,
        "table": manifest.table,
        "index_hash": manifest.index_hash,
        "embedding": {
            "provider": manifest.embedding.provider,
            "model": manifest.embedding.model,
            "dim": manifest.embedding.dim,
            "normalize": manifest.embedding.normalize,
            "fingerprint": manifest.embedding.fingerprint,
        },
        "fts": (
            {
                "field": manifest.fts.field,
                "index_name": manifest.fts.index_name,
                "tokenizer": manifest.fts.tokenizer,
                "language": manifest.fts.language,
                "created_at": manifest.fts.created_at,
            }
            if manifest.fts is not None
            else None
        ),
        "counts": manifest.counts,
        "sources": manifest.sources,
        "records": {
            record_id: {
                "source_type": record.source_type,
                "source_path": record.source_path,
                "record_hash": record.record_hash,
                "chunk_ids": list(record.chunk_ids),
            }
            for record_id, record in sorted(manifest.records.items())
        },
    }


def write_manifest(path: str | Path, manifest: IndexManifest) -> None:
    """原子写 manifest：先写临时文件，再替换目标。"""

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(f"{target.name}.{os.getpid()}.tmp")
    payload = json.dumps(manifest_to_dict(manifest), ensure_ascii=False, indent=2)
    temporary.write_text(payload + "\n", encoding="utf-8")
    os.replace(temporary, target)


def load_manifest(path: str | Path) -> IndexManifest:
    """读取 manifest；字段缺失时让 KeyError/TypeError 直接暴露。"""

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    embedding = data["embedding"]
    fts_data = data.get("fts")
    fts = (
        FtsInfo(
            field=fts_data["field"],
            index_name=fts_data["index_name"],
            tokenizer=fts_data["tokenizer"],
            language=fts_data["language"],
            created_at=fts_data["created_at"],
        )
        if fts_data
        else None
    )
    records = {
        record_id: RecordInfo(
            source_type=item["source_type"],
            source_path=item["source_path"],
            record_hash=item["record_hash"],
            chunk_ids=tuple(item["chunk_ids"]),
        )
        for record_id, item in data["records"].items()
    }
    return IndexManifest(
        schema_version=data["schema_version"],
        chunk_schema_version=data["chunk_schema_version"],
        chunker_version=data["chunker_version"],
        tag_taxonomy_version=data["tag_taxonomy_version"],
        created_at=data["created_at"],
        table=data["table"],
        index_hash=data["index_hash"],
        embedding=EmbeddingInfo(
            provider=embedding["provider"],
            model=embedding["model"],
            dim=embedding["dim"],
            normalize=embedding["normalize"],
            fingerprint=embedding["fingerprint"],
        ),
        counts=data["counts"],
        sources=data["sources"],
        records=records,
        fts=fts,
    )
