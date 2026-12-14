"""RAG 对外 API：稳定、JSON 友好的单条入口。

设计约定：

1. 每个函数返回可直接 ``json.dumps`` 的 dict，**不打印任何内容**——CLI 的
   ``--json`` 输出与 MCP stdio 的 JSON-RPC 帧都靠 stdout，日志只写
   ``rag/log/rag.log``。
2. 失败统一抛 :class:`RagApiError`：``code`` 是稳定字符串，``message`` 给人看。
3. 嵌入模型只在 ``search`` / ``update`` / ``_build`` 里加载；``status`` /
   ``facets`` / ``get_record`` 完全不碰模型、毫秒级返回，``check`` 不加载模型
   但会重解析整份语料（耗时与语料规模成正比）。
4. 读连接与 manifest 按"路径 + manifest 指纹"缓存；``update`` / ``_build`` 写盘前
   先释放连接，避免 Windows 下替换索引目录时被句柄占用。
"""

from __future__ import annotations

import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

import pyarrow.compute as pc

from embeddings.base import EmbeddingProvider
from embeddings.bge_m3 import BgeM3EmbeddingProvider
from indexing.build import build_index
from indexing.manifest import IndexManifest, load_manifest
from indexing.update import IndexStateError, check_index, update_index
from log import log_operation
from retrieval.dense import IndexMismatchError
from retrieval.hybrid import HybridRetriever, Thresholds
from stores.lance import LanceChunkStore

API_VERSION = "1.0.0"

# api/api.py -> api -> src -> rag -> 仓库根
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_INDEX_DIR = REPO_ROOT / "rag" / "data" / "lancedb"
DEFAULT_MANIFEST = REPO_ROOT / "rag" / "data" / "index_manifest.json"
DEFAULT_MODEL = REPO_ROOT / "rag" / "bge-m3"
DEFAULT_EXP_DIR = REPO_ROOT / "exp"
DEFAULT_KNOWLEDGE_DIR = REPO_ROOT / "knowledge"

# exp 用 CamelCase，knowledge 的 categories[0] 用英文小写（reverse 而非 Re）；
# search 两种写法都接受，查库前统一展开成 IN 列表。
_CHALLENGE_ALIASES: dict[str, str] = {
    "web": "Web",
    "pwn": "Pwn",
    "re": "Re",
    "reverse": "Re",
    "mobile": "Mobile",
    "misc": "Misc",
    "crypto": "Crypto",
    "forensics": "Forensics",
}
_CHALLENGES = tuple(sorted(set(_CHALLENGE_ALIASES.values())))
_KINDS = ("record", "access", "fail", "section")
_STATUSES = ("solved", "partial")
_SOURCE_TYPES = ("exp", "knowledge")

# 记录级元数据只需要这些小列；整表含 1024 维 vector，必须显式排除。
_META_COLUMNS = (
    "record_id",
    "source_type",
    "source_path",
    "source_line",
    "challenge",
    "status",
    "name",
    "categories",
    "tags",
    "technique",
)

# get_record 要回正文，但仍然不需要 vector。
_RECORD_COLUMNS = _META_COLUMNS + (
    "chunk_id",
    "kind",
    "evidence_role",
    "content",
    "approach",
    "why_failed",
    "lesson",
    "part_index",
    "item_index",
    "record_hash",
)

_KIND_ORDER = {"record": 0, "access": 1, "fail": 2, "section": 3}


class RagApiError(RuntimeError):
    """带稳定错误码的 API 异常。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": str(self)}


@dataclass(frozen=True)
class ApiConfig:
    """一次调用用到的全部路径与检索参数。"""

    index_dir: Path = DEFAULT_INDEX_DIR
    manifest_path: Path = DEFAULT_MANIFEST
    model_dir: Path = DEFAULT_MODEL
    exp_dir: Path = DEFAULT_EXP_DIR
    knowledge_dir: Path = DEFAULT_KNOWLEDGE_DIR
    table_name: str = "chunks"
    candidate_limit: int = 50
    answer_threshold: float = 0.6374
    weak_threshold: float = 0.5900
    max_length: int = 2048
    threads: int = 8


def default_config() -> ApiConfig:
    """默认配置；路径类字段可用 ``CTFRAG_*`` 环境变量覆盖。"""

    return ApiConfig(
        index_dir=_env_path("CTFRAG_INDEX_DIR", DEFAULT_INDEX_DIR),
        manifest_path=_env_path("CTFRAG_MANIFEST", DEFAULT_MANIFEST),
        model_dir=_env_path("CTFRAG_MODEL", DEFAULT_MODEL),
        exp_dir=_env_path("CTFRAG_EXP_DIR", DEFAULT_EXP_DIR),
        knowledge_dir=_env_path("CTFRAG_KNOWLEDGE_DIR", DEFAULT_KNOWLEDGE_DIR),
    )


def _env_path(name: str, default: Path) -> Path:
    value = os.environ.get(name)
    return Path(value).expanduser() if value else default


# ---------------------------------------------------------------------------
# 缓存与索引访问
# ---------------------------------------------------------------------------

_LOCK = threading.RLock()
_MANIFEST_CACHE: tuple[tuple[Any, ...], IndexManifest] | None = None
_META_CACHE: tuple[tuple[Any, ...], dict[str, dict[str, Any]]] | None = None
_PROVIDER_CACHE: tuple[tuple[Any, ...], EmbeddingProvider] | None = None
_RETRIEVER_CACHE: tuple[tuple[Any, ...], HybridRetriever] | None = None


def _manifest_stat(config: ApiConfig) -> tuple[int, int] | None:
    try:
        stat = config.manifest_path.stat()
    except FileNotFoundError:
        return None
    return stat.st_mtime_ns, stat.st_size


def _manifest(config: ApiConfig) -> IndexManifest:
    stat = _manifest_stat(config)
    if stat is None:
        raise RagApiError(
            "index_missing",
            f"索引 manifest 不存在: {config.manifest_path}；"
            "首次使用请先 build，日常请 update",
        )

    global _MANIFEST_CACHE
    key = (str(config.manifest_path), stat)
    with _LOCK:
        if _MANIFEST_CACHE is not None and _MANIFEST_CACHE[0] == key:
            return _MANIFEST_CACHE[1]
        try:
            manifest = load_manifest(config.manifest_path)
        except (KeyError, TypeError, ValueError, OSError) as exc:
            raise RagApiError(
                "index_mismatch", f"manifest 无法解析: {config.manifest_path}: {exc}"
            ) from exc
        _MANIFEST_CACHE = (key, manifest)
        return manifest


def _provider(config: ApiConfig) -> EmbeddingProvider:
    global _PROVIDER_CACHE
    key = (str(config.model_dir), config.max_length, config.threads)
    with _LOCK:
        if _PROVIDER_CACHE is not None and _PROVIDER_CACHE[0] == key:
            return _PROVIDER_CACHE[1]
        try:
            provider = BgeM3EmbeddingProvider(
                config.model_dir,
                max_length=config.max_length,
                threads=config.threads,
            )
        except (OSError, ValueError) as exc:
            raise RagApiError(
                "model_missing", f"嵌入模型不可用: {config.model_dir}: {exc}"
            ) from exc
        _PROVIDER_CACHE = (key, provider)
        return provider


def _close_retriever() -> None:
    global _RETRIEVER_CACHE
    if _RETRIEVER_CACHE is None:
        return
    retriever = _RETRIEVER_CACHE[1]
    _RETRIEVER_CACHE = None
    for part in (retriever.dense, retriever.fts):
        close = getattr(part, "close", None)
        if close is not None:
            close()


def _retriever(config: ApiConfig) -> HybridRetriever:
    manifest = _manifest(config)
    if manifest.fts is None:
        raise RagApiError(
            "index_without_fts",
            "索引没有 FTS 信息，请运行 update 或 build 重建索引",
        )

    global _RETRIEVER_CACHE
    key = (
        str(config.index_dir),
        str(config.manifest_path),
        manifest.index_hash,
        manifest.fts.index_name,
        str(config.model_dir),
        config.max_length,
        config.threads,
        config.candidate_limit,
        config.answer_threshold,
        config.weak_threshold,
    )
    with _LOCK:
        if _RETRIEVER_CACHE is not None and _RETRIEVER_CACHE[0] == key:
            return _RETRIEVER_CACHE[1]
        _close_retriever()
        provider = _provider(config)
        try:
            retriever = HybridRetriever(
                config.index_dir,
                config.manifest_path,
                provider,
                table_name=config.table_name,
                candidate_limit=config.candidate_limit,
                thresholds=Thresholds(
                    answer=config.answer_threshold,
                    weak=config.weak_threshold,
                ),
            )
        except IndexMismatchError as exc:
            raise RagApiError(
                "index_mismatch",
                f"索引与当前配置不匹配: {exc}；请运行 build 重建",
            ) from exc
        _RETRIEVER_CACHE = (key, retriever)
        return retriever


def _invalidate(*, close: bool = False) -> None:
    """丢弃 manifest/meta 缓存；``close`` 为真时同时释放读连接。"""

    global _MANIFEST_CACHE, _META_CACHE
    with _LOCK:
        if close:
            _close_retriever()
        _MANIFEST_CACHE = None
        _META_CACHE = None


def _read_arrow(config: ApiConfig, columns: Sequence[str]):
    """打开一张表并按列读取；不把 store 留在缓存里。"""

    if not config.index_dir.is_dir():
        raise RagApiError("index_missing", f"索引目录不存在: {config.index_dir}")
    store = LanceChunkStore(config.index_dir)
    try:
        return store.read_arrow(config.table_name, columns=columns)
    except (OSError, ValueError) as exc:
        raise RagApiError(
            "index_missing",
            f"索引表不可读: {config.index_dir / config.table_name}: {exc}",
        ) from exc
    finally:
        store.close()


def _meta(config: ApiConfig) -> dict[str, dict[str, Any]]:
    """record_id -> 记录级元数据；一次扫描供 search/facets/get_record 复用。"""

    manifest = _manifest(config)
    global _META_CACHE
    key = (str(config.index_dir), str(config.manifest_path), manifest.index_hash)
    with _LOCK:
        if _META_CACHE is not None and _META_CACHE[0] == key:
            return _META_CACHE[1]

    arrow = _read_arrow(config, _META_COLUMNS)
    records: dict[str, dict[str, Any]] = {}
    for row in arrow.to_pylist():
        record_id = row["record_id"]
        if record_id in records:
            continue
        records[record_id] = {
            "record_id": record_id,
            "source_type": row["source_type"],
            "source_path": row["source_path"],
            "source_line": int(row["source_line"] or 0),
            "challenge": row.get("challenge") or "",
            "status": row.get("status") or "",
            "name": row.get("name") or "",
            "categories": list(row.get("categories") or []),
            "tags": list(row.get("tags") or []),
            "technique": row.get("technique") or "",
        }

    with _LOCK:
        _META_CACHE = (key, records)
    return records


# ---------------------------------------------------------------------------
# 校验与序列化
# ---------------------------------------------------------------------------


def _require_query(query: str) -> str:
    if not isinstance(query, str) or not query.strip():
        raise RagApiError("invalid_argument", "query 必须是非空字符串")
    return query.strip()


def _require_limit(limit: int, *, maximum: int) -> int:
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise RagApiError("invalid_argument", f"limit 必须是 1..{maximum} 的整数")
    if not 1 <= limit <= maximum:
        raise RagApiError("invalid_argument", f"limit 必须在 1..{maximum} 之间")
    return limit


def _challenge_variants(value: str) -> list[str]:
    canonical = _CHALLENGE_ALIASES.get(value.strip().lower())
    if canonical is None:
        raise RagApiError(
            "invalid_argument",
            f"未知 challenge: {value!r}；可选 {list(_CHALLENGES)}",
        )
    variants = {canonical, canonical.lower()}
    variants.update(
        raw for raw, target in _CHALLENGE_ALIASES.items() if target == canonical
    )
    return sorted(variants)


def _build_filters(
    *,
    challenge: str | None,
    source_type: str | None,
    kind: str | None,
    status: str | None,
) -> dict[str, str | list[str]] | None:
    filters: dict[str, str | list[str]] = {}
    if challenge is not None:
        filters["challenge"] = _challenge_variants(challenge)
    if source_type is not None:
        if source_type not in _SOURCE_TYPES:
            raise RagApiError(
                "invalid_argument", f"source_type 只能是 {list(_SOURCE_TYPES)}"
            )
        filters["source_type"] = source_type
    if kind is not None:
        if kind not in _KINDS:
            raise RagApiError("invalid_argument", f"kind 只能是 {list(_KINDS)}")
        filters["kind"] = kind
    if status is not None:
        if status not in _STATUSES:
            raise RagApiError("invalid_argument", f"status 只能是 {list(_STATUSES)}")
        filters["status"] = status
    return filters or None


def _filters_repr(
    filters: Mapping[str, str | list[str]] | None,
) -> dict[str, str | list[str]]:
    if not filters:
        return {}
    return {
        key: value if isinstance(value, str) else list(value)
        for key, value in sorted(filters.items())
    }


def _jsonable(value: Any) -> Any:
    """把 dataclass / Path / tuple 递归转成 JSON 友好值。"""

    if isinstance(value, Path):
        return str(value)
    if isinstance(value, tuple):
        return [_jsonable(item) for item in value]
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    return value


def _chunk_payload(fused) -> dict[str, Any]:
    chunk = fused.chunk
    return {
        "chunk_id": chunk.chunk_id,
        "kind": chunk.kind,
        "evidence_role": chunk.evidence_role,
        "score": fused.score,
        "sources": list(fused.sources),
        "source_line": chunk.source_line,
        "content": chunk.content,
        "technique": chunk.technique,
        "status": chunk.status,
        "tags": list(chunk.tags),
    }


def _hit_payload(hit, meta: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    info = meta.get(hit.record_id, {})
    return {
        "record_id": hit.record_id,
        "name": hit.name,
        "source_type": hit.source_type,
        "challenge": info.get("challenge", ""),
        "categories": list(info.get("categories") or []),
        "source_path": hit.source_path,
        "source_line": hit.source_line,
        "score": hit.score,
        "confidence": hit.confidence,
        "exact_name": hit.exact_name,
        "sources": list(hit.best_chunk.sources),
        "chunks": [_chunk_payload(item) for item in hit.chunks],
    }


# ---------------------------------------------------------------------------
# 语料新鲜度
# ---------------------------------------------------------------------------


def _count_files(root: Path, pattern: str) -> int:
    if not root.is_dir():
        return 0
    return sum(1 for _ in root.glob(pattern))


def _latest_corpus_mtime(config: ApiConfig) -> datetime | None:
    latest: float | None = None
    for pattern, root in (
        ("*.md", config.knowledge_dir),
        ("*/*.jsonl", config.exp_dir),
    ):
        if not root.is_dir():
            continue
        for path in root.glob(pattern):
            mtime = path.stat().st_mtime
            if latest is None or mtime > latest:
                latest = mtime
    if latest is None:
        return None
    return datetime.fromtimestamp(latest, tz=timezone.utc)


def _parse_iso(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _freshness(config: ApiConfig, manifest: IndexManifest) -> dict[str, Any]:
    """轻量新鲜度：文件数与 mtime 对比，不解析全部语料。"""

    disk_knowledge = _count_files(config.knowledge_dir, "*.md")
    disk_exp = _count_files(config.exp_dir, "*/*.jsonl")
    indexed = {"exp": 0, "knowledge": 0}
    for info in manifest.records.values():
        if info.source_type in indexed:
            indexed[info.source_type] += 1

    reasons: list[str] = []
    if disk_knowledge != indexed["knowledge"]:
        diff = disk_knowledge - indexed["knowledge"]
        reasons.append(
            f"knowledge 目录 {disk_knowledge} 篇，索引内 {indexed['knowledge']} 篇（差 {diff:+d}）"
        )

    latest = _latest_corpus_mtime(config)
    created = _parse_iso(manifest.created_at)
    if latest is not None and created is not None and latest > created:
        reasons.append(
            f"语料最近修改 {latest.isoformat(timespec='seconds')} 晚于索引创建 {manifest.created_at}"
        )

    return {
        "stale": bool(reasons),
        "reasons": reasons,
        "disk_knowledge_files": disk_knowledge,
        "disk_exp_files": disk_exp,
        "indexed_knowledge_records": indexed["knowledge"],
        "indexed_exp_records": indexed["exp"],
        "latest_corpus_mtime": (
            latest.isoformat(timespec="seconds") if latest is not None else None
        ),
        "index_created_at": manifest.created_at,
    }


def _stale_warning(config: ApiConfig, manifest: IndexManifest) -> str | None:
    freshness = _freshness(config, manifest)
    if not freshness["stale"]:
        return None
    return "索引可能已过期：" + "；".join(freshness["reasons"]) + "；运行 update 增量更新"


def _model_ready(model_dir: Path) -> bool:
    return (
        (model_dir / "tokenizer.json").is_file()
        and (model_dir / "onnx" / "model.onnx").is_file()
    )


# ---------------------------------------------------------------------------
# 公开 API
# ---------------------------------------------------------------------------


@log_operation("api.status")
def status(*, config: ApiConfig | None = None) -> dict[str, Any]:
    """索引健康与语料新鲜度；不加载嵌入模型。"""

    config = config or default_config()
    payload: dict[str, Any] = {
        "ok": False,
        "api_version": API_VERSION,
        "index": {
            "exists": False,
            "index_dir": str(config.index_dir),
            "manifest_path": str(config.manifest_path),
            "table": config.table_name,
        },
        "corpus": {
            "exp_dir": str(config.exp_dir),
            "knowledge_dir": str(config.knowledge_dir),
            "exp_files": _count_files(config.exp_dir, "*/*.jsonl"),
            "knowledge_files": _count_files(config.knowledge_dir, "*.md"),
            "indexed_exp_records": 0,
            "indexed_knowledge_records": 0,
        },
        "freshness": {"stale": True, "reasons": []},
        "model": {
            "dir": str(config.model_dir),
            "present": _model_ready(config.model_dir),
        },
        "retrieval": {
            "mode": "hybrid",
            "candidate_limit": config.candidate_limit,
            "dense_weight": 2.0,
            "fts_weight": 1.0,
            "rrf_k": 60,
            "thresholds": {
                "answer": config.answer_threshold,
                "weak": config.weak_threshold,
            },
        },
        "warnings": [],
    }

    if not config.manifest_path.is_file():
        payload["warnings"].append(
            f"索引不存在：{config.manifest_path}；首次使用请先 build，日常请 update"
        )
        return payload

    manifest = _manifest(config)
    table_exists = False
    if config.index_dir.is_dir():
        store = LanceChunkStore(config.index_dir)
        try:
            table_exists = store.table_exists(config.table_name)
        finally:
            store.close()

    payload["ok"] = table_exists
    payload["index"] = {
        "exists": table_exists,
        "index_dir": str(config.index_dir),
        "manifest_path": str(config.manifest_path),
        "table": manifest.table,
        "created_at": manifest.created_at,
        "index_hash": manifest.index_hash,
        "schema_version": manifest.schema_version,
        "chunker_version": manifest.chunker_version,
        "tag_taxonomy_version": manifest.tag_taxonomy_version,
        "record_count": manifest.counts.get("record_count", 0),
        "chunk_count": manifest.counts.get("chunk_count", 0),
        "by_source": manifest.counts.get("by_source", {}),
        "by_kind": manifest.counts.get("by_kind", {}),
        "by_evidence_role": manifest.counts.get("by_evidence_role", {}),
        "token_p50": manifest.counts.get("token_p50", 0),
        "token_p95": manifest.counts.get("token_p95", 0),
        "token_max": manifest.counts.get("token_max", 0),
        "embedding": asdict(manifest.embedding),
        "fts": asdict(manifest.fts) if manifest.fts is not None else None,
    }

    freshness = _freshness(config, manifest)
    payload["freshness"] = freshness
    payload["corpus"] = {
        "exp_dir": str(config.exp_dir),
        "knowledge_dir": str(config.knowledge_dir),
        "exp_files": freshness["disk_exp_files"],
        "knowledge_files": freshness["disk_knowledge_files"],
        "indexed_exp_records": freshness["indexed_exp_records"],
        "indexed_knowledge_records": freshness["indexed_knowledge_records"],
    }

    if not table_exists:
        payload["warnings"].append(
            f"索引表 {config.table_name!r} 不存在；请运行 build 重建"
        )
    if freshness["stale"]:
        payload["warnings"].append(
            "索引已过期：" + "；".join(freshness["reasons"]) + "；运行 update 增量更新"
        )
    return payload


@log_operation("api.facets")
def facets(*, config: ApiConfig | None = None) -> dict[str, Any]:
    """索引里可用的过滤值分布；不加载嵌入模型。"""

    config = config or default_config()
    manifest = _manifest(config)
    meta = _meta(config)

    challenge_counts: dict[str, int] = {}
    challenge_sources: dict[str, set[str]] = {}
    status_counts: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    for info in meta.values():
        challenge = info["challenge"]
        challenge_counts[challenge] = challenge_counts.get(challenge, 0) + 1
        challenge_sources.setdefault(challenge, set()).add(info["source_type"])
        status_counts[info["status"]] = status_counts.get(info["status"], 0) + 1
        source_counts[info["source_type"]] = source_counts.get(info["source_type"], 0) + 1

    def ranked(counts: Mapping[str, int]) -> list[dict[str, Any]]:
        ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        return [{"value": value, "count": count} for value, count in ordered]

    return {
        "ok": True,
        "record_count": len(meta),
        "chunk_count": manifest.counts.get("chunk_count", 0),
        "challenges": [
            {
                "value": value,
                "count": challenge_counts[value],
                "source_types": sorted(challenge_sources[value]),
            }
            for value, _ in sorted(
                challenge_counts.items(), key=lambda item: (-item[1], item[0])
            )
        ],
        "statuses": ranked(status_counts),
        "source_types": ranked(source_counts),
        "kinds": ranked(manifest.counts.get("by_kind", {})),
        "evidence_roles": ranked(manifest.counts.get("by_evidence_role", {})),
        "note": (
            "challenge 对 knowledge 取 categories[0]（小写，reverse 而非 Re），"
            "对 exp 取 CamelCase；search 两种写法都接受。"
            "kinds/evidence_roles 是 chunk 级计数，其余是 record 级计数。"
        ),
    }


@log_operation("api.search")
def search(
    query: str,
    *,
    limit: int = 5,
    challenge: str | None = None,
    source_type: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    failures: bool = False,
    config: ApiConfig | None = None,
) -> dict[str, Any]:
    """混合检索。

    默认按 record 聚合并给出三态判定；``failures=True`` 只取失败证据
    （``kind='fail'``），跳过阈值判定，专门回答"为什么这条路走不通"。
    """

    config = config or default_config()
    query = _require_query(query)
    limit = _require_limit(limit, maximum=20)

    if failures:
        if kind is not None and kind != "fail":
            raise RagApiError(
                "invalid_argument", "failures=true 时 kind 只能是 fail 或不传"
            )
        return _search_failures(query, limit=limit, challenge=challenge, config=config)

    filters = _build_filters(
        challenge=challenge,
        source_type=source_type,
        kind=kind,
        status=status,
    )
    retriever = _retriever(config)
    try:
        result = retriever.retrieve(query, limit=limit, filters=filters)
    except ValueError as exc:
        raise RagApiError("invalid_argument", str(exc)) from exc

    meta = _meta(config)
    records = [_hit_payload(hit, meta) for hit in result.records]
    warnings: list[str] = []
    stale = _stale_warning(config, retriever.dense.manifest)
    if stale:
        warnings.append(stale)
    state = result.state.value
    if state == "no_answer":
        warnings.append("证据不足：没有足够可信的命中，可换关键词或改用 failures 查负证据")
    elif state == "insufficient_evidence":
        warnings.append("证据偏弱：只达到 insufficient_evidence 档，引用前请核对原文")
    if not records:
        warnings.append("没有命中记录；可用 facets 查看可用过滤值")

    return {
        "ok": True,
        "query": result.query,
        "mode": "records",
        "state": state,
        "count": len(records),
        "records": records,
        "diagnostics": _jsonable(result.diagnostics),
        "filters": _filters_repr(filters),
        "warnings": warnings,
    }


def _search_failures(
    query: str,
    *,
    limit: int,
    challenge: str | None,
    config: ApiConfig,
) -> dict[str, Any]:
    filters = _build_filters(
        challenge=challenge, source_type=None, kind="fail", status=None
    )
    retriever = _retriever(config)
    try:
        fused = retriever.search(query, limit=limit * 4, filters=filters)
    except ValueError as exc:
        raise RagApiError("invalid_argument", str(exc)) from exc

    meta = _meta(config)
    grouped: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for item in fused:
        chunk = item.chunk
        entry = grouped.get(chunk.record_id)
        if entry is None:
            info = meta.get(chunk.record_id, {})
            entry = {
                "record_id": chunk.record_id,
                "name": chunk.name,
                "source_type": chunk.source_type,
                "challenge": info.get("challenge", ""),
                "technique": chunk.technique,
                "source_path": chunk.source_path,
                "source_line": chunk.source_line,
                "attempts": [],
            }
            grouped[chunk.record_id] = entry
            order.append(chunk.record_id)
        entry["attempts"].append(
            {
                "content": chunk.content,
                "score": item.score,
                "sources": list(item.sources),
                "source_line": chunk.source_line,
            }
        )

    records = [grouped[record_id] for record_id in order[:limit]]
    warnings: list[str] = []
    stale = _stale_warning(config, retriever.dense.manifest)
    if stale:
        warnings.append(stale)
    if not records:
        warnings.append("没有命中失败证据；这条路径可能确实没踩过坑")
    return {
        "ok": True,
        "query": query,
        "mode": "failures",
        "count": len(records),
        "records": records,
        "filters": _filters_repr(filters),
        "warnings": warnings,
    }


def _record_rows(config: ApiConfig, record_id: str) -> list[dict[str, Any]]:
    arrow = _read_arrow(config, _RECORD_COLUMNS)
    rows = arrow.filter(pc.equal(arrow["record_id"], record_id)).to_pylist()
    rows.sort(
        key=lambda row: (
            _KIND_ORDER.get(row["kind"], 99),
            int(row.get("part_index") or 0),
            int(row.get("item_index") or 0),
            str(row["chunk_id"]),
        )
    )
    return rows


def _record_stale_warning(config: ApiConfig, info: Mapping[str, Any]) -> str | None:
    """源文件在索引创建后被改过时提示；取不到时间就不提示。"""

    created = _parse_iso(_manifest(config).created_at)
    if created is None:
        return None
    try:
        mtime = datetime.fromtimestamp(
            (REPO_ROOT / Path(info["source_path"])).stat().st_mtime, tz=timezone.utc
        )
    except OSError:
        return None
    if mtime > created:
        return (
            f"源文件 {info['source_path']} 在索引创建后修改过，"
            "记录内容可能已变化，建议先 update"
        )
    return None


def _record_warnings(config: ApiConfig, info: Mapping[str, Any]) -> list[str]:
    warning = _record_stale_warning(config, info)
    return [warning] if warning else []


@log_operation("api.get_record")
def get_record(
    record_id: str | None = None,
    *,
    name: str | None = None,
    challenge: str | None = None,
    config: ApiConfig | None = None,
) -> dict[str, Any]:
    """按 record_id 或精确题名取回完整记录；不加载嵌入模型。"""

    config = config or default_config()
    if record_id is None and name is None:
        raise RagApiError("invalid_argument", "record_id 与 name 至少给一个")

    meta = _meta(config)
    if record_id is not None:
        info = meta.get(record_id)
        if info is None:
            return {
                "ok": True,
                "found": False,
                "record": None,
                "warnings": [f"记录不存在: {record_id}"],
            }
        return {
            "ok": True,
            "found": True,
            "record": _record_payload(_record_rows(config, record_id), info),
            "warnings": _record_warnings(config, info),
        }

    assert name is not None
    target = name.strip().lower()
    matches = [info for info in meta.values() if info["name"].strip().lower() == target]
    if challenge is not None:
        variants = {value.lower() for value in _challenge_variants(challenge)}
        matches = [info for info in matches if info["challenge"].lower() in variants]
    matches.sort(key=lambda info: info["record_id"])

    if not matches:
        return {
            "ok": True,
            "found": False,
            "record": None,
            "warnings": [f"没有名称匹配的记录: {name}"],
        }
    if len(matches) > 1:
        return {
            "ok": True,
            "found": False,
            "ambiguous": True,
            "candidates": [
                {
                    "record_id": info["record_id"],
                    "name": info["name"],
                    "challenge": info["challenge"],
                }
                for info in matches
            ],
            "warnings": ["名称命中多条记录，请改用 record_id"],
        }

    info = matches[0]
    return {
        "ok": True,
        "found": True,
        "record": _record_payload(_record_rows(config, info["record_id"]), info),
        "warnings": _record_warnings(config, info),
    }


def _record_payload(
    rows: Sequence[Mapping[str, Any]], info: Mapping[str, Any]
) -> dict[str, Any]:
    chunks = [
        {
            "chunk_id": row["chunk_id"],
            "kind": row["kind"],
            "evidence_role": row["evidence_role"],
            "source_line": row["source_line"],
            "part_index": row.get("part_index"),
            "item_index": row.get("item_index"),
            "content": row["content"],
            "approach": row.get("approach") or "",
            "why_failed": row.get("why_failed") or "",
            "lesson": row.get("lesson") or "",
            "tags": list(row.get("tags") or []),
        }
        for row in rows
    ]
    first = rows[0]
    return {
        "record_id": info["record_id"],
        "source_type": info["source_type"],
        "name": info["name"],
        "challenge": info["challenge"],
        "status": info["status"],
        "categories": list(info["categories"]),
        "technique": first.get("technique") or info["technique"],
        "source_path": info["source_path"],
        "source_line": info["source_line"],
        "record_hash": first.get("record_hash") or "",
        "chunks": chunks,
    }


@log_operation("api.check")
def check(*, config: ApiConfig | None = None) -> dict[str, Any]:
    """只检查增量差异，不写盘、不嵌入、不加载模型。

    回答“索引相对最新语料落后多少”：新增/修改/删除多少 record 与 chunk、
    真正 update 时需要重新嵌入多少 chunk。需要索引 manifest 存在（首次仍须
    build）；维度与 embedding 指纹以 manifest 记录为准，所以没有模型文件也能
    运行。模型是否被替换由 ``update`` / ``_build`` 负责发现。
    """

    config = config or default_config()
    if not config.manifest_path.is_file():
        raise RagApiError(
            "index_missing",
            f"索引 manifest 不存在: {config.manifest_path}；首次使用请先 build",
        )

    try:
        result = check_index(
            exp_dir=config.exp_dir,
            knowledge_dir=config.knowledge_dir,
            index_dir=config.index_dir,
            manifest_path=config.manifest_path,
        )
    except IndexStateError as exc:
        raise RagApiError(exc.code, str(exc)) from exc
    except FileNotFoundError as exc:
        raise RagApiError("index_missing", f"索引或语料目录不存在: {exc}") from exc
    except ValueError as exc:
        raise RagApiError("check_failed", str(exc)) from exc

    return {
        "ok": True,
        "changed": result.changed,
        "table": result.table,
        "record_count": result.record_count,
        "chunk_count": result.chunk_count,
        "added_records": result.added_records,
        "updated_records": result.updated_records,
        "deleted_records": result.deleted_records,
        "unchanged_records": result.unchanged_records,
        "added_chunks": result.added_chunks,
        "updated_chunks": result.updated_chunks,
        "deleted_chunks": result.deleted_chunks,
        "unchanged_chunks": result.unchanged_chunks,
        "pending_embed_chunks": result.pending_embed_chunks,
        "reused_chunks": result.reused_chunks,
        "index_hash": result.index_hash,
        "warnings": list(result.warnings),
    }


@log_operation("api.update")
def update(*, config: ApiConfig | None = None) -> dict[str, Any]:
    """增量刷新索引并写盘（staging → promote）。

    只重嵌新增/变化的 chunk。默认首期由 ``check`` 报告差异，确认后再执行
    本函数；它不再接受 dry-run 开关，预演语义统一走 ``check``。
    """

    config = config or default_config()
    if not config.manifest_path.is_file():
        raise RagApiError(
            "index_missing",
            f"索引 manifest 不存在: {config.manifest_path}；首次使用请先 build",
        )

    provider = _provider(config)
    # 先释放读连接：update 成功时会 os.replace 索引目录，Windows 下句柄会挡住替换。
    _invalidate(close=True)
    try:
        result = update_index(
            exp_dir=config.exp_dir,
            knowledge_dir=config.knowledge_dir,
            index_dir=config.index_dir,
            manifest_path=config.manifest_path,
            provider=provider,
        )
    except IndexStateError as exc:
        raise RagApiError(exc.code, str(exc)) from exc
    except FileNotFoundError as exc:
        raise RagApiError("index_missing", f"索引或语料目录不存在: {exc}") from exc
    except ValueError as exc:
        raise RagApiError("update_failed", str(exc)) from exc

    if result.changed:
        _invalidate(close=True)

    return {
        "ok": True,
        "changed": result.changed,
        "promoted": result.promoted,
        "table": result.table,
        "record_count": result.record_count,
        "chunk_count": result.chunk_count,
        "added_records": result.added_records,
        "updated_records": result.updated_records,
        "deleted_records": result.deleted_records,
        "unchanged_records": result.unchanged_records,
        "added_chunks": result.added_chunks,
        "updated_chunks": result.updated_chunks,
        "deleted_chunks": result.deleted_chunks,
        "unchanged_chunks": result.unchanged_chunks,
        "embedded_chunks": result.embedded_chunks,
        "reused_chunks": result.reused_chunks,
        "index_hash": result.index_hash,
        "warnings": list(result.warnings),
    }


@log_operation("api.build")
def _build(*, config: ApiConfig | None = None) -> dict[str, Any]:
    """全量重建索引。仅人类使用：首次初始化，或 CHUNKER_VERSION/嵌入模型变更后。

    日常新增/修改记录请走 :func:`update`。本函数刻意以下划线命名，不进
    ``api.__all__``，也不暴露给 MCP 模型工具：一次全量重建要重新嵌入全部
    chunk（当前语料量级下是几十分钟）。
    """

    config = config or default_config()
    provider = _provider(config)
    _invalidate(close=True)
    try:
        result = build_index(
            exp_dir=config.exp_dir,
            knowledge_dir=config.knowledge_dir,
            index_dir=config.index_dir,
            manifest_path=config.manifest_path,
            provider=provider,
            table_name=config.table_name,
        )
    except FileNotFoundError as exc:
        raise RagApiError("build_failed", f"语料目录不存在: {exc}") from exc
    except ValueError as exc:
        raise RagApiError("build_failed", str(exc)) from exc

    _invalidate(close=True)
    return {
        "ok": True,
        "record_count": result.record_count,
        "chunk_count": result.chunk_count,
        "index_hash": result.index_hash,
        "index_dir": str(result.index_dir),
        "manifest_path": str(result.manifest_path),
        "warnings": list(result.warnings),
    }
