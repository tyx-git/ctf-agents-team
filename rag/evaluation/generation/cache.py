"""LLM 响应的磁盘缓存。

评测要反复跑同一批 query 与 judge，真金白银的 token 不能每次都重烧。缓存按
``model + effort + 消息内容`` 的 sha256 落盘成一个 JSON 文件，重复调用直接命中。
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


def cache_key(model: str, effort: str, messages: Sequence[Mapping[str, str]]) -> str:
    """把一次请求压成稳定的键；消息顺序参与计算。"""

    payload = json.dumps(
        {
            "model": model,
            "effort": effort,
            "messages": [dict(message) for message in messages],
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class ResponseCache:
    """目录式缓存；一个键一个文件，写入用临时文件 + 替换避免半截 JSON。"""

    directory: Path
    hits: int = 0
    misses: int = 0
    _enabled: bool = field(default=True, repr=False)

    def __post_init__(self) -> None:
        self.directory = Path(self.directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    @property
    def enabled(self) -> bool:
        return self._enabled

    def disable(self) -> None:
        self._enabled = False

    def path_for(self, key: str) -> Path:
        return self.directory / f"{key}.json"

    def key(self, model: str, effort: str, messages: Sequence[Mapping[str, str]]) -> str:
        return cache_key(model, effort, messages)

    def get(self, key: str) -> dict[str, Any] | None:
        if not self._enabled:
            return None
        path = self.path_for(key)
        if not path.is_file():
            self.misses += 1
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self.misses += 1
            return None
        self.hits += 1
        return data

    def put(self, key: str, value: Mapping[str, Any]) -> None:
        if not self._enabled:
            return
        path = self.path_for(key)
        temporary = path.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(dict(value), ensure_ascii=False), encoding="utf-8"
        )
        os.replace(temporary, path)

    def stats(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "entries": len(list(self.directory.glob("*.json"))),
        }


__all__ = ["ResponseCache", "cache_key"]
