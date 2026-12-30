"""RAG 集中日志层：统一命名空间、轮转文件与操作事件。

三条约定，避免日志反过来污染业务：

1. 只有 CLI / 服务入口调用 :func:`configure_logging`；库模块导入时既不创建
   文件也不安装 handler，因此被别的程序导入时保持静默。
2. 日志只写文件（默认 ``rag/log/rag.log``），不写 stdout；``--json`` 输出与
   未来 MCP stdio 的 JSON-RPC 帧都靠 stdout，不能被日志打断。
3. 事件名统一 ``模块.动作.阶段``，字段用 ``key=value``；只记数量与耗时，
   不记 query 正文、chunk 内容和向量。
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from functools import wraps
from logging.handlers import RotatingFileHandler
from pathlib import Path
from time import perf_counter
from typing import ParamSpec, TypeVar

P = ParamSpec("P")
R = TypeVar("R")

# 仓库内的默认日志目录：rag/src/log/__init__.py -> rag/log
DEFAULT_LOG_DIR = Path(__file__).resolve().parents[2] / "log"
_LOG_FILENAME = "rag.log"
_LOGGER_NAME = "ctfrag"
_MAX_BYTES = 10 * 1024 * 1024
_BACKUP_COUNT = 5
_FORMAT = "%(asctime)s %(levelname)s %(name)s %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"

# 记住当前安装的 handler，切换目录时先摘掉旧的，避免重复写同一批事件。
_file_handler: RotatingFileHandler | None = None


def configure_logging(log_dir: str | Path | None = None) -> Path:
    """配置集中日志并返回日志文件路径；同一路径重复调用是幂等的。"""

    global _file_handler

    target_dir = Path(log_dir) if log_dir is not None else DEFAULT_LOG_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    log_path = (target_dir / _LOG_FILENAME).resolve()

    logger = logging.getLogger(_LOGGER_NAME)
    # 级别固定 INFO：关键阶段与耗时都要留痕，逐 batch 的高频细节不进日志。
    logger.setLevel(logging.INFO)
    # 不向 root 传播：宿主程序的 logging 配置不应把 RAG 日志带到 stdout。
    logger.propagate = False

    if _file_handler is not None and Path(_file_handler.baseFilename) == log_path:
        return log_path

    if _file_handler is not None:
        logger.removeHandler(_file_handler)
        _file_handler.close()

    handler = RotatingFileHandler(
        log_path,
        maxBytes=_MAX_BYTES,
        backupCount=_BACKUP_COUNT,
        encoding="utf-8",
    )
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter(_FORMAT, _DATE_FORMAT))
    logger.addHandler(handler)
    _file_handler = handler
    return log_path


def get_logger(name: str) -> logging.Logger:
    """返回 ``ctfrag.<name>`` 模块 logger；name 通常直接传 ``__name__``。"""

    return logging.getLogger(f"{_LOGGER_NAME}.{name}")


def log_operation(event: str) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """给一次操作包上 ``<event>.started / .completed / .failed`` 事件。

    失败时先写一条 ERROR 再原样抛出，异常类型、栈和退出码都不变。
    """

    def decorate(function: Callable[P, R]) -> Callable[P, R]:
        logger = get_logger(function.__module__)

        @wraps(function)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            started = perf_counter()
            logger.info("event=%s.started", event)
            try:
                result = function(*args, **kwargs)
            except Exception as exc:
                # 只记异常类型：异常文本可能夹带源文件片段，不适合落盘。
                logger.error(
                    "event=%s.failed duration_ms=%.1f error_type=%s",
                    event,
                    (perf_counter() - started) * 1000,
                    type(exc).__name__,
                )
                raise
            logger.info(
                "event=%s.completed duration_ms=%.1f",
                event,
                (perf_counter() - started) * 1000,
            )
            return result

        return wrapper

    return decorate


__all__ = [
    "DEFAULT_LOG_DIR",
    "configure_logging",
    "get_logger",
    "log_operation",
]
