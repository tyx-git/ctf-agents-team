"""集中日志层的行为测试：文件、幂等、stdout 隔离与事件内容。"""

from __future__ import annotations

import io
import logging
import re
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import log as log_module
import pytest
from indexing.fts import add_fts_index
from log import configure_logging, get_logger, log_operation
from support import build_tiny_index

LOGGER_NAME = "ctfrag"


@pytest.fixture(autouse=True)
def _reset_logging() -> Iterator[None]:
    """每个用例结束后摘掉 handler，避免 tmp 目录的日志句柄泄漏到下一个用例。"""

    yield
    logger = logging.getLogger(LOGGER_NAME)
    for handler in tuple(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    log_module._file_handler = None
    logger.setLevel(logging.NOTSET)


@contextmanager
def captured_events() -> Iterator[io.StringIO]:
    """把 ``ctfrag`` 命名空间的事件接到内存。

    日志层设置了 ``propagate = False``，pytest 的 caplog 挂在 root 上抓不到，
    所以这里直接给命名空间挂一个临时 handler。
    """

    logger = logging.getLogger(LOGGER_NAME)
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    previous_level = logger.level
    logger.setLevel(logging.INFO)
    logger.addHandler(handler)
    try:
        yield stream
    finally:
        logger.removeHandler(handler)
        logger.setLevel(previous_level)
        handler.close()


def _flush_file_handlers() -> None:
    for handler in logging.getLogger(LOGGER_NAME).handlers:
        handler.flush()


def _file_handlers() -> list[logging.Handler]:
    """只取日志层自己挂的文件 handler。

    pytest 的 logging 插件会往同一个 logger 上再挂 LogCaptureHandler，
    断言 handler 数量时必须把它们排除在外。
    """

    handlers = logging.getLogger(LOGGER_NAME).handlers
    return [handler for handler in handlers if isinstance(handler, logging.FileHandler)]


def test_configure_logging_writes_rag_log_under_given_dir(tmp_path: Path) -> None:
    log_path = configure_logging(tmp_path)

    assert log_path == tmp_path / "rag.log"
    get_logger("test.file").info("event=probe.written")
    _flush_file_handlers()

    assert "event=probe.written" in log_path.read_text(encoding="utf-8")


def test_configure_logging_is_idempotent_for_same_dir(tmp_path: Path) -> None:
    log_path = configure_logging(tmp_path)
    get_logger("test.idempotent").info("event=probe.first")

    # 第二次调用不应该再挂一个 handler，否则每条事件会写两遍。
    assert configure_logging(tmp_path) == log_path
    get_logger("test.idempotent").info("event=probe.second")
    _flush_file_handlers()

    handlers = _file_handlers()
    assert len(handlers) == 1
    text = log_path.read_text(encoding="utf-8")
    assert text.count("event=probe.first") == 1
    assert text.count("event=probe.second") == 1


def test_configure_logging_uses_rotating_file_policy(tmp_path: Path) -> None:
    configure_logging(tmp_path)

    handler = _file_handlers()[0]
    assert handler.maxBytes == 10 * 1024 * 1024
    assert handler.backupCount == 5
    assert handler.encoding == "utf-8"


def test_logger_namespace_is_prefixed() -> None:
    assert get_logger("indexing.build").name == "ctfrag.indexing.build"


def test_logs_never_touch_stdout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log_path = configure_logging(tmp_path)
    get_logger("test.stdout").info("event=probe.stdout")
    _flush_file_handlers()

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "event=probe.stdout" in log_path.read_text(encoding="utf-8")


def test_log_operation_records_duration_on_completion() -> None:
    with captured_events() as stream:

        @log_operation("demo.operation")
        def work(value: int) -> int:
            return value * 2

        assert work(21) == 42

    text = stream.getvalue()
    assert "INFO event=demo.operation.started" in text
    assert re.search(r"event=demo\.operation\.completed duration_ms=\d+\.\d", text)


def test_log_operation_records_failure_and_reraises() -> None:
    with captured_events() as stream:

        @log_operation("demo.failure")
        def boom() -> None:
            raise ValueError("bad input")

        with pytest.raises(ValueError, match="bad input"):
            boom()

    text = stream.getvalue()
    assert "event=demo.failure.failed" in text
    assert "error_type=ValueError" in text


def test_build_records_stage_events(tmp_path: Path) -> None:
    with captured_events() as stream:
        build_tiny_index(tmp_path, create_fts=False)

    text = stream.getvalue()
    assert "event=index.build.started" in text
    assert "event=index.build.sources_loaded exp_records=1 knowledge_docs=1 warnings=0" in text
    assert re.search(r"event=index\.build\.embedding\.completed chunk_count=\d+", text)
    assert re.search(r"event=index\.build\.table_written rows=\d+ duration_ms=\d+\.\d", text)
    assert re.search(r"event=index\.build\.manifest_written records=2 chunks=\d+", text)
    assert "event=index.build.completed duration_ms=" in text


def test_add_fts_index_records_manifest_update(tmp_path: Path) -> None:
    index_dir, manifest_path, _ = build_tiny_index(tmp_path, create_fts=False)

    with captured_events() as stream:
        add_fts_index(index_dir=index_dir, manifest_path=manifest_path)

    text = stream.getvalue()
    assert "event=index.fts.started" in text
    assert "event=index.fts.manifest_updated table=chunks index=fts_content" in text
    assert "event=index.fts.completed duration_ms=" in text
