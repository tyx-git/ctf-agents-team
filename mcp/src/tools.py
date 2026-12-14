"""RAG 工具实现：参数直通 RAG API，错误转成结构化结果。

不放任何检索逻辑：排序、融合、阈值、过滤校验全在 ``rag/src/api``。这样
模型看到的行为与 CLI / 脚本完全一致，改检索策略只改 RAG 一处。
"""

from __future__ import annotations

from typing import Any

from .bootstrap import rag_api


def _invoke(function: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
    """调用 ``api.<function>``；预期内的失败返回 ``ok=false``，不抛给模型。"""

    try:
        api = rag_api()
    except RuntimeError as exc:
        return {
            "ok": False,
            "error": {"code": "bootstrap_failed", "message": str(exc)},
        }
    try:
        return getattr(api, function)(*args, **kwargs)
    except api.RagApiError as exc:
        return {"ok": False, "error": exc.to_dict()}


def status() -> dict[str, Any]:
    """索引健康、规模与语料新鲜度；不加载嵌入模型，毫秒级返回。

    检索前先调用：ok=false 说明索引缺失或不可读；warnings 里会提示索引是否
    已落后于语料（此时应先 update）。
    """

    return _invoke("status")


def facets() -> dict[str, Any]:
    """列出索引里实际存在的过滤值：challenges、statuses、source_types、kinds。

    challenge 对 exp 用 CamelCase（Pwn/Web/Re），对 knowledge 用小写
    （pwn/web/reverse），search 两种写法都接受。不确定过滤参数时先查这里。
    """

    return _invoke("facets")


def search(
    query: str,
    limit: int = 5,
    challenge: str | None = None,
    source_type: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    failures: bool = False,
) -> dict[str, Any]:
    """混合检索（dense + FTS + RRF）CTF 经验与知识。

    默认按记录聚合返回 records，并给出三态 state：grounded 可直接引用，
    insufficient_evidence 需核对原文，no_answer 表示没有可信命中。
    failures=true 时只返回失败尝试（为什么走不通），忽略阈值判定。
    limit 上限 20；challenge 支持 web/pwn/re(reverse)/mobile/misc/crypto/forensics。
    过滤状态用 status 参数。
    """

    return _invoke(
        "search",
        query,
        limit=limit,
        challenge=challenge,
        source_type=source_type,
        kind=kind,
        status=status,
        failures=failures,
    )


def get_record(
    record_id: str | None = None,
    name: str | None = None,
    challenge: str | None = None,
) -> dict[str, Any]:
    """按 record_id 或精确题名取回一条记录的完整内容。

    返回成功经验、失败尝试（approach/why_failed/lesson）与每条 chunk 的
    源文件行号，便于引用原文；name 命中多条时返回 candidates，改用 record_id。
    """

    return _invoke("get_record", record_id, name=name, challenge=challenge)


def check() -> dict[str, Any]:
    """检查索引相对最新语料落后多少：新增/修改/删除多少 record 与 chunk、
    真正 update 时需要重新嵌入多少 chunk。

    只报告差异，不写盘、不嵌入、不加载模型、不改动索引；返回 changed=false
    表示索引已最新。这是 update 前应该先调用的“体检”，与 status（引用前确认
    索引健康与新鲜度）用途不同——这里是精确的逐条 diff。
    """

    return _invoke("check")


def update() -> dict[str, Any]:
    """把增量差异真正写入索引：重新解析 exp/knowledge，只重嵌新增或变化的
    chunk，写 staging 通过校验后切换正式索引，并保留旧索引备份。

    会修改磁盘上的索引，耗时从数秒到数十分钟不等（取决于变化量），不受参数
    控制；调用前应先用 check 查看差异，确认符合预期再执行。全量重建不暴露为
    工具，只能由人在 RAG 侧执行 ``python -m api build --yes``。
    """

    return _invoke("update")
