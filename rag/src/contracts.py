"""CTF RAG 流水线共享数据契约。

本模块只定义类型与版本常量：exp 解析在 ``sources/exp.py``，knowledge 解析在
``sources/knowledge.py``；exp/knowledge 切块分别在 ``chunking/exp.py`` 和
``chunking/knowledge.py``。校验不放在这里，避免与 ``scripts/AddExp.py``
的写入期规则重复。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
# 索引布局或字段语义变化时递增；manifest 用它判断是否需要全量重建。
CHUNK_SCHEMA_VERSION = 1
# 切块规则变化时递增；chunk_hash 会绑定这个值，避免新旧块混用。
CHUNKER_VERSION = "3.0.0"


# 索引来源类型；exp 为经验 JSONL，knowledge 为 Markdown 文档。
SourceType = Literal["exp", "knowledge"]
# 块类型：record 摘要、access 成功经验、fail 失败尝试；section 预留给 knowledge 章节。
ChunkKind = Literal["record", "access", "fail", "section"]
# 证据角色：summary 概览、positive 成功证据、negative 失败证据；reference 预留给 knowledge 章节。
EvidenceRole = Literal["summary", "positive", "negative", "reference"]
# 记录状态：solved 表示已验证完成，partial 表示部分进展/未完全验证。
ExpStatus = Literal["solved", "partial"]
# CTF 分类；re 目录同时容纳 Re 和 Mobile。
Challenge = Literal["Web", "Pwn", "Re", "Mobile", "Misc", "Crypto", "Forensics"]


@dataclass(frozen=True)
class FailedAttempt:
    """exp 记录中的一次失败尝试。"""

    approach: str  # 这次尝试的具体做法（工具、原语、操作步骤）
    why_failed: str  # 失败的直接原因
    lesson: str  # 可复用的教训


@dataclass(frozen=True)
class ExpRecord:
    """经过结构校验、带来源信息的 exp JSONL 记录。"""

    # 以下字段直接来自 JSONL，保持原有业务含义。
    challenge: str  # CTF 分类，决定 record_id 前缀与检索过滤
    name: str  # 题目名称，参与 record_id 生成
    technique: str  # 最终技术链；标签由 tagging.extract_technique 生成
    status: ExpStatus  # solved 或 partial
    experience: list[str]  # 成功经验；每条切一个 access 块
    failed_attempts: list[FailedAttempt]  # 失败尝试；每条切一个 fail 块
    artifacts: dict[str, str | int | float]  # 参数/环境快照，只进 record 摘要块

    # 以下字段由解析层补齐，用于稳定标识、增量更新和引用回溯。
    record_id: str  # 记录级稳定 ID：exp:{challenge.lower()}:{slugify(name)}
    source_path: str  # 相对 exp 父目录的 POSIX 路径，如 exp/pwn/pwn.jsonl
    source_line: int  # 记录在 JSONL 中的物理行号（1-based）
    record_hash: str  # raw 规范化 JSON 的 sha256，不含路径/行号
    # 原始 JSON 仅用于计算 record_hash，不写索引。
    raw: dict[str, object]


@dataclass(frozen=True)
class KnowledgeDoc:
    """解析后的 knowledge Markdown 文档；章节切块在 chunking/knowledge.py。"""

    title: str  # frontmatter 标题，规范展示名；应与正文 H1 一致
    categories: list[str]  # 宽分类，如 pwn/web/crypto
    topics: list[str]  # 具体技术主题，如 ROP/SROP
    signals: list[str]  # 题面/附件中可观察的信号，用于路由和加权
    load_when: str  # 自然语言描述的加载条件
    source_path: str  # 相对仓库根的 POSIX 路径，如 knowledge/pwn-stack-rop.md
    body: str  # closing --- 之后的完整 Markdown 正文，包含 H1
    body_start_line: int  # 正文第一行的 1-based 行号（closing --- 的下一行）
    record_id: str  # 文档级稳定 ID：knowledge:{slugify(文件名)}
    record_hash: str  # 整篇规范化文本（LF）的 sha256，用于增量更新


@dataclass(frozen=True)
class Chunk:
    """带完整来源信息的最小可索引证据单元。"""

    # 身份与来源：chunk_id 稳定；source_* 用于回溯到原始文件（exp JSONL 或 knowledge Markdown）。
    chunk_id: str  # 块级唯一 ID；exp 为 record/access/fail，knowledge 为 section/part
    record_id: str  # 父记录/文档 ID，同一 record 的所有块共享
    source_type: SourceType  # 来源类型；exp 或 knowledge
    source_path: str  # 原始文件的 POSIX 相对路径
    source_line: int  # 原始文件中的起始行号（1-based）；exp 记录行；knowledge 章节块锚定标题行，再拆分的块锚定各自正文首行

    # 检索期用于过滤或加权的元数据。
    challenge: str  # exp 分类；knowledge 取 categories[0]
    name: str  # exp 题目名；knowledge 取 title
    technique: str  # exp 技术链；knowledge 为空字符串
    status: str  # exp 的 solved/partial；knowledge 为空字符串
    categories: list[str]  # 分类标签；exp 为 challenge.lower()，knowledge 取 frontmatter
    tags: list[str]  # exp 为受控分面 ID；knowledge 为 topic:/signal: 前缀标签

    # 块类型与证据角色：summary 只做概览，positive/negative 承担具体证据。
    kind: ChunkKind  # 块类型；record/access/fail 属于 exp，section 属于 knowledge
    evidence_role: EvidenceRole  # 证据角色；knowledge 章节为 reference
    # 条目在 experience/failed_attempts 中的下标；record 块固定为 -1。
    item_index: int
    # 超长章节/条目切分后的分片下标；exp 块固定为 0。
    part_index: int

    # content 是原文，context_header 只参与向量化输入，避免每个块重复同一段文字。
    content: str  # 块正文原文，不含 context_header
    context_header: str  # 块共享上下文；不并入 content，embedding 时拼在其前面

    # 失败方向专用字段；只有 fail 块有值。
    approach: str
    why_failed: str
    lesson: str

    # 哈希与版本：content_hash 校验正文，chunk_hash 绑定“向量化文本 + 切块身份”。
    token_count: int  # embedding 文本的正则估算 token 数，不是模型 tokenizer 精确计数
    content_hash: str  # content 的 sha256
    chunk_hash: str  # 向量化文本 + 标签 + kind/item_index/part_index + 版本；不含 chunk_id
    record_hash: str  # 所属记录的 record_hash
    chunker_version: str  # 生成该块的切块规则版本
    schema_version: int  # 索引 schema 版本
