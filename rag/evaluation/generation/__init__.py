"""L3 生成层评测：证据约束下的答案生成，以及 RAGAS 式的离线 judge。

``metrics`` 是评测入口（``python -m evaluation.generation``），其余模块是它依赖的
能力层：``llm`` 负责 OpenAI 兼容的 responses 调用，``cache`` 做响应缓存，
``context`` 拼证据上下文，``answer`` 生成答案并识别拒答，``prompts`` 存放模板。
"""

from __future__ import annotations

from . import prompts
from .answer import GeneratedAnswer, generate_answer, is_abstention
from .cache import ResponseCache, cache_key
from .context import (
    DEFAULT_MAX_CHARS,
    ContextBundle,
    Evidence,
    build_context,
    judge_text,
    parse_citations,
    plain_text,
    strip_citations,
)
from .llm import (
    API_KEY_ENV,
    DEFAULT_BASE_URL,
    DEFAULT_EFFORT,
    DEFAULT_MODEL,
    LlmConfig,
    LlmConfigError,
    LlmError,
    LlmRequestError,
    LlmResponse,
    ResponsesClient,
    parse_json,
)
from .metrics import (
    DEFAULT_CACHE_DIR,
    DEFAULT_METRICS,
    DEFAULT_OUT,
    GenerationOutcome,
    Judge,
    JudgeParseError,
    aggregate_generation,
    evaluate_generation_query,
    judge_answer_correctness,
    judge_answer_relevance,
    judge_completeness,
    judge_context_precision,
    judge_context_recall,
    judge_faithfulness,
)

__all__ = [
    "API_KEY_ENV",
    "DEFAULT_BASE_URL",
    "DEFAULT_CACHE_DIR",
    "DEFAULT_EFFORT",
    "DEFAULT_MAX_CHARS",
    "DEFAULT_METRICS",
    "DEFAULT_MODEL",
    "DEFAULT_OUT",
    "ContextBundle",
    "Evidence",
    "GeneratedAnswer",
    "GenerationOutcome",
    "Judge",
    "JudgeParseError",
    "LlmConfig",
    "LlmConfigError",
    "LlmError",
    "LlmRequestError",
    "LlmResponse",
    "ResponseCache",
    "ResponsesClient",
    "aggregate_generation",
    "build_context",
    "cache_key",
    "evaluate_generation_query",
    "generate_answer",
    "is_abstention",
    "judge_answer_correctness",
    "judge_answer_relevance",
    "judge_completeness",
    "judge_context_precision",
    "judge_context_recall",
    "judge_faithfulness",
    "judge_text",
    "parse_citations",
    "parse_json",
    "plain_text",
    "prompts",
    "strip_citations",
]
