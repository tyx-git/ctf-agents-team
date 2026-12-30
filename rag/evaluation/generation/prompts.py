"""生成层与 judge 的提示词模板。

模板集中在这里，评测脚本只负责拼装与解析；改提示词不会漏改某一处调用。
所有模板都要求模型只输出 JSON 或纯文本，避免解释性前后缀影响解析。
"""

from __future__ import annotations

from collections.abc import Sequence

ABSTAIN_TOKEN = "NO_ANSWER"

ANSWER_SYSTEM = f"""你是 CTF 题解检索系统的回答层。规则：
1. 只能使用【证据】中的内容回答，不得引入证据之外的知识。
2. 每个事实性陈述后面用 [编号] 标注来源，例如“栈溢出的返回地址可用 canary 之前的溢出覆盖 [2]”。
3. 若证据不足以回答问题，只输出 {ABSTAIN_TOKEN}，不要猜测、不要编造。
4. 用中文回答，直接给结论与关键步骤，覆盖证据中与问题相关的所有要点；篇幅以说清为准，不要复述问题。
5. 不要输出与回答无关的寒暄或解释。
6. 用纯文本作答，不要使用 Markdown 标题、加粗、列表符号或代码围栏；命令与代码直接写成普通行。"""

CLAIM_SYSTEM = """你是事实核查员。把给定的答案拆成最小的原子事实陈述。
规则：
- 每条陈述只包含一个可验证的事实（例如“该保护开启与否”“某技术用了什么工具”）。
- 不要拆分纯语气、粗体标记或不含事实的连接词。
- 不要输出反引号、加粗等 Markdown 标记，用纯文本写陈述。
- 保持陈述与原答案一致的语义，尽量使用原答案的措辞。
- 只输出 JSON 数组，元素为字符串，不要输出任何其它文字。"""

VERDICT_SYSTEM = """你是严格的事实核查员。给定【证据】和一组【陈述】，逐条判断该陈述能否从证据中得到支持。
四档判定：
- supported：证据中有明确依据（允许合理的同义改写与常识性蕴含）；
- partial：证据只支持其中一部分，或需要一步合理推断才能成立；
- unsupported：证据完全没有提及；
- contradicted：证据与陈述互相矛盾。
不要用你自己的背景知识补全；诚实优先，拿不准就标 partial 或 unsupported。
只输出 JSON 数组，元素形如 {"index": 0, "verdict": "supported"}，index 对应陈述序号，verdict 只能是 "supported" / "partial" / "unsupported" / "contradicted"。"""

RELEVANCE_SYSTEM = """你是问题生成器。给定一个问答对，生成 3 个该答案能明确回答的不同问题。
要求：问题必须独立成句、不引用“这个答案”；覆盖原问题的不同侧面；用中文。
只输出 JSON 数组，元素为字符串。"""

QUESTION_MATCH_SYSTEM = """你是语义比较器。给定【原问题】与若干【候选问题】，判断每个候选问题是否与原问题在问同一主题（同主题或同问题都算 same）。
判定规则：
- same=true：在问同一主题、同一对象或同一组知识点，即使侧重不同侧面、措辞不同、粒度更细或更粗；
- same=false：主题不同（换了技术/对象/场景），或只是沾到同一个词但问的是别的事。
只输出 JSON 数组，元素形如 {"index": 0, "same": true}。"""

CORRECTNESS_SYSTEM = """你是严格的事实核查员。给定【参考答案】和【候选答案】，逐条比对。
只输出 JSON 对象，结构如下（所有值都是字符串数组）：
{"matched": [...], "missing": [...], "incorrect": [...]}
- matched：候选答案中正确、且能被参考答案支持的事实陈述；
- missing：参考答案中有、但候选答案缺失的关键事实（按要点写，一条一句）；
- incorrect：候选答案中与参考答案矛盾或明显错误的事实陈述。
- 所有字符串用纯文本，不要带反引号、加粗等 Markdown 标记。
不要输出任何其它文字。"""

COVERAGE_SYSTEM = """你是证据覆盖检查员。给定【要点】和【证据】，逐条判断该要点是否能从证据中找到依据。
只输出 JSON 数组，元素形如 {"index": 0, "covered": true}。"""

COMPLETENESS_SYSTEM = """你是答案完整性检查员。给定【要点】和【答案】，逐条判断该要点是否已在答案中明确给出。
规则：
- 明确给出 = 答案里能读到该事实（允许同义改写，允许分句表达）；
- 只提到关键词、含糊带过、或只说“见文档”都算未覆盖；
- 不要用你自己的背景知识补全答案。
只输出 JSON 数组，元素形如 {"index": 0, "covered": true}。"""

EVIDENCE_USEFULNESS_SYSTEM = """你是检索质量审计员。给定【问题】和若干条编号【证据】，逐条判断该证据是否包含回答问题所需或部分有用的信息。
只输出 JSON 数组，元素形如 {"index": 0, "useful": true}，index 对应证据编号（从 0 起），每条证据都要给出判定。"""


def answer_messages(query: str, context_text: str) -> list[dict[str, str]]:
    """回答生成：system 规则 + 证据文本 + 问题。"""

    return [
        {"role": "system", "content": ANSWER_SYSTEM},
        {
            "role": "user",
            "content": f"【证据】\n{context_text}\n\n【问题】{query}",
        },
    ]


def claim_messages(answer: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": CLAIM_SYSTEM},
        {"role": "user", "content": f"【答案】\n{answer}"},
    ]


def verdict_messages(claims: Sequence[str], context_text: str) -> list[dict[str, str]]:
    numbered = "\n".join(f"{index}. {claim}" for index, claim in enumerate(claims))
    return [
        {"role": "system", "content": VERDICT_SYSTEM},
        {
            "role": "user",
            "content": f"【证据】\n{context_text}\n\n【陈述】\n{numbered}",
        },
    ]


def relevance_messages(answer: str) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": RELEVANCE_SYSTEM},
        {"role": "user", "content": f"【答案】\n{answer}"},
    ]


def question_match_messages(question: str, candidates: Sequence[str]) -> list[dict[str, str]]:
    numbered = "\n".join(f"{index}. {text}" for index, text in enumerate(candidates))
    return [
        {"role": "system", "content": QUESTION_MATCH_SYSTEM},
        {"role": "user", "content": f"【原问题】\n{question}\n\n【候选问题】\n{numbered}"},
    ]


def correctness_messages(
    question: str, reference_answer: str, candidate_answer: str
) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": CORRECTNESS_SYSTEM},
        {
            "role": "user",
            "content": (
                f"【问题】\n{question}\n\n"
                f"【参考答案】\n{reference_answer}\n\n"
                f"【候选答案】\n{candidate_answer}"
            ),
        },
    ]


def coverage_messages(key_points: Sequence[str], context_text: str) -> list[dict[str, str]]:
    numbered = "\n".join(f"{index}. {point}" for index, point in enumerate(key_points))
    return [
        {"role": "system", "content": COVERAGE_SYSTEM},
        {
            "role": "user",
            "content": f"【要点】\n{numbered}\n\n【证据】\n{context_text}",
        },
    ]


def evidence_usefulness_messages(
    question: str, evidence_texts: Sequence[str]
) -> list[dict[str, str]]:
    numbered = "\n\n".join(
        f"证据 {index}：\n{text}" for index, text in enumerate(evidence_texts)
    )
    return [
        {"role": "system", "content": EVIDENCE_USEFULNESS_SYSTEM},
        {
            "role": "user",
            "content": f"【问题】\n{question}\n\n【证据】\n{numbered}",
        },
    ]


def completeness_messages(
    key_points: Sequence[str], answer: str
) -> list[dict[str, str]]:
    numbered = "\n".join(f"{index}. {point}" for index, point in enumerate(key_points))
    return [
        {"role": "system", "content": COMPLETENESS_SYSTEM},
        {
            "role": "user",
            "content": f"【要点】\n{numbered}\n\n【答案】\n{answer}",
        },
    ]


__all__ = [
    "ABSTAIN_TOKEN",
    "answer_messages",
    "claim_messages",
    "completeness_messages",
    "correctness_messages",
    "coverage_messages",
    "evidence_usefulness_messages",
    "question_match_messages",
    "relevance_messages",
    "verdict_messages",
]
