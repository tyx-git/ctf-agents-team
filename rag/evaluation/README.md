# RAG 评测基线

分三层，每层能独立跑；L1 不依赖模型，L2 依赖已构建索引，L3 依赖生成契约。

人类可读摘要会自动着色（亮绿=好、亮黄=注意、亮红=问题、`#ffaf00`=标签、`#cccccc`=路径、
`#626161`=警告消息体、暗=背景，整体为亮暖色；题名与正文保持终端默认色），只在交互终端启用：
管道、重定向和 `--json` 输出保持纯文本，脚本与 agent 读到的内容不变。

## 分层

| 层 | 状态 | 内容 |
|---|---|---|
| L1 结构/切块 | 已实现 | 覆盖、行号、唯一性、空块、token 分布、prefix 丢失、warnings |
| L2 检索 | 已实现 | Recall@k、MRR、nDCG@k、P@k、kind_recall、chunk_recall、negative leakage、forbidden leakage、citation validity、no-answer |
| L3 生成 | 待生成阶段 | grounded、引用有效性、拒答、格式错误 |

## 结构评测

```powershell
cd rag
$env:PYTHONPATH="src"
python -m evaluation.structural --exp ../exp --knowledge ../knowledge
python -m evaluation.structural --json
```

输出键：

```text
exp:       records, chunks, by_kind, warnings
knowledge: docs, chunks, no_h2, warnings
chunks:    total, unique_ids, empty, by_kind, by_source_type,
           token_p50, token_p95, token_max,
           over_max, over_max_code, over_max_other,
           source_line_out_of_range, missing_source_files, bad_source_samples
sections:  h2_total, h2_uncovered, h2_uncovered_samples,
           prefix_docs, prefix_chars
```

硬门槛（测试会断言）：

- `chunks.unique_ids == chunks.total`
- `chunks.empty == 0`
- `chunks.source_line_out_of_range == 0`
- `chunks.missing_source_files == 0`
- `knowledge.no_h2 == 0`
- `sections.h2_uncovered == 0`

只报告、不设阈值的项：

- `token_p95/token_max`、`over_max*`：当前上限 800，超限主要来自超长代码块。
- `prefix_docs/prefix_chars`：H1 与首个 H2 之间的全部内容；当前主要是 `> **适用版本/最后更新/覆盖/参考**` 元数据块、目录和分隔线，不只是空行。它是已知缺口，不是回归。
- `warnings`：当前是 title/H1 不一致，不阻断构建。

## 检索评测

### 跑法

```powershell
cd rag
$env:PYTHONPATH="src"

# 默认：FTS + dense + RRF + 元数据 + record 聚合 + 三态
python -m evaluation.retrieval --queries evaluation/queries.jsonl --k 10 --candidate-limit 50

# 对照：纯 dense
python -m evaluation.retrieval --retriever dense --no-answer-threshold 0.6374

# JSON 报告
python -m evaluation.retrieval --json > evaluation/report.json
```

默认读 `rag/data/lancedb` + `rag/data/index_manifest.json` + `rag/bge-m3`。

### Hybrid 管线

```text
query
  ├─ DenseRetriever.search(top50) ─┐
  └─ FtsRetriever.search(top50)  ──┤
                                   ├─ RRF(k=60, dense:fts=2:1)
                                   ├─ 元数据加权（exact_name/tag/status/access）
                                   ├─ 按 record 取最高分 + 双路 coverage
                                   ├─ 取最多 2 条证据（主 + 补充）
                                   └─ 三态：grounded / insufficient / no_answer
```

- FTS 只索引 `content`，不重建 embedding；`manifest.fts` 记录
  `field/index_name/tokenizer/language/created_at`。
- 当前 tokenizer 为 `icu` + `language="English"`。LanceDB 0.42 不接受
  `language="Chinese"`，但 ICU 仍能正确切中文；`formatting/栈溢出/JWT` 已 smoke。
- 标题不在 `content` 里，精确题名主要由 dense + `exact_name` 加权覆盖；
  `MayBeEasyRSA` 这类查询 FTS 可以零命中，但 dense 仍能召回。
- 三态阈值作用在 record 的 **dense cosine 置信度**上，不是 RRF 分数：
  RRF 只负责排序，rank-only 分数没有绝对相关性语义。精确题名命中时直接 grounded。
- 默认阈值 `answer=0.6374`、`weak=0.5900`；0.59–0.6374 为 insufficient。
  该阈值是 55 条集内校准，不能当线上阈值。

### 55 条 query 的 schema

`queries.jsonl` 每行一条：

```json
{
  "query_id": "exp-rsa-exact",
  "query": "MayBeEasyRSA 中 n 的高次幂泄漏怎么利用？",
  "filters": {"source_type": "exp", "challenge": "Crypto"},
  "expected_record_ids": ["exp:crypto:maybeeasyrsa"],
  "expected_chunk_ids": [],
  "expected_kinds": ["record", "access"],
  "forbidden_record_ids": [],
  "requires_no_answer": false,
  "notes": "精确题名"
}
```

字段约束：

- `query_id` 唯一；`query` 非空。
- `filters` 只允许 `source_type/challenge/status/kind`。
- `requires_no_answer=true` 时 expected 必须为空；否则 expected 至少一条。
- `expected_record_ids`、`expected_chunk_ids` 必须存在于当前语料。
- expected 与 `forbidden_record_ids` 不相交。
- 数据集至少 55 条：`no-answer >= 30`、带 forbidden 的正例 `>= 20`、clean 正例 `>= 5`。
- 带 forbidden 的 query 必须同时有 expected；forbidden 是“相近但错误”的硬负例，不是普通噪声。
- `test_evaluation.py` 每次测试校验以上约束；选错 ID 直接失败。

### 样本分布

55 条，覆盖：精确题名、症状描述、失败方向、无答案、中文文档、
术语、跨来源、Mobile/Re/Misc/Web 多分类。

| 类别 | 数量 | 说明 |
|---|---:|---|
| no-answer | 30 | 12 exp-only、12 knowledge-only、6 跨来源 |
| answerable + forbidden | 20 | 每条 1 个硬负例，覆盖 exp/knowledge |
| clean answerable | 5 | 无 forbidden 的正例对照 |

### 新增样本

1. 先确认 `expected_record_ids` 在当前 chunks 里存在。
2. 一条 query 只表达一个意图。
3. 线上/开发发现的错误必须追加一条，expected 人工确认，不用 LLM 自动标注。
4. 对 `requires_no_answer` 的 query，阈值调整后要复核它仍低于阈值。
5. forbidden 必须是同 challenge、关键词相近、技术路线不同的记录；不能用正确记录的别名或同一题的不同 chunk。

## L2 指标

| 指标 | 发现什么 |
|---|---|
| Recall@k | 相关记录/章节是否进入候选 |
| MRR / nDCG@k | 相关结果是否排得靠前 |
| Precision@k | 返回结果里真正有用的比例 |
| kind_recall | 期望的 chunk 类型是否都出现 |
| chunk_recall | 指定 chunk 是否命中 |
| same-record rate | 结果是否被同一题占满 |
| negative leakage | fail 是否被当成 positive |
| forbidden leakage | `forbidden_record_ids` 是否被召回；这些是人工确认的硬负例 |
| citation validity | `source_path/source_line/content` 是否真实可回溯 |
| no-answer accuracy | 该拒答时是否拒答 |
| grounded_recall | answerable 中被判为 grounded 的比例 |
| insufficient_rate | answerable 中进入 insufficient 的比例 |
| false_grounded_rate | no-answer 中被判为 grounded 的比例 |

注意：

- 当前 `candidate_limit=50`（dense/FTS 各 50），同一篇文档的多个 section
  仍会占据候选；`same_record_rate` 衡量结果多样性，不是排序错误。
- `negative_leakage` 分母是 top-k；带 `fail` 期望的 query 不计。
- `forbidden_leakage` 分母是 top-k 的 record 数；没有 `forbidden_record_ids` 时为 `null`。
- `citation_validity` 只验证路径/行号/内容非空，不验证语义。
- `no_answer_accuracy=0.933`（新语料）：30 条 no-answer 中 WireGuard
  （`knowledge:forensics-network`，0.677）和 SCIM
  （`knowledge:web-swagger-openapi-exposure`，0.655）为假阳；跨来源
  `ret2libc` 的 dense 置信度 0.607，进入 insufficient。旧快照上是 0.967
  （只有 WireGuard）。
- 阈值是旧快照的 55 条集内校准：30 条 no-answer 最高 0.677，25 条 answerable
  最低 0.607，存在重叠，没有干净分割点；balanced accuracy 最高 0.9633。
  新语料上 SCIM 升到 0.655，但没有重新扫阈值；当前 0.6374/0.59 只是沿用值。
- 20 条 forbidden 的 `forbidden_leakage=0.121`；18/20 查询至少召回 1 个硬负例，
  说明“相近但错误”的记录确实会进 top-k；该指标只报告，不设通过线。
- 当前 hybrid（dense:fts=2:1，新语料 391 records / 6244 chunks）：Recall@10=1.0、
  MRR=0.960、nDCG@10=0.967、P@10=0.104、kind_recall=0.98、chunk_recall=1.0、
  negative_leakage=0.089、forbidden_leakage=0.121、citation=1.0、
  same_record=0.536、no_answer=0.933、grounded_recall=0.96、
  insufficient_rate=0.04、false_grounded=0.067。
- 旧索引快照（276 records / 4170 chunks，55 条标注基于该快照）：MRR=1.0、
  nDCG=1.0、no_answer=0.967、negative_leakage=0.070、same_record=0.426。
  新语料中 `knowledge:web-jwt-advanced`、`knowledge:pwn-fmtstr-blind-write`
  是新增的近似文档，把 `knowledge-jwt`、`knowledge-format-string` 的 expected
  挤到第 2；`no-answer-scim` 因新增 Swagger/OpenAPI 文档变成假阳。
  这不是排序代码退化，而是 55 条标签相对新语料已经漂移。

## 诊断字段

每条 query 输出 `diagnostics`：`filters`、`candidate_count`、
`expected_record_ids`、`missing_records`、`unexpected_records`、
`forbidden_record_ids`、`forbidden_hits`、`top_score`、`top_kinds`、
`negative_chunks`、`state`、`top_confidence`、`top_exact_name`。

排查顺序：先看 `missing_records`（召回没进），再看 `top_kinds`
（类型不对），最后看 `top_score`（阈值/排序）。

## L3 生成回归（M5 后）

固定检索结果，覆盖：正常 grounded、只有 fail 证据、证据不足、引用不存在、
quote 不匹配、Markdown 包裹 JSON、多余字段/错误类型。

## 非目标

- 不做 LLM-as-judge，不用生成模型给检索打分。
- 不把结构指标当检索质量；它只能证明“切得完整、可回溯”。
- 检索评测不测生成质量；引用是否被正确使用属于 L3。