# RAG 评测基线

分三层，每层能独立跑；L1 不依赖模型，L2 依赖已构建索引，L3 依赖生成契约。

## 分层

| 层 | 状态 | 内容 |
|---|---|---|
| L1 结构/切块 | 已实现 | 覆盖、行号、唯一性、空块、token 分布、prefix 丢失、warnings |
| L2 检索 | 已实现 | Recall@k、MRR、nDCG@k、P@k、kind_recall、chunk_recall、negative leakage、forbidden leakage、citation validity、no-answer |
| L3 生成 | 待 M5 | grounded、引用有效性、拒答、格式错误 |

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
python -m evaluation.retrieval --queries evaluation/queries.jsonl --k 10 --candidate-limit 100 --no-answer-threshold 0.6374
python -m evaluation.retrieval --json --no-answer-threshold 0.6374 > evaluation/report.json
```

默认读 `rag/data/lancedb` + `rag/data/index_manifest.json` + `rag/bge-m3`。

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

注意：

- 当前 `candidate_limit=100`，但同一篇文档会有大量 section 占据候选，
  所以 `same_record_rate` 低是正常的，不代表排序差；它衡量的是结果多样性。
- `negative_leakage` 分母是 top-k；带 `fail` 期望的 query 不计。
- `forbidden_leakage` 分母是 top-k 的 record 数；没有 `forbidden_record_ids` 时为 `null`。
- `citation_validity` 只验证路径/行号/内容非空，不验证语义。
- `no_answer_threshold=0.6374` 是 55 条集上的**临时校准**：30 条 no-answer 最高 0.677（WireGuard 查询），25 条 answerable 最低 0.607（跨来源 ret2libc），存在重叠，没有干净的分割点。取 balanced accuracy 最高（0.9633：no-answer 29/30，answerable 24/25）；仍有 1 条假阳、1 条假阴。它是评测集内校准，不能当线上阈值。
- 20 条 forbidden 的 `forbidden_leakage=0.121`；18/20 查询至少召回 1 个硬负例，说明“相近但错误”的记录确实会进 top-k；该指标只报告，不设通过线。

## 诊断字段

每条 query 输出 `diagnostics`：`filters`、`candidate_count`、
`expected_record_ids`、`missing_records`、`unexpected_records`、
`forbidden_record_ids`、`forbidden_hits`、`top_score`、`top_kinds`、`negative_chunks`。

排查顺序：先看 `missing_records`（召回没进），再看 `top_kinds`
（类型不对），最后看 `top_score`（阈值/排序）。

## L3 生成回归（M5 后）

固定检索结果，覆盖：正常 grounded、只有 fail 证据、证据不足、引用不存在、
quote 不匹配、Markdown 包裹 JSON、多余字段/错误类型。

## 非目标

- 不做 LLM-as-judge，不用生成模型给检索打分。
- 不把结构指标当检索质量；它只能证明“切得完整、可回溯”。
- 检索评测不测生成质量；引用是否被正确使用属于 L3。