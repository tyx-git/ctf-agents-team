# RAG 评测基线

三层独立可跑：L1 不加载模型，L2 需要已构建索引（可用 stub provider 建小索引自测），
L3 需要真实生成模型与 `API_KEY`。

| 层 | 入口 | 状态 | 回答的问题 |
|---|---|---|---|
| L1 结构/切块 | `python -m evaluation.structural` | 已实现 | 切得完整吗、可回溯吗 |
| L2 检索 | `python -m evaluation.retrieval` | 已实现 | 该找到的证据找到了吗、排得靠前吗、该拒答吗 |
| L3 生成 | `python -m evaluation.generation` | 已实现（judge 需手动跑） | 答案是否只依据证据、是否答到点上、是否会说“不知道” |

人类可读摘要会自动着色（亮绿=好、亮黄=注意、亮红=问题、`#ffaf00`=标签、`#cccccc`=路径、
`#626161`=警告消息体，整体为亮暖色；题名与正文保持终端默认色），只在交互终端启用：
管道、重定向和 `--json` 输出保持纯文本。

## 代码结构

评估代码本身是 `rag/evaluation` 包（不在 `src/` 下，`src` 只放检索流水线）：

```text
evaluation/
  structural.py      L1：切块完整性/可回溯性
  retrieval.py       L2：Recall/MRR/nDCG/HitRate/三态/题型与难度切片
  thresholds.py      三态阈值离线校准（只报告，不改运行时默认值）
  queries.jsonl      标注集（92 条：30 no-answer + 62 answerable）
  thresholds.json    最近一次校准快照（带 index_hash 与查询集指纹）
  generation/
    __main__.py      python -m evaluation.generation 入口
    metrics.py       judge 指标、单题评测、聚合与 CLI
    llm.py           OpenAI 兼容 chat/responses 客户端（重试/解析/用量）
    cache.py         响应缓存（键 = model + effort + messages）
    prompts.py       作答与各类 judge 模板
    context.py       证据渲染与引用解析
    answer.py        生成答案、识别拒答
```

所有 `python -m evaluation.*` 都要在 `rag/` 下运行，并设置 `$env:PYTHONPATH="src"`：
`evaluation` 由当前目录解析，`retrieval`/`embeddings`/`term` 等由 `src` 解析。

当前快照（索引 1412 records / 25647 chunks，bge-m3 1024 维 + `fts_content`）：

| 指标 | 值 | 指标 | 值 |
|---|---:|---|---:|
| Recall@10 | 0.9866 | no-answer accuracy | 0.9333 |
| Precision@10 | 0.1113 | grounded recall | 0.8226 |
| MRR | 0.8451 | insufficient rate | 0.1290 |
| nDCG@10 | 0.8576 | false grounded rate | 0.0667 |
| HitRate@10 | 1.0000 | negative leakage | 0.0353 |
| kind_recall | 0.9651 | forbidden leakage | 0.1029 |
| chunk_recall | 1.0000 | same-record rate | 0.5478 |

> 检索排序本身已经够用（每道题都至少有一条相关证据进 top10），短板在**排序精度**
> （MRR 0.845：期望记录不总在第 1）与**跨来源多跳**（`cross_document` 只有 3 条，
> nDCG 0.678）。详见下文失败案例。

## L1 结构评测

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

- `token_p95/token_max`、`over_max*`：上限 800，超限主要是超长代码块（围栏代码块整体保留，
  不按行硬切；单个超长段落也不拆）。
- `prefix_docs/prefix_chars`：H1 与首个 H2 之间的全部内容；当前是
  `> **适用版本/最后更新/覆盖/参考**` 元数据块、目录和分隔线。已知缺口，不进索引。
- `warnings`：当前是 title/H1 不一致，不阻断构建。

## L2 检索评测

### 跑法

```powershell
cd rag
$env:PYTHONPATH="src"

# 默认：FTS + dense + RRF + 元数据 + record 聚合 + 三态（约 10 分钟，16 线程）
python -m evaluation.retrieval --queries evaluation/queries.jsonl --k 10 --candidate-limit 50 --threads 16

# 对照：纯 dense
python -m evaluation.retrieval --retriever dense

# 同时跑并排对比 thresholds.json 里的校准阈值
python -m evaluation.retrieval --compare-thresholds --json > data/eval92.json
```

默认读 `rag/data/lancedb` + `rag/data/index_manifest.json` + `rag/bge-m3`。

### 管线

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

- FTS 只索引 `content`，不参与 embedding；`manifest.fts` 记录
  `field/index_name/tokenizer/language/created_at`。当前 `icu` + `language="English"`
  （LanceDB 0.42 拒绝 `Chinese`，但 ICU 仍能正确切中文）。
- 标题不在 `content` 里，精确题名靠 dense + `exact_name` 加权命中。
- 三态阈值作用在 record 的 **dense cosine 置信度**上，不是 RRF 分数：RRF 只看名次，
  没有绝对相关性语义。精确题名命中时直接 grounded。

### 数据集 schema

`evaluation/queries.jsonl` 每行一条：

```json
{
  "query_id": "knowledge-ccsds",
  "query": "航天器 CCSDS 遥控帧在 CTF 里怎么解析？",
  "filters": {"source_type": "knowledge"},
  "expected_record_ids": ["knowledge:reverse-satcom-arinc"],
  "expected_chunk_ids": [],
  "expected_kinds": ["section"],
  "acceptable_record_ids": [],
  "related_record_ids": [],
  "forbidden_record_ids": [],
  "requires_no_answer": false,
  "question_type": "multi_hop",
  "difficulty": {"evidence_span": "multi_chunk", "hops": 2, "ambiguity": "clear", "distractor_density": "medium"},
  "reference_answer": "CCSDS 空间包主头 6 字节……",
  "key_points": ["主头 6 字节：11 位 APID、14 位序列计数、16 位包长", "..."],
  "notes": "语料已新增 reverse-satcom-arinc 覆盖 CCSDS，2026-12 由 no-answer 转为可回答。"
}
```

字段约束（`tests/test_evaluation.py` 每次校验）：

- `query_id` 唯一、`query` 非空；`filters` 只允许 `source_type/challenge/status/kind`。
- `expected_*` 与 `forbidden_record_ids` 必须存在于当前 manifest，且两者不相交；
  `forbidden` 也不能与 `acceptable/related` 相交。
- `requires_no_answer=true` ⇔ `question_type="unanswerable"`；此时 expected 全空、
  `evidence_span="none"`、`hops=0`。
- 可回答项必须有 `reference_answer` 与非空 `key_points`，且 `question_type`/`difficulty` 自洽
  （`single_hop ⇒ hops=0 + single_chunk`；`multi_hop ⇒ hops≥2`；`conditional/negative/summary ⇒ hops≥1`）。
- 数据集下限：总数 ≥80、no-answer ≥30、带 forbidden ≥20、clean ≥5。

相关度分三级，用于分级 nDCG 与 recall 并集：

| 字段 | 权重 | 含义 |
|---|---:|---|
| `expected_record_ids` | 3 | 必须命中的主记录 |
| `acceptable_record_ids` | 2 | 同主题可替代文档（全篇可替代时用） |
| `related_record_ids` | 1 | 只覆盖问题某个侧面的近邻文档 |

### 当前分布（92 条）

| 维度 | 取值 |
|---|---|
| 总量 | 92 条 = 30 no-answer + 62 answerable（20 条带硬负例，42 条 clean） |
| 题型 | conditional 24、multi_hop 20、single_hop 8、negative 5、summary 5、unanswerable 30 |
| 证据跨度 | single_chunk 15、multi_chunk 44、cross_document 3、none 30 |
| 推理跳数 | 0 跳 38、1 跳 34、2 跳 20 |

no-answer 分三类：11 条 exp-only、14 条 knowledge-only、5 条不限来源；
主题覆盖航天/工业总线（EtherCAT、IEC 60870-5-104、FlexRay）、存储与网络（iSCSI、NFS、SRT）、
楼宇与工控（KNX、Z-Wave、Profinet）、协议安全（Noise、WireGuard、PKCS#11）、
其他（DICOM、SpaceWire、DLMS、DVB-S2 等）。

### 指标口径

| 指标 | 定义 | 发现什么 |
|---|---|---|
| Recall@k | 相关记录（三级并集）命中数 / 相关总数 | 是否漏检 |
| Precision@k | 命中相关数 / k | 结果干净程度（受 1412 篇语料稀释，低是正常的） |
| MRR | 第一个相关记录名次的倒数的均值 | 第一屏可用性 |
| nDCG@k | 分级增益 `(2^rel−1)/log2(rank+1)`，按理想排序归一 | 排序质量 |
| HitRate@k | 至少命中 1 条相关记录的 query 比例 | 是否完全没命中 |
| primary_hit | expected 主记录是否进 top-k | 最严格的一击命中 |
| kind_recall | 期望 chunk 类型是否都出现在候选 | 召回类型是否正确 |
| chunk_recall | 指定 chunk_id 是否命中 | 精确证据命中 |
| negative_leakage | fail 块被当正例召回的比例 | 负证据污染 |
| forbidden_leakage | 硬负例被召回的比例（无 forbidden 时为 null） | 相近错误记录是否混入 |
| citation_validity | `source_path/source_line/content` 可回溯比例 | 证据能否引用 |
| same_record_rate | top-k 中来自同一记录的比例 | 结果多样性 |
| no_answer_accuracy | no-answer 题中检索器**未判 grounded** 的比例（三态闸门，不是模型行为） | 检索闸门的拒答能力 |
| grounded_recall | answerable 中被判 grounded 的比例 | 三态是否偏保守 |
| insufficient_rate | answerable 中进入 insufficient 的比例 | 灰区占比 |
| false_grounded_rate | no-answer 中被判 grounded 的比例 | 硬答风险 |

> L2 的全部指标只来自检索器的三态输出（`grounded` / `insufficient_evidence` /
> `no_answer`），不涉及任何生成模型。`no_answer_accuracy` 衡量的是"检索闸门有没有
> 把无证据问题挡在 grounded 之外"，不是模型拒答；模型会不会说"不知道"由 L3 的
> `refusal_recall` 负责。

口径说明：

- 分级 nDCG 用指数增益（Järvelin–Kekäläinen 原始形式）。已用 `ir_measures`（pytrec_eval）
  交叉验证：**Recall/MRR/HitRate 完全一致**（0.986559 / 0.845072 / 1.0）；
  nDCG 它是 0.862873、我们是 0.857593，唯一差异是 trec_eval 的 `ndcg_cut` 用线性增益 `rel`，
  我们用 `2^rel−1`（更强调主记录排第一）。两种都是通行实现，本仓库固定用后者，
  换实现会改变绝对值，不可跨形式比较。
- `same_record_rate` 衡量多样性，不是排序错误：同一篇文档的多个 section 本来就该同时出现。
- `citation_validity` 只验路径/行号/内容非空，不验语义。
- 聚合按 62 条 answerable 为准；no-answer 项只参与拒答类比例。

### 当前结果（92 条）

整体见开头表。分切片：

| 切片 | n | Recall@10 | MRR | nDCG@10 | HitRate | grounded |
|---|---:|---:|---:|---:|---:|---:|
| conditional | 24 | 1.000 | 0.787 | 0.839 | 1.000 | 0.792 |
| multi_hop | 20 | 0.958 | 0.917 | 0.875 | 1.000 | 0.850 |
| single_hop | 8 | 1.000 | 0.875 | 0.862 | 1.000 | 0.750 |
| negative | 5 | 1.000 | 0.767 | 0.826 | 1.000 | 0.800 |
| summary | 5 | 1.000 | 0.867 | 0.900 | 1.000 | 1.000 |
| unanswerable | 30 | — | — | — | — | — |

| 难度 | n | Recall@10 | MRR | nDCG@10 |
|---|---:|---:|---:|---:|
| single_chunk | 15 | 1.000 | 0.900 | 0.902 |
| multi_chunk | 44 | 0.992 | 0.831 | 0.855 |
| cross_document | 3 | 0.833 | 0.778 | 0.678 |
| 0 跳 | 38 | 1.000 | 0.875 | 0.862 |
| 1 跳 | 34 | 1.000 | 0.796 | 0.846 |
| 2 跳 | 20 | 0.958 | 0.917 | 0.875 |

与纯 dense 的对照（同一索引、同一 92 条、同 k）：

| 指标 | dense | hybrid | 差异 |
|---|---:|---:|---:|
| Recall@10 | 0.9704 | 0.9866 | +0.016 |
| MRR | 0.7925 | 0.8451 | +0.053 |
| nDCG@10 | 0.8322 | 0.8576 | +0.025 |
| HitRate@10 | 0.9839 | 1.0000 | +0.016 |
| kind_recall | 0.9731 | 0.9651 | −0.008 |
| negative_leakage | 0.0276 | 0.0353 | +0.008 |
| same_record_rate | 0.4967 | 0.5478 | +0.051 |
| no_answer_accuracy | 0.9000 | 0.9333 | +0.033 |

FTS 带来的收益集中在**排序**（MRR +0.053、nDCG +0.025）与**拒答**（少 1 条假阳），
代价是 `negative_leakage` 略升（FTS 更容易把 fail 块的原文词命中）——这正是
`dense:fts = 2:1` 而非 1:1 的原因。

读法：

- **召回不是瓶颈**：HitRate@10 = 1.0，62 条 answerable 全部至少命中一条相关证据；
  只有 `cross-libc-version-confirm` 缺一个 exp 记录（Recall 0.5）。
- **排序是瓶颈**：MRR 0.845、nDCG 0.858。24 条 conditional 的 MRR 只有 0.787：
  query 常命中“同主题不同文档”的第一位（见 `new-api-version-downgrade` MRR 0.111）。
- **跨来源融合偏弱**：`cross_document` 3 条 nDCG 0.678；跨来源 query 的 exp 记录
  容易压过 knowledge 记录（`knowledge:android` 被 ssl-pinning 抢第一）。
- **三态偏保守**：`grounded_recall` 0.823，有 8 条 answerable 落到 insufficient
  （dense cosine 0.607–0.631，低于 0.6374）。这是阈值换取低假阳的代价。

### 失败案例（全部 22 条 answerable 非完美项中的代表）

| query | 现象 | 根因 |
|---|---|---|
| `knowledge-ccsds` | 修复前 R=0 | 该行原属 exp-only no-answer，转可回答后 `filters` 仍是 `{"source_type":"exp"}`，已改为 knowledge |
| `cross-libc-version-confirm` | R=0.5，缺 `exp:pwn:canary-leak-ret2libc` | exp 记录只有短摘要块，被同主题 knowledge 压过 |
| `knowledge-android` | R=0.667（acceptable 只中 1） | 三篇 Android 文档互抢，expected 排第 2 |
| `knowledge-ros2-dds` | R=1 但 conf=0.555 → no_answer | FTS 命中（rank1）但 dense 置信度低，三态按 dense 判定 |
| `new-api-version-downgrade` | MRR 0.111 | 泛化 query 命中 jupyter/argocd/traefik 等“版本”文档 |
| `new-rsa-small-e` | conf=0.583 → no_answer | 语义分散在 factorization/rsa/sage 三篇 |

no-answer 假阳 2 条：

| query | conf | 命中的记录 | 判断 |
|---|---:|---|---|
| `no-answer-wireguard` | 0.6772 | `knowledge:forensics-network` | 真空缺，网络取证文档被算作相近证据 |
| `no-answer-iscsi` | 0.6445 | `knowledge:web-citrix-adc` | 真空缺，存储/设备类文档语义相邻 |

（历史上另有 4 条“假阳”实为**标签漂移**：ARINC 429、MIL-STD-1553、CCSDS、BACnet、SCIM、ROS 2
在 2026-12 已进入语料，已把它们从 no-answer 转成可回答并补参考答案；这属于标注集维护，
不是阈值问题。）

### 阈值校准

```powershell
python -m evaluation.thresholds --from-report data/eval92.json            # 只报告
python -m evaluation.thresholds --from-report data/eval92.json --write    # 写 evaluation/thresholds.json
```

- 当前代码默认仍是 `answer=0.6374`、`weak=0.5900`（`retrieval/hybrid.py`），
  `evaluation/thresholds.py` 明确不改运行时默认值，只产出离线报告。
- 92 条上：answerable 最低 0.5550（`knowledge-ros2-dds`）、no-answer 最高 0.6772
  （`no-answer-wireguard`），重叠 0.1222，**不可分**。
- `thresholds.json` 记录的最优解：`answer=0.6280`、`weak=0.5780`，
  balanced accuracy 0.8860（对比 0.6374 的 0.8780）；假阳仍是那 2 条，假阴从 11 条降到 10 条。
- 该值是**集内校准**，只能用于对比实验，不能当线上阈值。L3 默认改用与 L2 相同的
  运行时阈值（`0.6374 / 0.5900`），只有显式 `--thresholds <报告>` 才用校准值，
  也可以用 `--answer-threshold/--weak-threshold` 覆盖。实际取值与来源写进报告
  `config.thresholds`（`source` 为 `default` / `calibrated` / `cli`），跨报告比较前先核对。
- 校准报告带 `index_hash` 与 `queries_sha256` 双指纹，索引或标注集变了就该重扫；
  `queries_sha256` 是标注集文件的 sha256（CRLF 先折成 LF），与 `evaluation.retrieval`
  的报告同算法。

### 诊断字段

每条 query 输出 `diagnostics`：`filters`、`candidate_count`、`question_type`、`difficulty`、
`expected_record_ids`、`relevant_record_ids`（三级并集）、`missing_records`、`unexpected_records`、
`forbidden_record_ids`、`forbidden_hits`、`top_score`、`top_kinds`、`negative_chunks`、`state`、
`top_confidence`、`top_exact_name`。

排查顺序：`missing_records`（没召回）→ `top_kinds`（类型不对）→ `top_confidence`
（阈值问题）→ `ranked_record_ids`（排序问题）。

## L3 生成评测

### 为什么自研而不是直接装 RAGAS

- RAGAS 的忠实度/相关性本身是**用 LLM 判定**，换个 judge 模型分数就变；它的默认 prompt
  与指标实现并不适合中文 CTF 语料（要判“flag 泄漏”“错误利用原语”这类陈述）。
- 我们需要**可缓存、可离线复跑、失败可定位到单条 query 的单个指标**，并且 judge 失败
  不能让整轮跑挂。RAGAS 的 `EvaluationDataset` 抽象反而增加一层转接。
- 指标定义与 RAGAS 对齐（faithfulness / answer relevance / answer correctness /
  context recall / context precision），只是把 prompt 与解析握在自己手里。三处**故意**
  比 RAGAS 默认口径更严：faithfulness 用四档加权（区分“没说”与“说反了”）、
  context_precision 用排序敏感 AP、answer_correctness 用 F0.5（不鼓励为凑召回
  堆砌事实），并在报告里保留缺失判定计数以便追溯。

### 指标

想回答"这个 RAG 到底有没有用"，看这几组：

| 工程问题 | 看哪些指标 |
|---|---|
| 模型会不会瞎编 | `faithfulness`、`hallucination_rate`、`contradiction_rate` |
| 模型会不会说"不知道" | `refusal_recall`（无证据题）、`false_abstention_rate`（有证据题误拒） |
| 检索给的证据是否真补上了模型需要的知识 | `context_recall`（要点在证据里吗）、`completeness`（要点进答案了吗） |
| 答案对不对 | `answer_correctness`（F0.5，说错比少说惩罚重） |
| 证据引用是否可回溯 | `citation_validity`、`answered_with_citation` |

`context_recall` 与 `completeness` 要一起看：前者高、后者低说明证据里有但模型没
用上（提示词或模型能力问题）；两者都低说明检索没找对（回到 L2）。

| 指标 | 判定方式 | 取值 |
|---|---|---|
| faithfulness | 答案拆成原子陈述，逐条判 `supported` / `partial` / `unsupported` / `contradicted`，按 1 / 0.5 / 0 / 0 加权，除以陈述数 | 0–1 |
| answer_relevance | 由答案反推 3 个问题，与原问题同主题/同问题的比例（RAGAS 反向生成法；粒度不同也算 same） | 0–1 |
| answer_correctness | 与 `reference_answer` 的事实集合比对（去重、冲突归 incorrect），用 F0.5 而非 F1 | 0–1 |
| completeness | `key_points` 是否都被答案覆盖（只提关键词算未覆盖） | covered / points |
| context_recall | `key_points` 是否能由检索上下文支持（衡量检索层） | 0–1 |
| context_precision | 一次批量判定全部证据是否“对回答有用”，按排序算 AP：`Σ(命中位的 precision@k) / 有用证据数` | 0–1 |
| refusal_recall | 30 条 no-answer 中由模型明确拒答的比例（附 Wilson 95% 区间）；检索层判 insufficient 但模型仍作答的不算拒答 | 0–1 |
| false_abstention_rate | 62 条 answerable 中拒答的比例（附 Wilson 95% 区间） | 0–1 |
| hallucination_rate | `1 − faithfulness` | 0–1 |
| contradiction_rate | `contradicted` 陈述 / 总陈述数 | 0–1 |
| citation_validity | 答案里的 `[n]` 是否都指向真实证据；围栏/行内代码里的 `buf[8]` 不计 | 0–1 |

判定口径：

- **answer_relevance 的 `same` 判“同主题”**：候选问题与原问题在问同一主题/对象/知识点
  即算 same，即使侧重不同侧面或粒度更细/更粗；主题不同（换技术、换对象、换场景）才算
  false。只判“是否逐字在问同一件事”会把复合题（如“A 和 B 怎么利用”）的侧面问题全判
  false，使该指标变成问题粒度检测而非答案相关性。
- **严格布尔/标签解析**：`same`、`covered` 只接受 `true/false`（含字符串形式），
  `"maybe"` 这类值直接抛 `JudgeParseError`；未知 `verdict` 标签同样抛错，不再静默按
  0 分。缺失或越界的 `index` 计入 `missing`，在报告的 `missing_judgements` /
  `missing_verdict_rate` 里显式上报，而不是悄悄扣分。
- **生成层总是调用模型**：L3 不设检索早拒闸门（`generate_answer(force=True)`）。
  检索判 `no_answer` 时证据为空、提示词里写"（无可用证据）"，模型照样作答。这样
  L3 只回答生成层本身的问题——会不会编、会不会说不知道、RAG 给的证据有没有补上
  答案——而检索闸门的好坏留给 L2 的 `no_answer_accuracy` / `grounded_recall`。
  早期版本会在 `no_answer` 时跳过模型调用（`early_abstain`），导致 L3 的拒答率
  实际上混入了检索阈值的效果，已移除。
- **拒答识别收紧**：只有文本以“无法回答 / 无法确定 / 证据不足 / 没有足够证据 /
  未找到相关”开头、长度不超过 40 字、且不含条件词（时/如果/若/当/则/先/…）、
  `[n]` 引用或可执行建议（建议/改用/可以尝试…）时才判拒答，避免把
  “证据不足时先确认 libc 版本 [1]”“证据不足，建议检查 /proc/self/maps”这类
  正常回答清空。
- **Markdown 归一化**：判 judge 前先把答案折叠成纯文本（去标题/列表/加粗/反引号/
  链接外壳），围栏代码块正文原样保留；尖括号只折叠成对的格式标签（`<b>…</b>`、
  `<code>…</code>`），`List<String>`、`<abi>`、`<pkg>` 这类技术写法原样保留，避免
  参考答案掉词。判分输入与 `_fact_key` 还会剥掉 `[n]` 引用编号（`matched` 与
  `missing` 才能对齐同一事实），但紧贴标识符的 `buf[8]`、`chunks[0]`、`header[4]`
  属于数组下标，原样保留；证据块的 `[n]` 是索引，不剥。拒答识别只做 Markdown
  归一化、**不剥** `[n]`，因为它正是“证据不足 [1]”与纯拒答的区分依据，所以
  `**NO_ANSWER**`、反引号包裹的 `NO_ANSWER`、`- 证据不足` 都能识别。引用解析先屏蔽
  围栏与行内代码，再按同一条边界规则（紧贴 ASCII 标识符/`)`/`]`/反引号的 `[n]` 是
  下标）识别，`buf[8]`、`bins[64]`、`unpack_from(...)[0]` 都不会被当成引用编号，
  连续串 `[1][2]` 整体识别。报告里的 `answer` 仍是模型原文，
  便于回看。
- **context_precision 是排序敏感 AP**：同样 2 条有用证据，排在第 1、2 位与第 9、10
  位得分不同（旧口径的 `useful / 证据数` 对位置不敏感）。证据判定合并成一次批量
  调用（prompt 里按 0 起的 `index` 编号全部证据），缺失的 index 计入
  `missing_judgements` 并按 false 处理。
- **重复一致性**：按 `sha1(query_id)` 确定性抽取 10% 的可回答题，对 faithfulness 用
  `use_cache=False` 再判一次，报告 `faithfulness_gap_mean/max`；两次判定使用同一份
  `judge_text` 归一化输入（Markdown 折叠 + 去引用编号），gap 只反映 judge 抖动，
  不含格式差异。抽样是确定性的，重跑结果可复现，且不会因缓存掩盖 judge 抖动。
- 拒答率附 **Wilson 95% 区间**：30 条样本下 0.933 的区间约 0.79–0.99，避免把
  小样本比例当成精确值。

规则：

- no-answer 题同样调用模型（生成层不设检索闸门），由模型自己决定是否拒答；
  拒答项不打 judge，`citation_validity` 记 `null` 而不是 0，避免把“没答”算成
  “引用错误”。
- 生成失败（网络/协议错误）记 `errors` 与 `generation_failed_*`，既不算拒答也不算回答：
  **不进入**拒答/误拒率的分母与 `abstained` 计数，也不计入 `judge_failures`；
  `grounded_rate`、`answered_with_citation`、`citation_validity` 的分母同样剔除失败题
  （失败题没有答案与引用，留在分母里会拉低比例，留在分子里又会把“没答”算成 grounded）；
  拒答率的 Wilson 区间同样只按“可判定的题”计算。整批都失败时拒答率返回 `null`
  （无法判定），摘要会另行显示失败条数。
- 单个指标解析失败只记 `errors`，不中断整轮；`judge_failures` 单独计数。
- 同一 (`model`, `effort`, `messages`) 命中缓存 `data/gen-cache/`，重跑不再花钱；
  prompt 改了自然 miss。

### 手动跑法（需要 `API_KEY`）

```powershell
cd rag
$env:PYTHONPATH="src"
$env:API_KEY="<key>"                 # 只从环境变量读，不写进仓库
$env:CTFRAG_LLM_BASE_URL="https://a6api666.top/v1"   # 可选，默认就是它

# 先小样本验证连通性与解析（3 条，约 20–30 次调用）
python -m evaluation.generation --limit 3

# 全量：92 条 × (1 次作答 + 约 6 次 judge) ≈ 650 次调用；默认并发 10、effort low
python -m evaluation.generation

# 只跑某几条
python -m evaluation.generation --only knowledge-ccsds,exp-rsa-exact

# 用校准阈值（默认用与 L2 一致的运行时阈值 0.6374/0.59）
python -m evaluation.generation --thresholds evaluation/thresholds.json --limit 3
python -m evaluation.generation --answer-threshold 0.62 --weak-threshold 0.57 --limit 3

# 换 judge 强度或换模型（模型名只能由 --model 指定）
python -m evaluation.generation --effort high --concurrency 8
python -m evaluation.generation --effort max --limit 3 --out data/generation-max.json

# 调单次请求超时（默认 600 秒；max 思考下单次 judge 可能超过 2 分钟）
python -m evaluation.generation --effort max --timeout 900 --limit 3
python -m evaluation.generation --model other-model --limit 3

# 强制线协议（默认 auto：deepseek* 走 chat，其余走 responses）
python -m evaluation.generation --wire-api responses --limit 3

# 关闭逐 token 流式（CI/重定向用；--json 或并发 >1 自动关闭）
python -m evaluation.generation --limit 3 --no-stream

# 非思考模式输出上限（思考模式用 --reasoning-max-output-tokens，默认 65536）
python -m evaluation.generation --max-output-tokens 4096 --limit 3
```

- `--model` 是 **LLM 模型名**（默认 `step-5-preview`），不再从环境变量读取；
  `--embedding-model` 是**嵌入模型目录**（默认 `rag/bge-m3`），两者不要混用。
- `--wire-api` 选线协议（默认 `auto`）：`deepseek*` 走 Chat Completions
  （`POST {base_url}/chat/completions`，`messages`/`max_tokens`/顶层 `reasoning_effort`，
  DeepSeek 再带 `thinking.type=enabled`，流式加 `stream_options.include_usage`）；
  其他模型走 Responses（`input`/`reasoning.effort`/`max_output_tokens`）。可用
  `--wire-api chat|responses` 强制。之所以按模型名而非探测选择：没有 key 时网关
  对所有端点都回 401，探测无法区分。
- **思考模式的输出上限**：`reasoning_tokens` 计入输出上限，上限太小会让思维链吃满
  配额、正文为空（`status=incomplete` / `finish_reason=length`）。`effort != none`
  时两种线协议都用 `--reasoning-max-output-tokens`（默认 65536），`effort=none` 才用
  `--max-output-tokens`（2048）。只有思考、没有正文的截断响应会报
  `code=truncated` 的「响应被输出上限截断且没有正文」，不再只回一段原始 JSON。
- 两种协议都用 stdlib `urllib`，不引入 `openai` 依赖；Chat 只读
  `choices[].message.content`，`reasoning_content` 不参与判分。
- **并发**：`--concurrency N`（默认 10）按 query 并发调用 LLM；并发时关闭逐 token
  流式，每条完成由主线程打印 `[done/N] query_id` 与指标行，结果仍按输入顺序聚合。
  `--concurrency 1` 恢复逐条流式与 `--sleep`。检索调用用锁串行化（约 1s/条）；
  `--threads` 只控制 bge-m3 的 ONNX 线程数，与 LLM 并发无关。
- **单条 query 内也并发**：faithfulness / relevance / correctness / completeness /
  context_recall / context_precision 互不依赖，用线程池同时发出，墙钟时间 ≈ 最慢
  的那个指标（而不是各指标耗时之和）；10% 重复抽样在 faithfulness 线程内顺序执行。
- **context_precision 一次批量判定**：全部证据合并进一个 prompt（返回带 `index` 的
  `{"useful": bool}` 数组），8–10 条证据只花 1 次调用；缺失的 index 计入
  `missing_judgements` 并按 false 处理。
- **上下文预算**：`--max-chars` 默认 12000（`DEFAULT_MAX_CHARS`），配合
  `--max-records 5`、`--max-chunks 2` 时平均证据 9.4 条、上下文约 7.8K 字符
  （≈4.9K token）。6000 时 55 条可判定题里 67% 会截断证据、key_point 代理覆盖率
  0.435；12000 时截断降到 3 条、覆盖率 0.497；16000 与 12000 等效（受
  `max_records × max_chunks` 上限约束）。预算会同时进入作答与 verdict/coverage/
  context_recall 三个 judge prompt，报告 `config` 记录这三个值。
- **默认思考强度**：`effort` 默认 `low`（judge 自评打分不需要深思考）；可用
  `--effort high|max` 提高，缓存键含 effort，不同强度不会混用。
- 默认（`--concurrency 1`）逐条流式：先打印 `[i/N] query_id`，答案逐 token 实时输出，
  最后打印指标行；终端/管道都能看到进度。`--json` 或 `--no-stream` 关闭流式。
- 网关若忽略 `stream` 直接回整包 JSON，客户端会把它合成一个 `response.completed`
  事件，文本照常输出，不报错（chat 与 responses 两种线协议行为一致）。
- **输出截断会被标记而不是静默吞掉**：Responses 的 `status=incomplete` 与 Chat 的
  `finish_reason=length` 都置 `LlmResponse.truncated`，一路传到
  `GenerationOutcome.truncated` 与报告的 `truncated_queries`；摘要多一行「输出截断 N 条」，
  逐条行尾标 `truncated`。截断不算失败（答案照常判分、不进 `failed_queries`），
  调大 `--reasoning-max-output-tokens` 即可避免。
- 上游错误自动重试 5 次，间隔依次为 1、2、4、8、16 秒（HTTP 408/429/5xx、
  连接中断、`status=failed` 响应）；**超时最多再试 1 次**（单次已等满 timeout，
  重试 5 次会把一条挂起放大成小时级）；流式响应一旦已经输出增量就不再重试，避免
  重复打印。重试耗尽后只记该条 `errors`，整轮继续。
- 单次请求超时由 `--timeout` 控制（默认 600 秒）。judge 是非流式调用，要等完整响应；
  `max` 思考经常超过 2 分钟，旧默认 120 秒会让每次 judge 超时后静默退避重试，
  整条 query 看起来像卡死。
- 报告写 `data/generation.json`（`--out ""` 可关）；JSON 含 `config/aggregate/queries[]`，
  文本摘要带 `state` 与分切片。
- 本仓库不保存任何 key，`API_KEY` 缺失时命令直接返回 2，不会加载 4G 模型。

### 已知局限

- judge 是同一个模型家族，会有同源偏好；分数适合做**纵向回归**（改 prompt/切块前后对比），
  不适合当绝对质量结论。10% 重复采样只能测 judge 的**自一致性**，测不出同源偏好。
- 中文长答案的 claim 拆分粒度不稳定，`faithfulness` 的 `claims` 数会波动；
  缺失 verdict 已单独上报（`missing_verdict_rate`），但不会自动重判。
- `context_recall`/`context_precision` 衡量的是检索上下文，不是生成；它们和 L2 的
  Recall 是两个视角，结论通常一致，不一致时先查证据块粒度。
- 参考答案由我按文档人工撰写，仍是单标注者，没有交叉标注与一致性系数（Cohen's κ）;
  拒答率已附 Wilson 95% 区间，但区间只反映抽样误差，不反映标注偏差。
- Markdown 归一化只改**判分输入**，不改报告里的原文；它解决格式差异导致的误判，
  但无法纠正模型用代码/表格表达事实时的语义歧义，也未量化格式对分数的影响。

## 成熟框架对照

| 框架 | 覆盖 | 用在本仓库的结论 |
|---|---|---|
| **ir_measures / pytrec_eval**（TREC 系） | 检索指标 | 已用于**离线交叉验证**我们的 Recall/MRR/HitRate，一致；nDCG 增益口径不同（见上）。生产评测不引入依赖，避免线上多一个 C 扩展 |
| **RAGAS** | RAG 生成（faithfulness/answer relevance/context precision/recall） | 思路照搬，实现自研：prompt 可控、中文、可缓存、失败可定位 |
| **ARES** | 用少量人工标注训练 judge + 预测区间 | 需要标注预算与训练集，当前 92 条规模不值得；等到 300+ 条再考虑 |
| **TruLens** | Groundedness 等 feedback functions + 可观测面板 | 面板对我们没用（无在线流量），groundedness 定义已自研覆盖 |
| **DeepEval** | pytest 风格断言 + 多种 RAG 指标 | 与我们的 pytest 套件重叠，且指标同样依赖 LLM judge，收益低 |
| **BEIR / MTEB** | 检索 benchmark 协议与数据集格式 | 协议参考（qrels/run/指标定义），不引入其数据集与依赖 |
| **RAGChecker** | claim 级 check/filter 分析 | claim 拆解思路已用于 faithfulness，完整引入需额外模型 |

结论：**指标定义跟通行框架对齐，实现保持零新增运行时依赖**；评测的可信度靠
人工标注 + 交叉验证 + 指纹（`index_hash`/`queries_sha256`/time），而不是靠框架名字。

## 维护

新增样本：

1. 先确认 `expected_record_ids` 在当前 manifest 里存在。
2. 一条 query 只表达一个意图；`question_type`/`difficulty` 按上面的自洽规则填。
3. 可回答项必须写 `reference_answer` 与 3–5 条 `key_points`（来自文档事实，不臆造）。
4. 线上/开发发现的错误必须追加一条，expected 人工确认，不用 LLM 自动标注。
5. forbidden 必须是同 challenge、关键词相近、技术路线不同的记录；不能用正确记录的别名，
   也不能是同一题的不同 chunk。
6. 语料新增了某主题的文档后，先跑 `evaluation.retrieval` 看对应 no-answer 是否变成假阳；
   若语料已覆盖，就把该条从 no-answer 转成可回答（补参考答案），不要靠抬阈值掩盖。

改动后必须重跑：`pytest tests/test_evaluation.py`（schema 与 ID 存在性）、
`python -m evaluation.retrieval --json`（指标与指纹）、
`python -m evaluation.thresholds --from-report ... --write`（阈值重扫）。

## 非目标

- 不把结构指标当检索质量；L1 只能证明“切得完整、可回溯”。
- 不用 LLM 自动标注 expected（标签必须人工确认）。
- 不做在线 A/B、不做多标注者一致性（当前单标注者）。
- 不追求单个绝对分数；分数只在同一份标注集 + 同一个 `index_hash` 下可比较。
