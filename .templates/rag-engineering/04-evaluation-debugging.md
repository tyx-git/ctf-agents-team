# 04. 评测、观测与故障定位

## 没有查询集就没有“优化”

真实检索问题不能靠人工试几个 query 判断。应从实际使用日志、历史对话和经验库写入记录中建立一个小型评测集。第一版不需要很大，但必须覆盖错误类型。

建议每条样本保存：

    query_id
    query
    filters
    expected_record_ids
    expected_kinds
    forbidden_record_ids
    requires_no_answer
    notes

样本类别至少包括：

- 精确题名；
- 术语和别名混用；
- 中文自然语言描述；
- 同时包含多个技术条件；
- 查询失败方向；
- 没有匹配经验；
- 过期索引；
- 可能命中多个相近题目的模糊问题。

## 该测什么

| 指标 | 用来发现什么 | 备注 |
| --- | --- | --- |
| Recall@k | 相关记录有没有进入候选 | 先看候选召回，不要和最终排序混为一谈 |
| MRR / nDCG | 相关结果排得是否靠前 | 适合比较不同融合和重排策略 |
| Precision@k | 返回结果中有多少真正有用 | 直接反映“看似相关但不能用” |
| same-record rate | 结果是否被同一题占满 | 检查 parent 聚合 |
| negative leakage | fail 是否被当成 positive | 检查 evidence_role 和生成规则 |
| citation validity | 引用 id、quote 是否真实存在 | 检查回答业务校验 |
| no-answer accuracy | 该拒答时是否拒答 | 防止为了覆盖率牺牲可靠性 |
| stale detection rate | 索引过期是否被发现 | 检查生命周期和状态接口 |

小规模知识库不应只追求 Recall@5。若 top 5 全是同一题的片段，数字可能很好看，但对模型上下文并没有帮助。

## 必须记录的检索诊断信息

每次搜索至少记录以下内容，开发环境可写 JSONL，生产环境可写结构化日志：

    request_id
    raw_query
    normalized_query
    filters
    intent
    index_version
    embedding_model
    candidate_counts
    lexical_top_ids
    dense_top_ids
    fused_top_ids
    reranked_top_ids
    final_record_ids
    score_breakdown
    threshold
    result_status
    latency_ms

只记录最终结果是不够的。最终结果错误时，必须知道是候选没召回、融合排错、过滤失效、聚合错误，还是生成阶段越界。

## 故障定位顺序

### 结果为空

1. query 是否为空或被规范化成空；
2. 索引表是否存在，manifest 是否存在；
3. 索引是否过期；
4. provider 生成的维度是否和索引一致；
5. 硬过滤是否把所有候选排除；
6. 候选是否有分数但被阈值全部过滤。

### 结果主题相关但不能用

1. 记录 top 50 的原始候选，而不是只看 top 5；
2. 比较 lexical、dense 和 reranker 各路排名；
3. 检查用户条件是否被错误提升成硬过滤；
4. 检查 technique_tag 是否发生部分匹配；
5. 检查同题聚合是否把一个泛化经验误当成唯一答案。

### 结果偏向旧经验

1. 比较源文件 record_hash 和 manifest；
2. 检查 update 是否遇到 requires_rebuild；
3. 检查 embedding model、dimension、chunker_version；
4. 检查 MCP 进程是否缓存了旧 provider 或旧 store；
5. 重新抽样一条刚修改的记录，确认内容和向量都已变化。

### 模型输出格式错误

1. 保存原始模型输出；
2. 区分 JSON 解析错误、schema 错误和业务引用错误；
3. 检查是否把工具错误包装成了正常 evidence；
4. 检查修复循环是否改变了事实内容；
5. 将失败样本加入回归集。

## 测试分层

### 单元测试

覆盖规范化、标签边界、分数融合、聚合、阈值、schema 和引用校验。当前 tests 主要验证结果形状、过滤和存储流程，还不足以证明排序质量。

### 集成测试

使用真实 LanceDB 表和固定 provider 验证：

- build、update、delete 后行数和 manifest 一致；
- hybrid search 真正应用过滤；
- 结果包含来源和角色；
- stale 状态被搜索路径感知。

### 离线排名回归

固定评测集，比较改动前后的 Recall、MRR、Precision、same-record rate 和 no-answer accuracy。没有指标改善或出现明显回归时，不应仅凭一个手工 query 合并改动。

### 生成回归

给定固定检索结果，测试：

- 正常 grounded 输出；
- 只有 fail 证据；
- 证据不足；
- 引用不存在；
- quote 不匹配；
- 模型返回 Markdown 包裹 JSON；
- 多余字段和错误类型。

## 经验记录模板

每次线上或开发阶段发现问题，记录：

    日期：
    request_id：
    原始 query：
    期望结果：
    实际结果：
    故障阶段：数据 / 召回 / 融合 / 过滤 / 聚合 / 生成
    证据：
    根因：
    修复：
    新增回归样本：
    是否需要重建索引：

这类记录比“换一个 embedding 模型试试”更有长期价值，因为它能把偶发错误变成可重复的工程约束。
