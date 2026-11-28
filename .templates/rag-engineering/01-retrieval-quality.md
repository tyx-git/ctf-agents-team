# 01. 召回准确性、偏移与排序

## 先把“不准”拆成几种故障

| 表现 | 更可能的原因 | 首先检查什么 |
| --- | --- | --- |
| 返回内容主题相近，但利用条件不匹配 | 只依赖语义相似度，缺少硬过滤和重排 | challenge、kind、status、技术标签是否被实际应用 |
| top 结果被同一题占满 | chunk 级排序，没有 parent record 聚合 | 返回结果中的 name 和 record_id 分布 |
| 失败方案排在成功方案前面 | 没有区分 evidence role | 查询意图和 kind 是否一致 |
| 明明有精确题名却搜不到 | 向量优先或词法处理过度简单 | 题名精确匹配、别名和规范化 |
| 新增经验查不到 | 索引未更新或索引模型版本不一致 | manifest、源文件 hash、embedding model |
| 中文查询结果漂移 | query.split() 对中文无效；标点和同义词未规范化 | 原始 query、规范化 query、候选生成方式 |

## 当前实现为什么容易产生偏移

memory_search 中的 lexical 分数是子串命中和空格分词命中，vector 分数是余弦相似度，两者直接相加。二者的数值范围和分布不同，分数的绝对值没有稳定含义。LanceDB hybrid search 虽然能同时使用文本和向量，但当前代码直接取前 limit 条，没有记录各路候选、没有统一重排，也没有最低相关性门槛。

这会产生两个典型结果：

1. 一个很长的经验文本包含很多常见技术词，词法分数偏高，压过真正更匹配但文本较短的结果。
2. 一个语义上相近的题目因为共享“UAF”“泄露”等词进入 top 结果，但它的架构、位数、保护措施或入口条件不同，模型仍会把它当作可复用方案。

## 推荐的检索流水线

不要把检索器设计成一次查询调用。建议按以下阶段拆分，并为每阶段记录数量和分数：

    1. 查询规范化和意图识别
    2. 词法候选召回
    3. dense 候选召回
    4. RRF 或归一化后的分数融合
    5. 轻量 reranker 重排
    6. parent record 聚合、同题去重和多样性控制
    7. 相关性阈值与证据不足判断

### 查询规范化不是改写事实

可以做大小写、空白、标点、技术别名和类别名规范化，例如把“格式化 字符串”“fmt string”映射到同一个检索标签。不要把用户没有提供的条件推断出来，例如不能因为出现“canary”就自动假设是 x64。

查询解析结果应保留为可观测对象：

    {
      "raw_query": "x64 canary 泄露后 ret2libc",
      "normalized_query": "x64 canary leak ret2libc",
      "challenge": "Pwn",
      "intent": "success_path",
      "hard_constraints": ["canary", "ret2libc", "x64"]
    }

如果解析出的类别或条件只是模型猜测，应标记为 soft constraint，不能作为硬过滤。

### 候选召回和排序分开

候选召回要追求覆盖率，可以取词法 top 50 和向量 top 50。排序阶段才追求精确度。不要因为最终只返回 5 条，就让第一阶段也只取 5 条。

融合时至少使用一种有稳定尺度的方法：

    fused = alpha * rrf(lexical_rank)
           + beta * rrf(dense_rank)
           + gamma * metadata_match
           + delta * reranker_score

不要直接做 lexical_score + cosine_score。若暂时没有 reranker，先用 rank-based fusion，再通过评测集调 alpha、beta 和元数据权重。

### 元数据应当参与排序

建议为每个候选保留以下字段：

    record_id
    kind
    evidence_role
    challenge
    name
    technique_tag
    status
    source_file
    source_line
    index_version

示例规则：

- 明确指定 challenge 时，其他类别直接过滤。
- success_path 查询优先 access，fail chunk 只作为旁证。
- 查询带有具体题名时，精确 name 命中优先于语义相似。
- solved 经验可以优先于 partial，但不能据此删除 partial。
- 失败检索必须保留 negative 角色，输出中不能写成推荐步骤。

## 结果聚合不能省略

检索排序的单位应该从 chunk 提升到 record。可以先按 chunk 召回，再按 record_id 聚合：

    record_score = max(chunk_score)
                 + coverage_bonus
                 + intent_match_bonus
                 - conflict_penalty

每个 record 最多返回一条主证据和一条补充证据。补充证据可以是对应的 fail chunk，但必须显式写明它是失败方向。

这一步解决的不是展示问题，而是上下文污染问题。相同题目的五个 chunk 进入上下文，会放大一个记录的权重，模型还会误以为有五条独立证据。

## 相关性阈值和拒答

系统至少需要三个结果状态：

    grounded              有足够相关证据
    insufficient_evidence 没有达到阈值，或候选之间冲突
    stale_index           索引与源数据不同步

阈值不能凭经验硬写。应在标注查询集上观察正负样本的分数分布，再选择阈值，并单独记录“最高分”和“前两名差值”。最高分不低但 top1 与 top2 几乎相同，通常意味着问题需要澄清而不是继续生成确定答案。

## 标签和过滤的工程细节

当前 technique_tag 在 LanceDB 中使用 LIKE。它可能把 partial tag 当成完整 tag，例如“format”匹配“format string”。建议：

1. 标签规范化为稳定的小写词表；
2. 用数组或独立关联表表达多值标签；
3. 若存储层暂时只能用字符串，使用明确分隔符和边界匹配；
4. 过滤后记录候选数量，避免“过滤条件传入了但实际没有生效”。

## 一次可落地的改造顺序

1. 在结果中补充 record_id、kind、source_file、source_line、evidence_role。
2. 召回 top 50，再做 rank fusion，不改变底层 embedding。
3. 做 record 聚合和同题去重。
4. 增加 success/failure 意图路由和硬过滤。
5. 建立阈值、证据不足和 stale_index 状态。
6. 有评测集后再引入 reranker，不要在没有基线的情况下直接替换模型。
