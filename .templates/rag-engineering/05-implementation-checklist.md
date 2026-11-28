# 05. 实施顺序与上线检查

## 第一阶段：先把事实边界补齐

- [ ] 统一 loader 和 AddExp 的 schema 校验。
- [ ] 每个 chunk 增加 record_id、evidence_role、source_file、source_line。
- [ ] 结果中返回 index_version、record_hash 和 chunker_version。
- [ ] 明确 access 是 positive，fail 是 negative，record 是 summary。
- [ ] 为检索结果增加 schema_version。

验收：任意一条结果都能回到 JSONL 的文件和行号；模型可以区分成功经验和失败方向。

## 第二阶段：修复召回排序

- [ ] 建立覆盖精确、模糊、中文、别名、失败方向和无答案场景的评测集。
- [ ] 记录词法、dense、融合和最终排名。
- [ ] 使用 rank fusion 或归一化分数，停止直接相加不同尺度的分数。
- [ ] 先召回较大的候选集，再排序。
- [ ] 按 record_id 聚合并限制同题结果数量。
- [ ] 严格处理 challenge、kind、status 和标签边界。

验收：Recall@k、MRR、Precision@k 和 same-record rate 有基线；至少能解释一个错误结果发生在哪个阶段。

## 第三阶段：加入拒答和索引新鲜度

- [ ] 搜索入口检查 manifest 和源数据是否 stale。
- [ ] 对模型、向量维度、chunker 版本变化返回 requires_rebuild。
- [ ] 增加最低相关性阈值和 top1-top2 差值判断。
- [ ] 支持 grounded、insufficient_evidence、stale_index 和 conflict。
- [ ] 没有足够证据时不生成具体利用步骤。

验收：无匹配查询不再被强行返回最相似的随机经验；源文件修改后旧索引会被明确暴露。

## 第四阶段：约束最终输出

- [ ] 使用 Pydantic 或 JSON Schema 定义 answer.v1。
- [ ] 设置 extra forbid、必填字段、枚举和数值范围。
- [ ] 校验 evidence id 属于本次结果。
- [ ] 校验 quote 能在原文中定位。
- [ ] 校验 fail 证据不能支撑成功断言。
- [ ] 格式修复最多重试一次，失败返回 invalid_format。

验收：输出可以被下游稳定反序列化；引用不存在或证据越界时请求失败，而不是静默放行。

## 第五阶段：发布前检查

- [ ] 用真实 embedding provider 重建一次完整索引。
- [ ] 用评测集跑离线排名回归。
- [ ] 抽样检查至少一个 solved、一个 partial、一个含 failed_attempts 的记录。
- [ ] 检查敏感信息扫描和经验库禁止内容。
- [ ] 检查更新、删除、重建和回滚流程。
- [ ] 检查 MCP 长驻进程是否仍使用旧 provider 或旧 store。
- [ ] 保存本次 manifest、评测指标和变更说明。

## 不建议直接做的事

### 直接替换 embedding 模型

模型替换会同时改变分数分布、候选覆盖和阈值含义。没有评测集、版本记录和完整重建流程时，换模型只会让问题变得不可比较。

### 只把 limit 调大

limit 变大通常会把更多相似但不适用的经验送给模型，增加上下文污染。先修复候选聚合、角色标记和阈值。

### 只在 prompt 中写“不要胡编”

提示词不能验证引用 id、quote 和索引新鲜度。必须把约束放到 schema 和业务校验中。

### 把所有经验合成一个长文档

长文档可能改善整体语义覆盖，却会失去成功、失败、题目和参数之间的关系。先保留结构化父子记录，再决定哪些内容需要合并展示。

## Definition of Done

这项 RAG 改造可以交付的条件不是“搜索结果看起来更像”，而是：

1. 结果可以追溯到稳定的父记录和源文件位置；
2. success、failure 和 summary 在召回和生成阶段含义不混淆；
3. 排名质量有固定评测集和回归指标；
4. 索引过期、证据不足和结果冲突都有明确状态；
5. 最终回答通过 schema、引用和业务校验；
6. 数据、索引、模型和 chunker 的版本变化可解释、可重建、可回滚。
