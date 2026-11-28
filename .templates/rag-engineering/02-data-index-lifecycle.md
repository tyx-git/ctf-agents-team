# 02. 数据、切块与索引生命周期

## 数据质量先于向量质量

向量模型不能修复错误的标签、混淆的成功和失败、缺少来源或过长的经验条目。个人知识库尤其容易出现“写入时觉得以后有用，检索时却无法判断适用条件”的记录。

当前经验库已经有较明确的 JSONL 结构：challenge、name、technique、status、experience，以及可选的 failed_attempts 和 artifacts。问题在于，写入入口和索引入口不是同一个校验器：

- scripts/AddExp.py 额外检查长度、推测措辞、敏感信息和禁止内容；
- mcp/ctf_vector_db/loader.py 主要检查字段、类型、枚举和目录；
- 两套规则不一致时，文件可能可以被索引，但不能通过正式写入流程，或者反过来。

### 建议的单一 schema

将字段和约束提取到一个共享模型，写入、加载、测试和 API 都使用它。至少包含：

    record_id
    challenge
    name
    technique
    status
    experience[]
    failed_attempts[]
    artifacts
    source_file
    source_line
    record_hash

业务约束也应进入模型或校验层：

- solved 条目不能出现未验证推测；
- experience 必须是可迁移结论，而不是题目流水账；
- failed_attempts 必须包含 approach、why_failed、lesson；
- artifacts 禁止 flag、凭据、远程地址和临时 token；
- name、technique 和每条经验设置长度上限，防止一个条目吞掉上下文。

## 切块要保留父子关系

当前 chunker 生成 record、access、fail 三类 chunk。这个拆分方向是合理的，但 chunk 还需要显式带上：

    record_id       父记录 id
    chunk_id        当前片段 id
    kind            record/access/fail
    evidence_role   summary/positive/negative
    item_index      experience 或 failed_attempts 的序号
    source_file
    source_line
    record_hash
    chunker_version

不要只依赖 id 的字符串前缀推断关系。后续一旦改变 id 规则、合并 chunk 或迁移索引，隐式关系会变成难以排查的数据错误。

### 切块时容易踩的坑

#### 公共前缀重复太多

每个 access 和 fail chunk 都重复写分类、题目和技术链。短记录中这部分内容会占据很大比例，检索器可能只因为题目和技术链相似而命中，而不是因为具体经验相似。

保留用于过滤和展示的元数据，但向量文本可以把稳定元数据和正文分开，或降低重复字段的权重。修改正文模板时必须提升 chunker_version 并触发重建。

#### 一条经验混合多个结论

experience 每条应只表达一个可以迁移的结论。若一条包含条件、动作、例外和验证四种信息，reranker 难以判断它对应用户问题的哪一部分。必要时在写入阶段拆成多个 item，而不是在检索时临时截断。

#### 失败路径没有负面角色

fail chunk 不是“低质量 access”。它的语义是“这个方向曾经走不通，以及为什么”。必须在索引字段和结果中保留 negative 角色，生成阶段也要使用不同的措辞。

## ID、hash 和增量更新

当前使用题目名生成 base id，并以 access-N、fail-N 扩展。这个策略便于查找，但题目改名会被视为删除加新增，经验排序和引用会失去稳定性。更稳妥的策略是：

1. 为记录提供显式稳定 id；没有 id 时才从规范化的 challenge 加 name 生成；
2. 把显示名称变更和内容变更分开处理；
3. 对源记录保存 record_hash，对 chunk 保存 chunker_version；
4. 任何 embedding 模型、维度、切块模板或字段语义变化都提升 index schema version。

当前 index_status 中 desired manifest 的 embedding_dim 仍有硬编码默认值，而 build/update 可以使用注入 provider 的维度。若两者不一致，状态判断会失真。manifest 应始终从实际 provider 元数据生成，不能在状态检查中另写一个默认值。

### 更新流程的验收行为

| 场景 | 期望行为 |
| --- | --- |
| 新增记录 | 只生成新增 record 的 chunks 并写入 manifest |
| 修改经验内容 | 删除旧 record 的所有 chunks，再原子写入新 chunks |
| 删除记录 | 删除 manifest 中对应的全部 chunk ids |
| chunker 版本变化 | 明确返回 requires_rebuild，不允许静默使用旧索引 |
| embedding 模型或维度变化 | 同上，必须完整重建 |
| 源文件存在非法记录 | 整批更新失败并报告文件和行号，不能写入半套索引 |

不要把“更新接口返回成功”理解为“搜索马上可靠”。更新完成后还应校验行数、父子 chunk 数量、manifest hash、向量维度和抽样查询。

## 来源追踪和安全清理

结果中应带 source_file 和 source_line；生成答案只引用 result id，不允许模型自行拼接来源路径。写入前还要执行敏感信息扫描，尤其是 artifacts、failed_attempts 和复制自题目环境的命令输出。

经验库里不应出现：

- flag 或 flag 格式的真实值；
- 远程地址、账号、密码、cookie、token；
- 只在某一次比赛环境成立的临时路径；
- 未验证但被标记为 solved 的推测。

## 数据变更后的最小验证

每次源数据修改后至少检查：

1. loader 能完整读取，并报告空文件和非法行；
2. 每个 record 至少有一个 record chunk；
3. access、fail 数量与源记录一致；
4. chunk id 没有重复；
5. 同一 record 的所有 chunk 共享 record_hash；
6. 向量维度一致；
7. 用一个精确题名和一个技术问题各跑一次检索。
