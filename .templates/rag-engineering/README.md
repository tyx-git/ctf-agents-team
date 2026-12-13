# RAG 工程文档

> 历史存档：这组文档写于旧 MCP 链路（`mcp/ctf_vector_db` 的 loader/chunker/embedding/store/tools/server）时期，记录的是当时的问题、踩坑与改造清单。旧包已被删除，当前架构是 `rag/src/api`（唯一对外 API，含 status/facets/search/get_record/update）+ `mcp/ctfrag_mcp`（只做 MCP 暴露）。文中的文件路径与“现状”描述仅作回溯，不要再照着改代码。

这组文档服务于本仓库的个人 CTF 经验知识库。它不是 RAG 入门教程，而是把开发过程中最容易失真的环节拆开：数据进入索引后发生了什么、为什么召回看似相关但不能用、为什么模型会把失败路径当成成功路径、以及怎样让最终输出稳定满足格式和引用约束。

## 适用范围

当前系统的主链路是：

    exp/*.jsonl
      -> loader.py 校验和加载
      -> chunker.py 生成 record/access/fail chunks
      -> embeddings.py 生成向量
      -> store.py 写入 LanceDB
      -> tools.py 执行检索
      -> server.py 暴露 MCP 工具
      -> 上层模型组织答案

现有数据规模约为 34 条记录、274 个 chunk。系统使用本地 BAAI/bge-m3，生产路径主要走 LanceDB hybrid search，测试路径还提供 deterministic embedding 和 memory search。

## 阅读顺序

1. [00-scope-and-current-state.md](./00-scope-and-current-state.md)：定义问题边界，区分代码现状和目标能力。
2. [01-retrieval-quality.md](./01-retrieval-quality.md)：处理不准、重复、语义偏移和“失败经验误导”。
3. [02-data-index-lifecycle.md](./02-data-index-lifecycle.md)：处理数据质量、切块、索引更新、版本和来源追踪。
4. [03-grounded-generation.md](./03-grounded-generation.md)：处理模型输出格式、引用约束、拒答和修复。
5. [04-evaluation-debugging.md](./04-evaluation-debugging.md)：建立评测集和可复现的故障定位流程。
6. [05-implementation-checklist.md](./05-implementation-checklist.md)：按阶段落地和验收。

## 文档中的判断方式

- 现状：可以从当前代码、测试或数据文件直接验证。
- 风险：现状在真实使用中可能造成的错误行为。
- 建议：需要新增或修改的设计。
- 验收：完成改造后应能通过的可观察条件。

所有检索结果都只能作为证据候选。最终答案不能凭空补充召回结果没有支持的事实；没有足够证据时，系统应明确返回证据不足。
