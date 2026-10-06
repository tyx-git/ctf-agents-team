# Plan — ctf-vector-db：exp 经验库向量化 MCP 服务

> 最后更新：2026-06-05
>
> 本文档是 `ctf-vector-db` 的长期实现计划，汇总 `task_plan.md`、`findings.md`、`progress.md` 中的设计结论。
> 会话级进度仍记录在 `progress.md`。

---

## 1. 目标

将 `exp/` 可复用 CTF 经验库向量化，包装为标准 MCP 服务 `ctf-vector-db`，供 Claude Code 与 Codex 通过 MCP 协议检索可复用经验。

### 1.1 核心能力

| 能力 | 说明 |
|---|---|
| 语义检索 | 按自然语言查询（中英混杂），命中语义相似的经验 chunk |
| 关键词精确匹配 | 通过 hybrid search 匹配函数名、offset、命令、报错等符号 |
| 分类/状态/标签过滤 | 按 challenge、status、technique_tag 过滤结果 |
| 成功 / 失败经验分别检索 | 只查成功经验，或只查失败方向/教训 |
| 增量更新 | 比赛过程中 exp 持续增长，按 record hash 增量 upsert/delete |
| 本地离线运行 | 模型和索引均本地持久化，不依赖外部 API |

---

## 2. 设计边界

- **只含 `exp/`**：不纳入 `knowledge/` Markdown 文档。
- **JSONL 一层一条**：保持"一道题一条 JSONL"，便于人写、人审、Git diff 和 `CheckFiles.py` 校验。
- **Vector DB 自动拆分**：入库脚本从一条 JSONL 拆出完整记录、成功经验、失败方向三种 chunk。
- **所有 vector/MCP 代码仅限 `mcp/`**：不污染 `scripts/`、`exp/`、项目根。
- **`mcp/` 只读 `exp/`，不改写**：源数据继续由现有 schema 和脚本维护。

---

## 3. JSONL 字段设计（源数据层，已确认）

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `challenge` | string | Y | 枚举：`Web` `Pwn` `Re` `Mobile` `Misc` `Crypto` `Forensics`；需与目录匹配 |
| `name` | string | Y | 1-60 字符 |
| `technique` | string | Y | 1-120 字符，主技术链用 ` + ` 连接 |
| `status` | string | Y | `solved` 或 `partial` |
| `experience` | string[] | Y | 3-8 条，每条 15-150 字符 |
| `failed_attempts` | object[] | N | 1-5 条，每条含 `approach`、`why_failed`、`lesson`，各 15-150 字符 |
| `artifacts` | object | N | key=参数名，value=string\|number；禁止嵌套对象 |

> ⚠️ `artifacts` 保留在 JSONL 层，但 **不作为 Vector DB 独立 metadata/filter 字段**。入库时可选追加到完整记录 chunk 的 `content`。

---

## 4. Vector DB 字段设计

| 字段 | 类型 | Embed | Filter | 说明 | 来源 |
|---|---|---|---|---|---|
| `id` | string | N | N | chunk 唯一标识 | 自动生成 |
| `content` | string | Y | N | 向量载荷 | 自动构建 |
| `challenge` | string | N | Y | CTF 分类 | JSONL 直取 |
| `name` | string | N | Y | 题目原名 | JSONL 直取 |
| `technique` | string | Y | N | 完整技术链（仅 record chunk） | JSONL 直取 |
| `status` | string | N | Y | `solved` / `partial` | JSONL 直取 |
| `technique_tag` | string[] | Y | Y | 从 `technique` 按 ` + ` 拆分并规范化 | 结构化提取 |
| `approach` | string | Y | N | 失败尝试方法（仅 fail chunk） | JSONL 直取 |
| `why_failed` | string | Y | N | 失败原因（仅 fail chunk） | JSONL 直取 |
| `lesson` | string | Y | N | 失败教训（仅 fail chunk） | JSONL 直取 |
| `version` | int | N | N | 增量 upsert / 重建版本 | 自动生成 |

### 4.1 明确排除的字段

以下字段不作为 Vector DB metadata / filter：

- `source_file`、`difficulty`、`parent_id`、`competition` — 检索价值低，可由 ID 前缀或 Git 历史推导
- `chunk_type` — 由 ID 命名规则（access-N / fail-N）承载类型区分功能
- `tool`、`platform`、`signal`、`topic` — 从中英混杂经验全文和代码片段中自动抽取不稳定
- `artifacts` — 自由 key-value 不适合做稳定 filter 字段

### 4.2 ID 命名规则

| ID 模式 | 类型 | 示例 |
|---|---|---|
| `exp:{category}:{name_slug}` | 完整记录 chunk | `exp:pwn:deepvoid` |
| `exp:{category}:{name_slug}:access-{N}` | 第 N 条成功经验 chunk | `exp:pwn:deepvoid:access-0` |
| `exp:{category}:{name_slug}:fail-{N}` | 第 N 条失败方向 chunk | `exp:pwn:deepvoid:fail-0` |

### 4.3 Chunk 粒度

| 粒度 | 功能 | content 构建 |
|---|---|---|
| 完整记录 | 宽泛查询"这类题怎么做" | `[分类 / 题目] + 技术链 + 成功经验列表 + 失败方向列表 [+ artifacts 参数快照]` |
| `access-N` | 精确命中某一条成功路径 | `[分类 / 题目 / 技术链] + 单条 experience` |
| `fail-N` | 查询某方向为何不可行 | `[分类 / 题目 / 技术链 / 失败方向] + approach + why_failed + lesson` |

---

## 5. 技术栈

| 层 | 选择 | 说明 |
|---|---|---|
| Vector DB | **LanceDB** | 本地持久化，Python SDK，支持 vector search、FTS、hybrid、metadata filter |
| Embedding | **`BAAI/bge-m3`** | MIT，100+ 语言，1024 维，8192 token，dense/sparse/multi-vector |
| 检索策略 | **hybrid search** | LanceDB vector + FTS(content) + rerank/fusion |
| MCP Server | Python `mcp` 库 | stdio server |
| MCP 名称 | `ctf-vector-db` | Claude Code / Codex 统一注册名 |

### 5.1 备选模型

| 模型 | 场景 |
|---|---|
| `Qwen/Qwen3-Embedding-0.6B` | code retrieval 强，可作为可切换 embedding provider |
| `jinaai/jina-embeddings-v2-base-code` | 未来代码子索引备选 |

---

## 6. 目录结构

```text
mcp/
├── README.md                         # MCP 说明、安装、Claude Code/Codex 注册示例
├── pyproject.toml                    # Python 包配置与依赖
├── .gitignore                        # 忽略 embedding_model/、data/、venv/
├── embedding_model/
│   └── bge-m3/                       # 本地 embedding 模型（不提交 Git）
├── data/
│   ├── lancedb/                      # LanceDB 本地数据库
│   └── index_manifest.json           # 增量索引状态
├── ctf_vector_db/
│   ├── __init__.py
│   ├── server.py                     # MCP stdio server 与 tool 注册
│   ├── config.py                     # 路径、embedding/backend、索引目录配置
│   ├── models.py                     # JSONL record、chunk、query result 数据模型
│   ├── loader.py                     # 读取并校验 ../exp/**/*.jsonl
│   ├── chunker.py                    # 按 record/access/fail 规则生成 chunks
│   ├── embeddings.py                 # embedding provider 抽象（初版 bge-m3）
│   ├── store.py                      # LanceDB 表操作封装
│   ├── search.py                     # 查询、过滤、hybrid search、结果组装
│   └── tools.py                      # MCP tools 业务函数，供 server.py 注册
└── tests/
    ├── test_loader.py
    ├── test_chunker.py
    ├── test_store.py
    ├── test_search.py
    └── test_tools.py
```

### 6.1 数据流

```text
../exp/**/*.jsonl
  -> loader 读取并做轻量 schema 检查
  -> chunker 生成 record / access-N / fail-N chunks
  -> embeddings (bge-m3) 生成 dense vector
  -> store (LanceDB) upsert 到 exp_chunks 表
  -> MCP tools 查询并返回结构化 JSON
```

---

## 7. MCP Tools

### 7.1 工具清单

| Tool | 用途 | 主要入参 | 输出 |
|---|---|---|---|
| `build_exp_index` | 全量重建索引 | `exp_dir?`、`version?` | record/chunk 数、模型、backend、errors/warnings |
| `update_exp_index` | 增量扫描并 upsert/delete | `exp_dir?`、`dry_run?`、`limit?` | 新增/更新/删除 record 数、chunk 数、warning、是否需要 rebuild |
| `search_exp` | 通用语义+关键词混合检索 | `query`、`challenge?`、`technique_tag?`、`status?`、`limit?` | chunk 命中列表、score、content、metadata |
| `search_success` | 只检索成功经验 `access-N` | 同 `search_exp` | 成功经验结果列表 |
| `search_failures` | 只检索失败方向 `fail-N` | 同 `search_exp`，可额外按 `approach`/`lesson` 检索 | 失败方向结果列表 |
| `get_exp_record` | 按 ID 或题名读取完整经验 | `id?`、`name?`、`challenge?` | 完整 JSONL record 与派生 chunk 摘要 |
| `list_exp_filters` | 返回可用过滤条件 | `exp_dir?` | challenge/status/technique_tag/name 统计 |
| `index_status` | 查看索引状态 | `check_exp?` | 模型、chunker_version、chunk 数、pending 数、构建时间 |

### 7.2 输入输出约束

- `limit` 默认 5，最大 20
- 所有结果必须包含 `id`、`score`、`challenge`、`name`、`technique_tag`、`content`
- 失败方向必须包含 `approach`、`why_failed`、`lesson`
- `search_exp` 不自行编造建议，只返回命中片段
- 索引不存在时返回明确错误：提示先调用 `build_exp_index`
- 索引过期时提示调用 `update_exp_index`，不自动触发长时间 embedding

---

## 8. LanceDB 表设计

### 8.1 表名

```text
exp_chunks
```

### 8.2 字段

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | string | chunk ID（主键） |
| `content` | string | 检索文本（FTS + 展示） |
| `vector` | float32[1024] | bge-m3 dense vector |
| `challenge` | string | metadata filter |
| `name` | string | metadata filter / 展示 |
| `technique` | string | 完整技术链 |
| `status` | string | `solved` / `partial` |
| `technique_tag` | string | 逗号分隔或单字符串，便于 filter |
| `kind` | string | 内部字段：`record` / `access` / `fail` |
| `approach` | string | fail chunk 使用 |
| `why_failed` | string | fail chunk 使用 |
| `lesson` | string | fail chunk 使用 |
| `record_hash` | string | 增量更新 record 变化检测 |
| `version` | int | chunker/index 版本 |

> `kind` 是内部工程字段，仅用于 `search_success`（`kind='access'`）、`search_failures`（`kind='fail'`）、`get_exp_record`（`kind='record'`）过滤，不作为对外检索语义字段暴露。

---

## 9. Hybrid Search 策略

### 9.1 初版方案

```text
bge-m3 dense vector + LanceDB FTS(content) + LanceDB hybrid rerank/fusion
```

query 流程：

```text
query
  -> bge-m3 encode 得到 dense vector
  -> LanceDB hybrid: vector(query_vector) + text(query)
  -> metadata filters: challenge/status/kind/technique_tag
  -> rerank/fusion
  -> top-k structured results
```

### 9.2 为什么 hybrid 而不是纯 dense

CTF 经验库文本特点：
- 中文经验描述 + 英文技术词
- 函数名 `__free_hook`、`printf@got`、`system`
- 偏移 `0x108`、`0xdeadbeef`
- 命令 `nc`、`curl`、`gdb`
- 报错 `SIGSEGV`、`stack smashing`

纯向量对 `printf@got` 这类精确符号不稳定，FTS 可以精确命中。

### 9.3 二期增强

- bge-m3 **sparse lexical weights**：替代 LanceDB FTS，做 BM25 风格 sparse + dense 融合
- bge-m3 **ColBERT multi-vector**：迟交互检索，提升 precision

---

## 10. 增量更新设计

### 10.1 Manifest

```text
mcp/data/index_manifest.json
```

字段：

| 字段 | 说明 |
|---|---|
| `schema_version` | manifest schema 版本 |
| `embedding_model` | 当前模型名/路径 |
| `embedding_dim` | 向量维度 |
| `chunker_version` | chunker 逻辑版本 |
| `built_at` / `updated_at` | 构建/更新时间 |
| `records` | record_key → { file, line, hash, chunk_ids, updated_at } |

record key 使用完整记录 ID：`exp:{category}:{name_slug}`

record hash：

```python
sha256(json.dumps(record, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()
```

### 10.2 增量行为

| 场景 | 操作 |
|---|---|
| 新增 record | 生成 chunks → embedding → add |
| 修改 record | delete old chunks by id → 生成新 chunks → add |
| 删除 record | delete old chunks by id |
| 模型变化 | **拒绝增量**，要求 `rebuild=true` |
| chunker_version 变化 | **拒绝增量**，要求 `rebuild=true` |
| 仅 artifacts 变化 | 仅更新 record chunk content |
| FTS index 变化 | 按 LanceDB 要求维护/重建 |

### 10.3 查询时索引过期处理

- `index_status` 返回 `stale: true` 和 pending 数量
- `search_exp` / `search_success` / `search_failures` / `get_exp_record` 不自动触发 embedding
- 查询工具提示："index is stale, call update_exp_index first"

---

## 11. 环境变量与配置

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `CTF_VECTOR_EXP_DIR` | `../exp` | exp JSONL 目录 |
| `CTF_VECTOR_INDEX_DIR` | `./data/lancedb` | LanceDB 存储目录 |
| `CTF_VECTOR_MANIFEST_PATH` | `./data/index_manifest.json` | manifest 路径 |
| `CTF_VECTOR_EMBEDDING_MODEL_PATH` | `./embedding_model/bge-m3` | 本地模型路径 |
| `CTF_VECTOR_EMBEDDING_MODEL_NAME` | `BAAI/bge-m3` | 模型标识 |
| `CTF_VECTOR_CHUNKER_VERSION` | `1` | chunker 逻辑版本（手动升级） |

> API key、token、password 一律不设环境变量，不写入仓库。

---

## 12. Claude Code / Codex 注册

```json
{
  "mcpServers": {
    "ctf-vector-db": {
      "command": "python",
      "args": ["-m", "ctf_vector_db.server"],
      "cwd": "<repo>/mcp",
      "env": {
        "CTF_VECTOR_EXP_DIR": "../exp"
      }
    }
  }
}
```

具体路径和配置格式在实现时按 Claude Code 与 Codex 当前 MCP 注册文档补全。

---

## 13. 测试计划

| 测试 | 目的 | 期望 |
|---|---|---|
| loader 读取全部 exp | 确认所有 JSONL 可解析 | 34 条非空记录，forensics 空文件只 warning |
| chunker 数量 | 确认 chunk 拆分正确 | 34 record + 188 access + 52 fail = 274 chunks |
| metadata 字段 | 确认不含禁用字段 | 不含 artifacts、source_file、chunk_type、tool、platform、signal、topic |
| ID 命名 | 确认命名符合规则 | access-0、fail-0 等格式正确 |
| 无索引查询 | 确认不返回空结果 | 提示先 build |
| 索引过期查询 | 确认不自动 rebuild | 提示 update_exp_index |
| filter | 确认过滤有效 | challenge/status/technique_tag 能正确过滤 |
| 增量新增 | 确认只处理新 record | 不重复 encoding |
| 增量修改 | 确认旧 chunks 被替换 | delete + add |
| 增量删除 | 确认旧 chunks 被移除 | delete |
| 模型变化拒绝 | 确认增量被拒绝 | 要求 rebuild |
| tool schema | 确认 MCP tools 输入校验 | 非法参数被正确拒绝 |

---

## 14. 风险与约束

1. **所有实现代码仅限 `mcp/`**：不放 `scripts/`、不放项目根。
2. **不改写 `exp/` 源文件**：MCP 只读 exp。
3. **不在仓库保存**：embedding 模型权重、API key、token、password、session、cookie。
4. **不自动联网下载模型**：MCP 启动时检查模型目录，不存在则提示手动下载。
5. **manifest 是增量正确性的关键**：必须记录模型名、维度、chunker_version，防止跨模型/跨版本误用索引。
6. **FTS index 维护**：LanceDB 增量操作后 FTS index 是否需要显式重建，需实现时实测。
7. **Codex 与 Claude Code MCP 注册可能略有差异**：README 需分别给出配置示例。

---

## 15. 实现阶段

| Phase | 内容 | 状态 |
|---|---|---|
| 1 | 创建 Python package 骨架、pyproject.toml、config、models | pending |
| 2 | 实现 loader（读取 exp JSONL） | pending |
| 3 | 实现 chunker（record/access/fail） | pending |
| 4 | 实现 embeddings（bge-m3 provider） | pending |
| 5 | 实现 store（LanceDB 表操作、FTS index） | pending |
| 6 | 实现 search（hybrid search、filter、结果组装） | pending |
| 7 | 实现 tools 业务逻辑 + MCP server 注册 | pending |
| 8 | 实现 manifest 增量更新逻辑 | pending |
| 9 | 测试（chunker/loader/store/search/tools） | pending |
| 10 | 编写 README（安装、模型下载、Claude Code/Codex 注册） | pending |

---

## 16. 当前经验库规模（基线）

| 指标 | 数值 |
|---|---:|
| 非空 JSONL 记录 | 34 |
| 完整记录 chunk | 34 |
| 成功经验 access-N chunk | 188 |
| 失败方向 fail-N chunk | 52 |
| Vector DB chunk 总数 | **274** |
| 含 artifacts 记录 | 9 |
| 缺少 failed_attempts 记录 | 0 |
| 当前 schema 校验 | 通过（CheckFiles.py） |
| 当前字段一致性 | 0 错误，1 warning（forensics.jsonl 空文件） |
