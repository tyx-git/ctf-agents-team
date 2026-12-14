# ctfrag-mcp

把 `rag/src/api` 的六个函数暴露成 MCP 工具。服务器本身**不解析语料、不碰 LanceDB、不加载模型**——检索、排序、阈值、过滤校验全在 RAG 侧，模型看到的行为与 CLI / 脚本完全一致。

## 工具

| 工具 | 作用 | 参数 |
| --- | --- | --- |
| `status` | 索引健康、规模与语料新鲜度；不加载模型 | 无 |
| `facets` | 列出可用的过滤值（challenge/status/source_type/kind） | 无 |
| `search` | 混合检索（dense + FTS + RRF），按记录聚合，返回三态 `state` | `query`、`limit`(≤20)、`challenge`、`source_type`、`kind`、`status`、`failures` |
| `get_record` | 按 `record_id` 或精确题名取完整记录（含失败尝试、行号） | `record_id` 或 `name`，可选 `challenge` |
| `check` | 只读检查索引相对语料落后多少：新增/修改/删除的 record 与 chunk、待嵌入 chunk 数；不加载模型 | 无 |
| `update` | 把增量差异真正写入索引（staging → promote，保留旧索引备份） | 无 |

约定：

- 默认返回 `{"ok": true, ...}`；预期内的失败返回 `{"ok": false, "error": {"code", "message"}}`，不抛异常打断模型。
- `check` 与 `update` 是两个独立工具、都不接受参数：前者只报告差异（不写盘、不嵌入、不加载模型），后者一定写盘。语义由工具名区分，不用传参切换。
- `search(failures=true)` 只取失败证据（`kind=fail`），跳过阈值判定，用来回答“为什么这条路走不通”。
- 全量重建**不是**工具：首次初始化或 chunker/模型变更时，由人在 RAG 侧执行 `python -m api build --yes`。日常流程是 `check` 看差异 → `update` 落地。

## 目录结构

```text
mcp/
├── pyproject.toml
├── src/                     # 顶层包 src（相对导入）
│   ├── __init__.py          # SERVER_NAME="ctfrag"
│   ├── __main__.py          # python -m src [--check]
│   ├── bootstrap.py         # 把 ../rag/src 接进 sys.path
│   ├── server.py            # FastMCP/MCPServer 注册六个工具
│   └── tools.py             # 工具实现，统一包成 dict
└── tests/
    ├── test_tools.py        # 不依赖 MCP SDK
    └── test_server.py       # 只验证注册，SDK 缺失时跳过
```

## 安装

```bash
cd mcp
pip install -e .        # 安装 mcp SDK 与 src 包
python -m src --check
```

RAG 侧的依赖（lancedb / onnxruntime / tokenizers / PyYAML）和模型（默认 `../rag/bge-m3`）需要就绪，本包不重复安装。

`bootstrap.py` 用本文件路径推导出 `rag/src`，不依赖安装位置。未安装时在 `mcp/` 下用 `PYTHONPATH=src python -m src`；换目录部署时用 `CTFRAG_SRC` 指向实际的 `rag/src`。

## 启动 / 注册

```bash
cd mcp
python -m src                 # stdio 服务器（安装后也可用 ctfrag-mcp）
```

Claude Code / Codex 的 MCP 配置（已 `pip install -e .` 时，包名是 `src`）：

```json
{
  "mcpServers": {
    "ctfrag": {
      "command": "python",
      "args": ["-m", "src"],
      "cwd": "<repo>/mcp"
    }
  }
}
```

未安装、直接用源码跑时，`cwd` 指向 `<repo>/mcp` 并加 `"env": {"PYTHONPATH": "src"}`。

环境变量（都可选）：

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `CTFRAG_SRC` | `<repo>/rag/src` | RAG 源码位置 |
| `CTFRAG_INDEX_DIR` | `rag/data/lancedb` | LanceDB 目录 |
| `CTFRAG_MANIFEST` | `rag/data/index_manifest.json` | 索引清单 |
| `CTFRAG_MODEL` | `rag/bge-m3` | 嵌入模型目录 |
| `CTFRAG_EXP_DIR` | `exp/` | 经验库 |
| `CTFRAG_KNOWLEDGE_DIR` | `knowledge/` | 知识库 |

## 测试

```bash
cd mcp
python -m pytest -q
```

`tests/test_tools.py` 不依赖 MCP SDK，用 `rag/tests/support.py` 的 stub provider 造临时索引；`tests/test_server.py` 在未安装 SDK 时整体跳过。Windows 上如果 `%TEMP%` 不可写：

```powershell
python -m pytest -q --basetemp=..\.pytest_tmp_mcp -p no:cacheprovider
```

## 与旧实现的关系

旧的 `ctf_vector_db`（8 个工具、自带 loader/chunker/embedding/store、`mcp/data` 与 `mcp/embedding_model`）已整体删除，只保留本薄服务器。历史演进：`rag_update(dry_run=...)` 单工具先拆成 `check`（只读差异）与 `update`（写盘）两个独立工具，再统一去掉 `rag_` 前缀；包目录由 `ctfrag_mcp/` 平铺为 `src/` 顶层包，导入改为相对导入，启动为 `python -m src`。

MCP SDK 1.x / 2.x 均可用：1.x 是 `FastMCP`，2.x 改名为 `MCPServer`，`server.py` 里做了兼容导入。
