# ctfrag-mcp

把 `rag/src/api` 的五个函数暴露成 MCP 工具。服务器本身**不解析语料、不碰 LanceDB、不加载模型**——检索、排序、阈值、过滤校验全在 RAG 侧，模型看到的行为与 CLI / 脚本完全一致。

## 工具

| 工具 | 作用 | 关键参数 |
| --- | --- | --- |
| `rag_status` | 索引健康、规模与语料新鲜度；不加载模型 | 无 |
| `rag_facets` | 列出可用的过滤值（challenge/status/source_type/kind） | 无 |
| `rag_search` | 混合检索（dense + FTS + RRF），按记录聚合，返回三态 `state` | `query`、`limit`(≤20)、`challenge`、`source_type`、`kind`、`status`、`failures` |
| `rag_get_record` | 按 `record_id` 或精确题名取完整记录（含失败尝试、行号） | `record_id` 或 `name`，可选 `challenge` |
| `rag_update` | 增量刷新索引，默认 `dry_run=true` 只报告差异 | `dry_run` |

约定：

- 默认返回 `{"ok": true, ...}`；预期内的失败返回 `{"ok": false, "error": {"code", "message"}}`，不抛异常打断模型。
- `rag_search(failures=true)` 只取失败证据（`kind=fail`），跳过阈值判定，用来回答“为什么这条路走不通”。
- 全量重建**不是**工具：首次初始化或 chunker/模型变更时，由人在 RAG 侧执行 `python -m api build --yes`。日常只走 `rag_update`。

## 目录结构

```text
mcp/
├── pyproject.toml
├── src/
│   └── ctfrag_mcp/
│       ├── __init__.py      # SERVER_NAME="ctfrag"
│       ├── __main__.py      # python -m ctfrag_mcp [--check]
│       ├── bootstrap.py     # 把 ../rag/src 接进 sys.path
│       ├── server.py        # FastMCP/MCPServer 注册五个工具
│       └── tools.py         # 工具实现，统一包成 dict
└── tests/
    ├── test_tools.py        # 不依赖 MCP SDK
    └── test_server.py       # 只验证注册，SDK 缺失时跳过
```

## 安装

```bash
cd mcp
pip install -e .        # 安装 mcp SDK 与本包
python -m ctfrag_mcp --check
```

RAG 侧的依赖（lancedb / onnxruntime / tokenizers / PyYAML）和模型（默认 `../rag/bge-m3`）需要就绪，本包不重复安装。

`pip install -e .` 是必须的：`bootstrap.py` 用包路径推导出 `rag/src`。不安装而直接运行源码时，用 `PYTHONPATH=src python -m ctfrag_mcp`；换目录部署时用 `CTFRAG_SRC` 指向实际的 `rag/src`。

## 启动 / 注册

```bash
python -m ctfrag_mcp          # stdio 服务器（安装后也可用 ctfrag-mcp）
```

Claude Code / Codex 的 MCP 配置（已 `pip install -e .` 时）：

```json
{
  "mcpServers": {
    "ctfrag": {
      "command": "python",
      "args": ["-m", "ctfrag_mcp"]
    }
  }
}
```

未安装、直接用源码跑时，加上 `"cwd": "<repo>/mcp"` 与 `"env": {"PYTHONPATH": "src"}`。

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

旧的 `ctf_vector_db`（8 个工具、自带 loader/chunker/embedding/store、`mcp/data` 与 `mcp/embedding_model`）已整体删除，目录与旧模型副本也一并清掉，只保留本薄服务器。

MCP SDK 1.x / 2.x 均可用：1.x 是 `FastMCP`，2.x 改名为 `MCPServer`，`server.py` 里做了兼容导入。
