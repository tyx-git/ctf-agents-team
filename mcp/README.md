# ctf-vector-db MCP

`ctf-vector-db` is a local MCP service for indexing and searching reusable CTF experience records from `../exp`.

The implementation is intentionally scoped to this `mcp/` directory. It reads `../exp/**/*.jsonl` but does not modify source experience files.

---

## Current status

Implemented and tested:

- exp JSONL loader
- record/access/fail chunker
- manifest-based incremental diff
- deterministic test embedding provider
- bge-m3 provider with local model path checks and real 1024-d encoding smoke tests
- LanceDB store skeleton and row serialization
- real LanceDB write/delete/read integration tests
- LanceDB FTS + hybrid search integration with deterministic vectors
- MCP server registration for build/update/status/search/filter tools
- offline search helpers for filtering/result-shape tests
- injectable provider/store paths for tested build/update/search without model downloads

Implemented benchmark and persistent index:

- full 274-chunk build/search benchmark with real bge-m3 vectors
- temporary LanceDB benchmark index completed without persisting into `mcp/data/lancedb/`
- model load: 7.83s, max RSS after load: ~1264MB
- full build: 88.75s for 274 chunks, max RSS after build: ~2927MB
- hybrid search latency in benchmark: ~0.13-0.14s per query
- persistent index built into `mcp/data/lancedb/`
- persistent manifest written to `mcp/data/index_manifest.json`
- persistent status: 34 records, 274 chunks, stale=false

Planned next:

- MCP client-level smoke test from Claude Code/Codex configuration
- optional CLI usability improvements such as `--fp16`, `--max-length`, and compact output

---

## Data source

Source records live outside this directory:

```text
../exp/**/*.jsonl
```

The source JSONL format remains one challenge per line. Vector chunks are derived during indexing.

Current baseline:

| Item | Count |
|---|---:|
| exp records | 34 |
| record chunks | 34 |
| access chunks | 188 |
| fail chunks | 52 |
| total chunks | 274 |

---

## Chunk IDs

| Chunk | ID pattern | Example |
|---|---|---|
| full record | `exp:{category}:{name_slug}` | `exp:pwn:deepvoid` |
| success experience | `exp:{category}:{name_slug}:access-{N}` | `exp:pwn:deepvoid:access-0` |
| failed attempt | `exp:{category}:{name_slug}:fail-{N}` | `exp:pwn:deepvoid:fail-0` |

`artifacts` are only appended to full record chunk content. They are not stored as independent metadata/filter fields.

---

## Local model directory

The embedding model must be placed locally under:

```text
mcp/embedding_model/bge-m3/
```

The local smoke-tested model directory is about 4.3G. Do not commit model weights to Git. This directory is ignored except for `.gitkeep`.

Default model:

```text
BAAI/bge-m3
```

Reason:

- MIT license
- 100+ languages
- 1024 dense vector dimension
- 8192 token context
- dense/sparse/multi-vector support
- suitable for Chinese + English + CTF technical symbols

---

## Install

From this directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .[test]
```

For the full vector/MCP runtime:

```bash
pip install -e .[test,vector,mcp]
```

The real bge-m3 provider requires `FlagEmbedding` and a local model directory.

To download the model into the planned local directory:

```bash
python3 - <<'PY'
from huggingface_hub import snapshot_download
snapshot_download(repo_id="BAAI/bge-m3", local_dir="embedding_model/bge-m3")
PY
```

---

## Test

From the repository root:

```bash
python3 -m pytest mcp/tests
```

Expected current result:

```text
50 passed
```

---

## CLI

After editable install from this directory:

```bash
python3 -m pip install -e .
```

Use either the module form:

```bash
python3 -m ctf_vector_db.cli status --check-exp
python3 -m ctf_vector_db.cli build --dry-run
python3 -m ctf_vector_db.cli search "canary 泄露 ret2libc" --challenge Pwn --limit 3
python3 -m ctf_vector_db.cli success "格式化字符串 GOT 覆盖" --challenge Pwn
python3 -m ctf_vector_db.cli failures "为什么直接爆破 RSA 分解失败" --challenge Crypto
python3 -m ctf_vector_db.cli get --id exp:pwn:deepvoid
python3 -m ctf_vector_db.cli filters
```

or the installed console script if its install directory is on `PATH`:

```bash
ctf-vector-db status --check-exp
```

In this environment the console script was installed at:

```text
/home/zero/.pyenv/versions/3.12.10/bin/ctf-vector-db
```

## Dry-run tools behavior

The current business functions can be exercised without LanceDB or model weights:

```python
from ctf_vector_db.tools import build_exp_index, index_status, update_exp_index

print(build_exp_index(dry_run=True))
print(index_status(check_exp=True))
print(update_exp_index(dry_run=True))
```

`build_exp_index(dry_run=True)` should report:

```text
34 records, 274 chunks
```

---

## MCP registration target

Planned MCP server name:

```text
ctf-vector-db
```

Example config shape:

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

Exact Claude Code / Codex registration commands should be verified against their current MCP configuration docs before finalizing.

---

## MCP tools

Currently registered by `server.py`:

| Tool | Purpose |
|---|---|
| `index_status` | Show manifest/index status and optional exp staleness |
| `build_exp_index` | Build full exp index; defaults to dry-run |
| `update_exp_index` | Incrementally update index; defaults to dry-run |
| `search_exp` | Search all reusable exp chunks |
| `search_success` | Search only `access-N` success chunks |
| `search_failures` | Search only `fail-N` failed-attempt chunks |
| `get_exp_record` | Get full record chunk by id or name/challenge |
| `list_exp_filters` | List available filter values |

Current search tool result shape is implemented and tested through injectable store/provider paths. The production backend still needs real LanceDB hybrid search verification.

---

## Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `CTF_VECTOR_EXP_DIR` | `../exp` | exp JSONL directory |
| `CTF_VECTOR_INDEX_DIR` | `./data/lancedb` | LanceDB storage directory |
| `CTF_VECTOR_MANIFEST_PATH` | `./data/index_manifest.json` | manifest path |
| `CTF_VECTOR_EMBEDDING_MODEL_PATH` | `./embedding_model/bge-m3` | local model path |
| `CTF_VECTOR_EMBEDDING_MODEL_NAME` | `BAAI/bge-m3` | model name recorded in manifest |
| `CTF_VECTOR_CHUNKER_VERSION` | `1` | chunker version |

---

## Incremental update rules

| Change | Behavior |
|---|---|
| new record | generate chunks and add |
| changed record | delete old chunks, add new chunks |
| deleted record | delete old chunks |
| embedding model changed | require full rebuild |
| embedding dimension changed | require full rebuild |
| chunker version changed | require full rebuild |

Search tools should not auto-build or auto-update the index. If stale, they should instruct the caller to run `update_exp_index` first.
