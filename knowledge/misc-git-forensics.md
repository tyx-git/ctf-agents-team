---
title: CTF Misc - Git 仓库取证与对象恢复
categories: ["misc"]
topics:
  - .git 目录结构
  - loose object
  - packfile 与 idx
  - delta 压缩
  - reflog
  - dangling commit
  - git-dumper
  - GitTools
signals:
  - .git
  - HEAD
  - objects
  - packed-refs
  - reflog
  - dangling
  - unreachable
  - pack-*.idx
load_when: 题目给 .git 目录、网站暴露 /.git/、或需要从悬空对象/包文件里恢复被删除的提交与源码。
---

# CTF Misc - Git 仓库取证与对象恢复

> **适用版本**: Git 2.4x（对象格式稳定），git-dumper 1.2，GitTools 2023，Python 3.12（zlib/hashlib）
> **最后更新**: 2026-11-29
> **覆盖**: .git 目录、loose object、tree/commit 解析、refs 与 reflog、pack/idx/delta、悬空对象恢复、git-dumper/GitTools
> **参考**: gitformat-loose、gitformat-pack、git fsck/cat-file 手册、git-dumper、GitTools

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [.git 目录与最小仓库](#git-目录与最小仓库)
  - [loose object 与 zlib](#loose-object-与-zlib)
  - [tree commit 与 refs reflog](#tree-commit-与-refs-reflog)
  - [packfile idx 与 delta](#packfile-idx-与-delta)
  - [删除提交的恢复路径](#删除提交的恢复路径)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Git 题的入口是"**仓库碎片是否完整**"：有 `.git` 就有对象图，有对象图就能反推源码与历史。先判"缺什么"，再决定补 refs 还是补 objects。

第一信号：

- 附件是 `.git` 目录的 zip/tar，或站点根目录 `/.git/HEAD` 返回 `ref: refs/heads/...`。
- `objects/` 下有 `ab/cdef...` 这类两字符目录 + 38 字符文件名，无扩展名。
- 存在 `pack-*.pack` 与 `pack-*.idx`，但工作区为空。
- 有 `logs/HEAD`、`ORIG_HEAD`、`COMMIT_EDITMSG` 等"残留文件"。
- `git status` 报 `fatal: not a git repository` 但目录里确实有 `HEAD`。

五分钟检查清单（可直接复制）：

```bash
ls -la .git; cat .git/HEAD; cat .git/config
find .git/refs .git/logs -type f 2>/dev/null | xargs -r -n1 sh -c 'echo "== $0"; cat "$0"'
find .git/objects -type f | wc -l; ls .git/objects/pack 2>/dev/null
git --git-dir=.git log --oneline --all --decorate 2>&1 | head -30
git --git-dir=.git fsck --lost-found --unreachable 2>&1 | head -40
git --git-dir=.git reflog --all 2>&1 | head -20
```

| 现象 | 推断 | 下一步 |
|---|---|---|
| `HEAD` 指向不存在的 ref | refs 缺失 | 用 reflog/packed-refs 补，或直接按 sha 读 |
| 只有 `objects/`，无 refs/logs | 被动抓取的仓库 | 枚举对象，找 commit 起点 |
| 只有 `pack`，无 loose | 被 `gc` 过 | `verify-pack -v` 列对象 |
| `index` 存在但工作区空 | 曾 checkout 过 | `git checkout -f` 还原 |
| `fsck` 报 dangling commit | 有被丢弃的历史 | `cat-file -p` 逐个看 |
| `objects` 里有坏文件 | 抓取时截断 | 跳过/重下该对象 |

## 核心知识点

### .git 目录与最小仓库

必需三件：`HEAD`、`objects/`、`refs/`。其余按需出现：

- `config`：remote、branch、`core.bare`；
- `index`：暂存区，二进制，含路径与 blob sha；
- `logs/HEAD`、`logs/refs/**`：reflog，纯文本；
- `packed-refs`：打包后的 ref 列表；
- `ORIG_HEAD`、`FETCH_HEAD`、`MERGE_HEAD`：一次性指针；
- `COMMIT_EDITMSG`、`SQUASH_MSG`：最后一次提交信息；
- `hooks/`、`info/exclude`、`worktrees/`、`modules/`。

最小可读仓库：`HEAD` + `objects` 就够了。`HEAD` 内容为 `ref: refs/heads/main` 时，可改写为裸 sha（`git update-ref` 或直接写文件）让 git 认这个起点。

`core.bare=true` 时没有工作区，`git --git-dir=.git --work-tree=. checkout -f` 可强行铺开。

### loose object 与 zlib

路径 `objects/<sha1前2位>/<其余38位>`，内容是 **zlib deflate** 后的 `"<type> <size>\0<payload>"`。对象 id = 未压缩内容的 SHA-1。type 只有 `blob`、`tree`、`commit`、`tag` 四种。

`abc` 的 blob：未压缩为 `blob 3\0abc`，压缩后落在 `objects/` 对应目录。空 tree 为 `tree 0\0`。

读取方式（从弱到强）：

```bash
python3 -c "import zlib,sys;print(zlib.decompress(open(sys.argv[1],'rb').read()))" .git/objects/ab/cdef
git --git-dir=.git cat-file -p <sha>          # 自动解压+格式化
git --git-dir=.git cat-file -t <sha>          # 只看类型
git --git-dir=.git cat-file --batch-all-objects --batch-check
```

`cat-file -p` 对 tree 输出 `100644 blob <sha>\t<name>`；对 commit 输出头部字段与消息。手工解析 tree 时注意：模式与文件名之间是空格，文件名后是 NUL，条目无长度字段。

### tree commit 与 refs reflog

tree 条目：`<mode> <name>\0<20B sha>`；mode 常见 `100644`（普通文件）、`100755`（可执行）、`40000`（目录，写作 `040000`）、`120000`（符号链接）、`160000`（submodule commit）。

commit 头：`tree`、`parent`（可多个）、`author`、`committer`，空行后是 message。时间戳为 `<unix秒> <时区>`，取证时区常暴露作者本地时间。

tag 对象含 `object`、`type`、`tag`、`tagger`。

refs 优先级：`HEAD` → `refs/heads/*` → `refs/tags/*` → `refs/remotes/*` → `packed-refs` → `logs/*` → `ORIG_HEAD`/`FETCH_HEAD`。

reflog 行格式：`<old-sha> <new-sha> <ident> <ts> <tz>\t<message>`。第一列全 0 表示创建，`0000...` 到某 sha 就是"曾经存在过这个提交"的直接证据。

`git reflog --all`、`git log -g`、`git log --all --reflog` 三条命令覆盖绝大多数"历史被 reset 掉"的场景。

### packfile idx 与 delta

pack 文件头：`PACK` + 版本(2B=2) + 对象数量(4B)。每个对象以 1 字节类型/长度位起始（type 占 3 bit，size 用续位变长），随后是：

- `OBJ_COMMIT(1)`、`OBJ_TREE(2)`、`OBJ_BLOB(3)`、`OBJ_TAG(4)`：直接 zlib 数据；
- `OBJ_OFS_DELTA(6)`：先一个变长负偏移指向同包内 base；
- `OBJ_REF_DELTA(7)`：先 20 字节 base sha。

delta 数据是"base 的指令流"：每字节最高位 1 为 copy（低位指示 offset/size 哪些字节存在），最高位 0 为 insert（低 7 位是长度）。

idx v2 结构：magic `\xfftOc`、版本 2、256 项 fanout（累计计数，可反推每个首字节的对象数）、sha1 表、crc32 表、4 字节偏移表、可选 8 字节大偏移表、pack 校验和与 idx 校验和。

实用命令：

```bash
git verify-pack -v .git/objects/pack/pack-*.idx | head -40   # 含 delta 层级
git cat-file --batch-all-objects --batch-check='%(objectname) %(objecttype) %(objectsize)'
git unpack-objects -r < pack-xxx.pack                        # 还原成 loose
```

`verify-pack -v` 第 6 列是"链深度/基对象"，深度大说明历史被强压缩，恢复时要按链解析。

### 删除提交的恢复路径

按可靠性排序：

1. **reflog**：`git reflog --all`，reset/rebase/amend 都有记录；
2. **ORIG_HEAD / FETCH_HEAD**：一次性的"上一个 HEAD"；
3. **dangling/unreachable 对象**：`git fsck --lost-found`，结果写入 `.git/lost-found/commit/` 与 `other/`；
4. **filter-branch 的 `refs/original/`**：改写历史后旧 ref 默认保留；
5. **pack 内未引用的对象**：`git cat-file --batch-all-objects` 全量枚举后按内容筛选；
6. **BFG 清理后**：ref 被删但对象通常保留到 `gc --prune=now` 才消失。

关键前提：`git gc --prune=now` 或 `git reflog expire --expire=now --all` 之后，对象才真正不可恢复；CTF 附件几乎不会做这步。

`git fsck --unreachable` 只列不可达对象，`--dangling` 只列"曾经可达、现在无引用"的 commit/tree/blob，两者常一起用。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 对象格式层（loose object、pack、idx、tree/commit 的字节布局）｜L2 实现层（`git fsck`、`cat-file`、`verify-pack` 在不同 Git 版本下的行为）｜L3 工具/环境层（Git for Windows 的换行转换、git-dumper、Python 运行时）｜L4 题型层（给完整 `.git` 还是给碎片对象）；对象格式二十年没动，风险几乎全在 L3。
- **L1｜对象格式（SHA-1 加 zlib 加 `<type> <size>\0`）**：仍然成立。Git 2.4x 的 loose object 与 pack 格式未变，`objects/<2>/<38>` 的路径与 `blob 3\0abc` 这个例子今天仍可复现；`--object-format=sha256` 自 2.29 起仍是实验特性，CTF 附件基本全是 SHA-1 仓库。
- **L1｜tree/commit 结构与 mode 取值**：仍然成立。`100644`、`100755`、`120000`、`040000`、`160000` 这组 mode 在 Git 2.45（2024-04）之后未改，手工解析仍按「mode 空格 name NUL 20 字节 sha」逐条读，条目之间没有长度字段。
- **L2｜`git fsck --lost-found` 与 `--unreachable`**：仍然成立。它仍是「历史被 reset 或 amend 掉」的第一入口，输出目录 `.git/lost-found/` 的结构未变；不过先跑 `git reflog --all` 更省事，reflog 里直接就有旧 sha。
- **L2｜cruft pack**：窗口收窄。Git 2.37（2022-06）引入 cruft pack（`pack-*.mtimes`），之后的 2.4x 里 `git gc` 默认走这条路，所以 `objects/` 下没有 loose 文件不等于对象已被删；`git fsck --unreachable` 仍能列出，只有 `gc --prune=now` 才是真删。
- **L2｜`git verify-pack -v` 与 delta 链**：仍然成立。idx v2 的 fanout 表与 delta 指令流未变，`verify-pack -v` 的第六列仍是链深度；深度大说明历史被强压缩，恢复时要按 base 链从根往下解，直接 `cat-file` 会慢但结果一致。
- **L3｜Windows 上的 `core.autocrlf`**：条件可用。Git for Windows 默认 `core.autocrlf=true`，`checkout -f` 会把 LF 改成 CRLF，工作区文件哈希与 blob 对不上；取证一律走 `git cat-file` 或 `git show`，不要直接 `cat` 工作区文件再算哈希。
- **L3｜`git-dumper` 与 GitTools**：条件可用。两者都依赖目标 `/.git/` 可读，2023 年后主流框架与 CDN 默认拦截该路径，扫描器还会把它当高危告警；CTF 里通常直接给压缩包，抓取脚本只在真实站点题上有用。
- **L3｜Python 3.12 移除 `distutils`**：已失效。依赖 `distutils` 的老式安装脚本在 Python 3.12（2023-10）上 `pip install` 会直接失败，部分 2010 年代的 Git 取证小工具就在此列；改用 `zlib` 加 `hashlib` 手写二十行解包更省事。
- **L4｜题型重心**：仍然成立。2023 年后 Git 题从「给完整 `.git` 目录」转向「给部分对象加悬空 commit」，`git fsck` 与 `cat-file --batch-all-objects` 的枚举顺序仍是解题主干，先枚举再按类型筛选比逐个试 sha 快一个量级。
- **验证**：跑 `git --git-dir=.git fsck --lost-found --unreachable` 看是否有悬空对象，再用 `git --git-dir=.git cat-file --batch-all-objects --batch-check` 统计对象类型分布；两条都能出结果，说明对象库可用，接着按 commit 时间排序重建提交图。

## 攻击链与解题流程

### Step 1 建立可用仓库

```bash
mkdir repo && cd repo
cp -r /path/to/.git .
git --git-dir=.git --work-tree=. checkout -f 2>/dev/null || true
```

前提：`.git` 至少含 `HEAD` 与部分 `objects`。失败分支：`HEAD` 指向缺失 ref 时先 `git symbolic-ref HEAD refs/heads/main` 再 `git update-ref` 到任一存在的 commit sha。

### Step 2 枚举全部对象

```bash
git --git-dir=.git cat-file --batch-all-objects --batch-check \
  | awk '$2=="commit"{print $1}' > commits.txt
```

同时跑 `git fsck --lost-found`，把 `.git/lost-found/commit/*` 直接当 sha 列表。

失败分支：对象数很多（>10 万）时先按类型过滤，只看 commit 与 blob 大小异常（flag 常在几百字节的 blob 里）。

### Step 3 读 commit 找线索

```bash
for c in $(cat commits.txt); do
  git --git-dir=.git cat-file -p "$c" | sed -n '1,8p'; echo "--- $c"
done | head -120
```

看 author/committer 时间、message（"remove flag"、"oops"）、parent 缺失（根提交常是初始泄露点）。

### Step 4 恢复被删文件

```bash
git --git-dir=.git cat-file -p <commit>:<path>     # 按路径取
git --git-dir=.git ls-tree -r <commit>             # 列全树
git --git-dir=.git checkout <commit> -- <path>     # 落盘
```

失败分支：路径里有空格/中文时用 `ls-tree -z` 配合 NUL 分隔解析，或 `git cat-file -p <commit>:<path>` 加引号。

### Step 5 处理只有 pack 的情况

```bash
git verify-pack -v .git/objects/pack/*.idx | awk '$2=="commit"{print $1}'
git --git-dir=.git fsck --full --no-reflogs --unreachable
```

需要 idx 与 pack 配套；只有 `.pack` 无 `.idx` 时先 `git index-pack pack-xxx.pack` 重建索引。

### Step 6 取 flag 并验证

flag 常见位置：blob 内容、commit message、tree 里的文件名、`.git/config` 的 remote URL、`COMMIT_EDITMSG`、`index` 中的路径、stash 的第三个父提交。

验证：`git cat-file -p` 输出与 `git log` 一致；恢复出的文件能被 `git hash-object` 复现同一 sha。

## 常见变体与绕过

- **网站 `/.git/` 可列目录**：直接 `wget -r`；不可列时用 git-dumper 猜路径。
- **只泄露 `index`**：`index` 里有全部路径 + blob sha，可当"文件名清单"，配合对象恢复。
- **git bundle**：`git bundle unbundle x.bundle` 或 `git clone x.bundle`。
- **bare repo**：`core.bare=true`，用 `--git-dir` 指过去，别找 `.git`。
- **shallow clone**：`.git/shallow` 里有边界 sha，`--unshallow` 需要网络，离线时只能看到截断历史。
- **submodule**：`160000` 条目指向外部 commit，需另找该仓库。
- **worktree**：`.git/worktrees/<name>/` 下有独立 HEAD 与 index。
- **stash**：`refs/stash`，`git stash list`/`git log refs/stash`。
- **notes**：`refs/notes/*` 可藏 flag，`git notes show`。
- **LFS**：`.gitattributes` + `objects` 里只有指针文件，真数据在 LFS 服务器。

## 工具与脚本模板

```bash
# 1. 一键恢复（有 .git 目录）
mkdir -p out && cp -r .git out/ && cd out
git --git-dir=.git --work-tree=. checkout -f
git fsck --lost-found --unreachable | tee fsck.txt
```

```python
# 2. 枚举 loose object 并打印可读内容（无需 git）
import os, zlib, sys
root = sys.argv[1]
for d in os.listdir(f"{root}/objects"):
    p = f"{root}/objects/{d}"
    if len(d) != 2 or not os.path.isdir(p): continue
    for f in os.listdir(p):
        try: raw = zlib.decompress(open(f"{p}/{f}", "rb").read())
        except Exception: continue
        head, _, body = raw.partition(b"\0")
        if b"commit" in head or b"flag" in body.lower():
            print(d + f, head.decode("latin1")); print(body[:400])
```

```python
# 3. 解析 idx v2，列出全部对象 sha（只有 idx 时）
import struct, sys
b = open(sys.argv[1], "rb").read()
assert b[:4] == b"\xfftOc", "not idx v2"
n = struct.unpack(">I", b[8 + 255 * 4: 8 + 256 * 4])[0]
for i in range(n):
    print(b[8 + 1024 + i * 20: 8 + 1024 + (i + 1) * 20].hex())
```

```bash
# 4. 抓取站点 .git
git-dumper http://target/.git ./dump
# 目录不可列、返回 500 但仍有内容
git-dumper --any-status -j 8 http://target/.git ./dump
# GitTools 路线
GitTools/Dumper/gitdumper.sh http://target/.git/ ./dump
GitTools/Extractor/extractor.sh ./dump ./out
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| `fatal: not a git repository` | 缺 `HEAD` 或 `config` | 手写 `HEAD`，`git init` 后覆盖 |
| `bad object HEAD` | ref 指向的 sha 不存在 | 用 fsck 找到的真实 commit 改写 ref |
| `cat-file` 报 `inflate` 错 | 对象被截断 | 跳过该对象，从 pack 里找同名 |
| `fsck` 无输出 | 只跑了默认范围 | 加 `--full --unreachable --no-reflogs` |
| 恢复的文件乱码 | tree 名字非 UTF-8 | `core.quotepath=false` 后重试 |
| pack 打不开 | 缺 idx | `git index-pack` 重建 |
| 对象数对不上 | 有 alternates | 看 `.git/objects/info/alternates` |

如何确认假设：`git cat-file -t` 的类型与 `head` 前缀一致；对 blob 重算 `git hash-object` 等于文件名；`verify-pack` 的对象总数等于 pack 头里的 count。

## 进阶方向

- pack delta 链手工重建（写一个最小 unpacker）。
- `git fast-import`/`fast-export` 流分析。
- 从 `index` 的时间戳做提交时间线。
- 多仓库（submodule/worktree）对象图合并。
- 结合 `.git/hooks` 找被注入的恶意钩子。

## 参考来源

- [gitformat-loose](https://git-scm.com/docs/gitformat-loose) — 访问于 2026-11-29
- [gitformat-pack](https://git-scm.com/docs/gitformat-pack) — 访问于 2026-11-29
- [git fsck](https://git-scm.com/docs/git-fsck) — 访问于 2026-11-29
- [git cat-file](https://git-scm.com/docs/git-cat-file) — 访问于 2026-11-29
- [Git Internals - Git Objects](https://git-scm.com/book/en/v2/Git-Internals-Git-Objects) — 访问于 2026-11-29
- [git reflog](https://git-scm.com/docs/git-reflog) — 访问于 2026-11-29
- [git-dumper](https://github.com/arthaud/git-dumper) — 访问于 2026-11-29
- [GitTools](https://github.com/internetwache/GitTools) — 访问于 2026-11-29
- [git verify-pack](https://git-scm.com/docs/git-verify-pack) — 访问于 2026-11-29
