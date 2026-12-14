---
title: Git 子模块与 LFS 取证
categories: ["misc"]
topics:
  - .gitmodules 结构与 gitlink(160000) 条目语义
  - 父仓库 tree 中残留的子模块历史 commit SHA
  - .git/modules/<name> 布局与子模块 reflog 取证
  - Git LFS pointer 文本格式与 .git/lfs/objects 分片路径
  - 离线还原被删除的子模块与 LFS 大文件
signals:
  - gitlink
  - "160000"
  - .gitmodules
  - submodule
  - git lfs
  - oid sha256
  - .git/modules
  - pointer 文件只有三行
load_when: 仓库里出现空目录、160000 条目或只有三行文本的大文件时，按本卡离线还原子模块与 LFS 对象。
---

# Git 子模块与 LFS 取证

> **适用版本**: Git ≥ 2.30、git-lfs ≥ 2.13；全流程离线可跑
> **最后更新**: 2026-12-04
> **覆盖**: .gitmodules、gitlink、父仓库 tree 里的子模块 SHA、.git/modules 与 reflog、LFS pointer、.git/lfs/objects 分片、删除后还原
> **参考**: git-scm.com、git-lfs docs/spec.md、CTF misc 出题手法

---

**目录**

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

### 第一信号

- 仓库里某个目录 `ls` 是空的，但 `git ls-tree HEAD` 里它有条目 —— 典型 gitlink。
- `ls -l` 看到一个几百字节的文本文件，内容只有 `version https://git-lfs.github.com/spec/v1` 三行。
- 有 `.gitmodules` 文件，或 `.gitattributes` 里出现 `filter=lfs`。
- `git status` 报 `modified: xxx (modified content, untracked content)`，说明子模块工作区与父仓库记录不一致。
- 目录里存在 `.git` 文件（不是目录），内容形如 `gitdir: ../.git/modules/<name>`。

### 5 分钟检查清单

```bash
ls -la; cat .gitmodules 2>/dev/null; cat .gitattributes 2>/dev/null
git ls-tree -r -t HEAD | grep -E '^160000'          # 所有 gitlink
git ls-tree -r HEAD | awk '$4 ~ /^[0-9a-f]{64}$/'   # 疑似 LFS pointer 的 blob
find .git/lfs -maxdepth 4 -type d 2>/dev/null | head
find . -name '*.git' -o -name '.git' -maxdepth 3 | head
git submodule status --recursive 2>/dev/null
```

### 现象→推断

| 现象 | 推断 | 下一步 |
| --- | --- | --- |
| 目录空但 tree 有条目，mode 为 `160000` | 该路径是子模块，tree 里存的是子模块 commit SHA | `git cat-file -p <sha>`，再看 `.git/modules` |
| 大文件只有 130 字节左右、含 `oid sha256:` | 已被 LFS 替换成 pointer，真实内容在 LFS 存储 | 去 `.git/lfs/objects` 找分片路径 |
| `.gitmodules` 里 url 指向不存在的域名 | 出题人故意断网，对象必须在本地 | 查父仓库历史 tree 与 `git fsck` 悬空对象 |

## 核心知识点

### .gitmodules 与 gitlink 条目

- `.gitmodules` 是 INI 风格文件，随父仓库一起提交：每段 `[submodule "<name>"]` 含 `path`、`url`，可选 `branch`、`update`；`path` 相对父仓库根，`url` 可为相对路径（如 `../lib.git`）。
- 关键点：`.gitmodules` 只是**配置**，不含 commit 信息；真正的版本锚点是父仓库 tree 里的 gitlink。
- 文件 mode：`100644` 普通、`100755` 可执行、`120000` 符号链接、`040000` 目录、`160000` 子模块。
- gitlink 的 object type 是 `commit`，但该 commit 通常只存在于 `.git/modules/<name>/objects`；父仓库里 `git cat-file -p <sha>` 报 `fatal: Not a valid object name` 是常态，不代表数据丢失。
- `git ls-tree HEAD vendor/` 显示为 `160000 commit <sha>	vendor/crypto`。
- 正常初始化用 `git submodule update --init --recursive`，会 checkout 到 tree 记录的 SHA；离线题直接读 `.git/modules` 更快。

```bash
git config -f .gitmodules --get-regexp '^submodule\..*\.(path|url)'
git ls-tree -t HEAD | awk '$1=="160000"{print $3, $4}'
```

### 从父仓库 tree 里挖子模块历史 SHA

- 子模块的每次指针更新都会在父仓库产生一个 commit，改动的就是那个 gitlink blob。
- 即使 `.git/modules` 被整个删掉，父仓库历史里仍留有历史上所有用过的子模块 SHA。
- 找出全部历史 SHA：对每个 commit 的 tree 递归 `ls-tree`，或直接扫 raw diff。

```bash
git rev-list --all | while read c; do git ls-tree -r "$c"; done | awk '$1=="160000"{print $3}' | sort -u
```

- `-p` 输出里子模块变更长这样：`-Subproject commit <old>` / `+Subproject commit <new>`，这是最快的抓取方式。

### .git/modules/<name> 的目录布局与 reflog

- 每个被 init 过的子模块在 `.git/modules/<name>` 下有一份独立仓库，`<name>` 由 submodule 名（可含 `/`）决定。
- 里面的 `HEAD`、`refs/`、`objects/`、`logs/HEAD`、`packed-refs`、`config` 与普通仓库完全一致。
- `logs/HEAD` 是 reflog，记录工作区 checkout 过的每个 SHA，reset 后仍可还原。
- 子模块工作区里的 `.git` 文件内容为 `gitdir: ../../.git/modules/vendor/crypto`。

```bash
cat .git/modules/vendor/crypto/logs/HEAD | tail -20
git --git-dir=.git/modules/vendor/crypto log --all --oneline | head
git --git-dir=.git/modules/vendor/crypto fsck --lost-found
```

### LFS pointer 文件格式

- 被 LFS 接管的文件在 Git 里只存一段约 130 字节的文本，真实内容放在 LFS 存储区。
- 三行固定结构，`version` 行必须完全一致，`oid` 是内容的 sha256，`size` 是字节数。

```
version https://git-lfs.github.com/spec/v1
oid sha256:4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393
size 1234567
```

- 判定：`git cat-file -p HEAD:flag.zip` 输出只有三行且以 `version https://` 开头。
- 真伪校验：拿到候选大文件后 `sha256sum` 必须等于 pointer 里的 oid，`stat -c %s` 必须等于 size。

### .git/lfs/objects 的分片路径

- 本地 LFS 存储根：`.git/lfs/objects/`（旧版可能是 `.git/lfs/storage/`）。
- 路径规则（常说的"前 2 / 后 2"分片）：`<oid 前2位>/<oid 第3-4位>/<完整64位oid>`，即 `4d7a…` 落在 `4d/7a/4d7a…`。
- 注意第二段是 oid 的**第 3–4 位**而不是末 2 位，完整文件名仍是全长 oid。
- 未下载完的对象在 `.git/lfs/incomplete/`，临时文件在 `.git/lfs/tmp/`。

```bash
oid=4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393
ls -l .git/lfs/objects/${oid:0:2}/${oid:2:2}/$oid
```

### HEAD 指向旧 commit 时对象仍在

- `git reset --hard`、`git checkout` 只移动引用，不删除对象；只要没 `gc --prune=now`，旧 blob 都在。
- 父仓库里"当前 checkout 不含某文件"≠"该文件不存在"，先查 reflog 再查悬空对象。
- `git fsck --lost-found` 会把不可达对象写进 `.git/lost-found/`，commit 在 `other/`，blob 在 `lost/`。

```bash
git reflog --all | head -30
git fsck --unreachable --no-reflogs 2>/dev/null | grep commit | head
git cat-file --batch-all-objects --batch-check | awk '$2=="blob" && $3>100000'
```

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 格式层（LFS pointer 与 gitlink 的字节语义有没有变）｜L2 实现层（git-lfs 的存储布局、`git submodule` 的协议策略）｜L3 工具/环境层（客户端是否安装、GitHub 侧默认行为、Python 运行时）｜L4 题型层（子模块、LFS、悬空对象如何组合出题）；这一主题的失效几乎全由「客户端装没装」和「git 的一次安全策略变更」决定。
- **L1｜LFS pointer 格式 v1**：仍然成立。三行结构——首行 `version` 指向 spec v1、第二行 `oid sha256:` 加 64 位十六进制、第三行 `size` 字节数——在 git-lfs 2.x 与 3.x 一致，pointer 仍约 130 字节；判据是 `git cat-file -p` 只出三行且首行以 `version` 开头。
- **L1｜gitlink（`160000`）语义**：仍然成立。父仓库 tree 里存的是子模块的 commit sha，`.gitmodules` 只是配置、不承载版本锚点；这个分工自 Git 1.5 以来未变，Git 2.45（2024-04）之后 `git ls-tree -t` 的输出格式也没有变化。
- **L2｜`.git/lfs/objects` 分片路径**：仍然成立。按 oid 前 2 位、第 3 至 4 位、完整 oid 三段拼路径的布局仍是 git-lfs 默认，更老的版本用过 `.git/lfs/storage/`；离线题直接按 oid 拼路径取文件，不要先 `git lfs pull`。
- **L2｜`git submodule update --init` 的 file 协议**：已失效。Git 2.38.1（2022-10）起默认禁止子模块走 `file://`，离线题里 `--init` 常报 `transport 'file' not allowed`；加 `-c protocol.file.allow=always` 可以绕过，或者干脆按本文直接读 `.git/modules`，不触发子模块初始化。
- **L2｜`.git/modules/<name>` 的 reflog**：仍然成立。子模块仓库的 `logs/HEAD` 与普通仓库同构，reset 后仍记录每个 checkout 过的 sha，是「子模块被退回旧版本」类题的最快路径；`--git-dir` 只指到子模块目录，不会影响父仓库。
- **L3｜git-lfs 客户端是否安装**：条件可用。没装 git-lfs 时 pointer 就是普通文本，反而方便直接读；装了但没执行 `git lfs pull` 时工作区仍是 130 字节指针，`file` 只会说 ASCII text。动手前先看 `.gitattributes` 里有没有 `filter=lfs`。
- **L3｜GitHub 侧默认行为**：窗口收窄。`git clone` 默认不递归子模块，未装 LFS 客户端时也不会拉取对象，所以 2023 年后从公开仓库导出的题包经常只剩 gitlink 和 pointer；先按本文从对象库还原，别急着联网补拉。
- **L3｜`git fsck --lost-found` 在子模块仓库**：仍然成立。对 `.git/modules/<name>` 单独跑 fsck 会把结果写进该子仓库自己的 `lost-found/`，不污染父仓库；注意 `--git-dir` 必须指到子模块目录，否则扫到的是父仓库。
- **L4｜题型重心**：仍然成立。2023 年后「子模块加 LFS 加悬空对象」的组合题变多，因为出题人可以直接用 GitHub 仓库导出再删掉工作区；单纯 reflog 题仍是入门层，通常只作为第一步。
- **验证**：先 `git ls-tree -r -t HEAD` 过滤出 `160000` 条目，再 `git cat-file -p HEAD:<path>` 看目标文件是否三行 pointer，最后按 oid 拼出 `.git/lfs/objects` 下的分片路径并 `sha256sum` 对照；三步中两步命中即可确认是子模块加 LFS 的组合题。

## 攻击链与解题流程

### Step 1 摸清仓库形态

```bash
cd repo && git log --oneline --all | head
git ls-tree -r -t HEAD | grep -E '160000|\.gitmodules'
ls -la .git; ls .git/modules 2>/dev/null
```

**前提**: 拿到完整工作区，包含 `.git` 目录而非仅导出源码。
**失败分支**: 只有 `.git` 目录被裁剪成 bare 或只剩 `packed-refs`，转向 Step 4 用父仓库历史 SHA 反查。

### Step 2 解析 .gitmodules 与 gitlink

```bash
git config -f .gitmodules --get-regexp '^submodule\..*\.(path|url)'
git ls-tree -t HEAD | awk '$1=="160000"{print $3, $4}'
```

**前提**: `.gitmodules` 存在或 tree 里有 160000 条目。
**失败分支**: `.gitmodules` 已删但 gitlink 仍在 —— 直接 `git cat-file -p <sha>`，对象在库中即可读到元数据。

### Step 3 从 .git/modules 取出子模块内容

```bash
g=.git/modules/vendor/crypto
git --git-dir=$g log --all --oneline | head
git --git-dir=$g show <sha>:flag.txt
```

**前提**: `.git/modules/<name>` 目录存在，且子模块对象未被打包丢弃。
**失败分支**: 目录不存在或 `objects` 为空 —— 用 Step 4 的父仓库历史 SHA 列表逐个试探，对象可能仍在父仓库（曾 `git add` 过裸内容）。

### Step 4 父仓库历史回捞

```bash
git log --all -p -- path/to/sub | grep -E 'Subproject commit'
git rev-list --all --objects | grep -i 'lfs\|\.zip\|\.bin' | head
```

**前提**: 父仓库历史完整（`.git` 未瘦身）。
**失败分支**: 历史被 `filter-branch`/`filter-repo` 重写 —— 改查 reflog 与 `fsck --unreachable`，两者都没有则只能从 pack 里按大小扫。

### Step 5 还原 LFS 大文件并校验

```bash
# 1) 找 pointer，解析 oid/size
git cat-file -p HEAD:big/flag.zip
# 2) 本地取对象
oid=$(git cat-file -p HEAD:big/flag.zip | awk -F: '/^oid/{print $2}')
cp .git/lfs/objects/${oid:0:2}/${oid:2:2}/$oid ./flag.zip
# 3) 校验
sha256sum flag.zip
```

**前提**: `.git/lfs/objects` 里有对应分片，或 `git lfs fetch --all` 能连上（本机通常无网）。
**失败分支**: 分片缺失 —— 试 `git lfs fetch --all --recent`、`git lfs fsck`，再退回 `git rev-list --all --objects` 找未被 pointer 化的旧 blob（LFS 迁移前的原始提交）。

## 常见变体与绕过

- **LFS 迁移前的原始 blob**：`git lfs migrate import` 之后旧 blob 仍可在 `git log --all --raw` 找到，直接 `git cat-file -p <blob>` 拿到明文。
- **pointer 被伪造**：`size` 与 `oid` 不匹配，真实内容藏在别的分片；用 `sha256sum` 反查 `.git/lfs/objects` 全树。
- **子模块被转成普通目录**：`.gitmodules` 删了、内容 `git add` 进来，gitlink 消失，但历史 tree 里还有 160000。
- **submodule 嵌套**：`--recursive` 才能展开，`.git/modules/a/b` 双层路径。
- **`.gitmodules` 里的 url 是相对路径**：`../x.git` 需要按父仓库 origin 拼接，离线时该 url 无意义，只做线索。
- **bare 仓库 / packed 对象**：无工作区时用 `git --git-dir=repo.git ls-tree -r HEAD`；`objects/pack/*.pack` 里的对象对 ls-tree 可见但内容需 `git cat-file --batch-all-objects` 枚举。

| 变体 | 判别 | 处理 |
| --- | --- | --- |
| pointer 指向不存在的 oid | `ls .git/lfs/objects/<分片>` 空 | 全库按 size 扫 blob |
| gitlink SHA 在库中不存在 | `cat-file -p` 报 Not a valid object | 从父仓库历史找其他 SHA |
| `.git` 是文件 | `cat .git` 得 `gitdir:` | 直接进 `gitdir` 指向的目录操作 |
| LFS 对象被 gc | `git lfs fsck` 报 missing | 找旧 commit 的原始 blob |

## 工具与脚本模板

```bash
#!/usr/bin/env bash
# 枚举：所有 gitlink / LFS pointer / LFS 本地对象
set -u; cd "${1:-.}" || exit 1
echo "== gitlinks =="
git rev-list --all | while read -r c; do git ls-tree -r "$c"; done | awk '$1=="160000"{print $3,$4}' | sort -u
echo "== lfs pointers =="
git rev-list --all --objects | awk '{print $1}' | sort -u | while read -r b; do
  git cat-file -p "$b" 2>/dev/null | head -1 | grep -q 'git-lfs.github.com/spec' && { echo "--- $b"; git cat-file -p "$b"; }
done
echo "== lfs objects =="
find .git/lfs/objects -type f -printf '%s %p\n' 2>/dev/null | sort -rn | head -20
echo "== modules =="
find .git/modules -maxdepth 3 -name HEAD -printf '%h\n' 2>/dev/null
```

```python3
#!/usr/bin/env python3
"""按 pointer 还原 LFS 文件并校验；用法: lfs_restore.py <repo> <path-in-repo> <out>"""
import hashlib, os, re, subprocess, sys

repo, path, out = sys.argv[1], sys.argv[2], sys.argv[3]

def git(*a):
    return subprocess.run(["git", "-C", repo, *a], capture_output=True).stdout

ptr = git("cat-file", "-p", f"HEAD:{path}").decode("utf-8", "replace")
m = re.search(r"^oid sha256:([0-9a-f]{64})$", ptr, re.M)
n = re.search(r"^size (\d+)$", ptr, re.M)
if not m:
    sys.exit("not an lfs pointer")

oid, size = m.group(1), int(n.group(1))
src = os.path.join(repo, ".git", "lfs", "objects", oid[:2], oid[2:4], oid)
if not os.path.exists(src):
    sys.exit(f"missing lfs object: {src}")

data = open(src, "rb").read()
assert len(data) == size, f"size mismatch {len(data)} != {size}"
assert hashlib.sha256(data).hexdigest() == oid, "sha256 mismatch"
open(out, "wb").write(data)
print(f"ok {out} {size} bytes")
```

## 易错点与验证

| 现象 | 原因 | 验证方法 |
| --- | --- | --- |
| `git cat-file -p <gitlink sha>` 报 Not a valid object | gitlink 指向的 commit 只存在于子模块仓库 | `git --git-dir=.git/modules/<name> cat-file -p <sha>` |
| `git submodule update --init` 卡住或报 Could not read from remote | url 不可达，题目本就离线 | 手工从 `.git/modules` 或历史 SHA 取出，不用 update |
| 找到 LFS 分片但 `cp` 出来的文件打不开 | 分片是压缩/编码过的临时件，不是对象本体 | `sha256sum` 与 pointer 的 oid 比对 |
| 以为目录空就是没提交 | 子模块工作区未 checkout，tree 里只有 gitlink | `git ls-tree HEAD <path>` 看 mode |
| `.git/lfs/objects` 找不到但 pointer 存在 | 存储被裁或指向旧版 `storage/` 路径 | `find .git -name '*lfs*' -maxdepth 3` |

## 进阶方向

- `git filter-repo --analyze` 输出对象统计，定位被删的大文件与异常 blob。
- `git verify-pack -v` 按 size 排序找未被 ref 引用的对象；`objects/info/alternates` 可能指向外部对象库。
- `git notes` / `git replace` 可被用来伪造历史，注意替换对象。
- LFS 服务端 `/objects/batch` 响应里的 `actions.download.href` 常暴露真实存储路径。

## 参考来源

- [gitmodules(5) - Git 文档](https://git-scm.com/docs/gitmodules)（访问于 2026-12-04）
- [Git - Submodules 章节](https://git-scm.com/book/en/v2/Git-Tools-Submodules)（访问于 2026-12-04）
- [git-ls-tree 文档](https://git-scm.com/docs/git-ls-tree)（访问于 2026-12-04）
- [git-cat-file 文档](https://git-scm.com/docs/git-cat-file)（访问于 2026-12-04）
- [git-lfs 规范 spec.md](https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md)（访问于 2026-12-04）
- [git-lfs 项目主页](https://github.com/git-lfs/git-lfs)（访问于 2026-12-04）
- [git-submodule 文档](https://git-scm.com/docs/git-submodule)（访问于 2026-12-04）
