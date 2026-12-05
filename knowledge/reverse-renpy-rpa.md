---
title: Ren'Py 游戏逆向：.rpa 归档与 .rpyc 字节码
categories: ["reverse"]
topics: ["RPA-3.0 归档格式", "rpyc 字节码反编译", "资源提取", "自定义加密变体"]
signals: ["rpa", "rpyc", "renpy", "unrpa", "rpatool", "RPA-3.0", "archive.rpa"]
load_when: 题目给了一个 Ren'Py 游戏目录（game/ 下有 .rpa 或 .rpyc），需要提取剧本、图片、音频或还原剧情逻辑时加载。
---

# Ren'Py 游戏逆向：.rpa 归档与 .rpyc 字节码

> **适用版本**：Ren'Py 6.99–8.3 的归档与脚本格式；unrpa 2.3.0；unrpyc（CensoredUsername 分支）覆盖到 8.2，8.3 新 AST 节点需实测。
> **最后更新**：2026-12-05
> **覆盖**：RPA-2.0/3.0/3.2 头与索引、XOR 混淆、`.rpyc` 的 `RENPY RPC2` 槽结构、unrpa/rpatool/unrpyc 用法、资源提取与加密变体。
> **参考**：见文末「参考来源」；正文用「已验证 / 需实测 / 仅推测」标注证据强度。

**目录**
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

第一信号：目录里出现 `game/`、`renpy/`、`lib/`，以及 `game/archive.rpa`、`game/script.rpyc`、`game/options.rpyc`。`renpy/` 目录里是引擎本体，`game/` 才是题目内容——先看 `game/`。

5 分钟命令清单：

```bash
# 1) 识别版本与文件构成
ls -la game/ | head -40
file game/*.rpa game/*.rpyc
grep -a -o 'Ren.Py [0-9.]*' -m1 game/*.rpyc lib/*/renpy/__init__.py 2>/dev/null

# 2) 看归档魔数与两个头部字段（3.0 才有 key）
head -c 64 game/archive.rpa | xxd

# 3) 无 .rpa 时直接看 .rpyc 是否为 RENPY RPC2 槽结构
head -c 12 game/script.rpyc | xxd

# 4) 尝试标准解包
python3 -m unrpa -o out game/archive.rpa 2>&1 | tail -5

# 5) 尝试反编译（有 .rpyc 就需要）
python3 unrpyc.py game/ 2>&1 | tail -20

# 6) 已解包目录里按类型统计，优先看 .rpy 与图片
find out -type f | sed 's/.*\.//' | sort | uniq -c | sort -rn | head
```

| 现象 | 推断 |
| --- | --- |
| 头部是 `RPA-3.0` + 两段十六进制 | 标准 3.0，offset + 4 字节 XOR key（已验证：魔数与字段布局） |
| 头部是 `RPA-2.0` + 一段十六进制 | 2.0，无 key、数据不混淆 |
| 头部是 `RPA-3.2` + 四段十六进制 | 3.2，多两个字段，索引同 3.0 |
| 开头既不是 `RPA-` 也不是 `RENPY` | 魔数被改或整体加密，走手工分析 |
| `.rpyc` 前 10 字节是 `RENPY RPC2` | 6.99+ 槽式容器，按 12 字节块头解析 |
| `.rpyc` 开头是 `78 9c` / `78 da` | 直接 zlib 流，解压后是 pickle |
| `game/` 里只有 `.rpa` 没有 `.rpyc` | 脚本也在归档内，先解包再反编译 |

## 核心知识点

### RPA-3.0 头部与索引

- 文件头是一行 ASCII：`RPA-3.0 %016x %08x\n` —— 第一个字段是**索引区偏移**，第二个是 4 字节 XOR 密钥（已验证：字段宽度与分隔符）。
- 索引区：从该偏移读到文件尾，`zlib.decompress` 后 `pickle.loads`，得到 `dict[str, list[tuple[int, int, bytes]]]`，每个元组是 `(offset, dlen, start)`。
- 数据区：第 i 个文件占 `dlen` 字节，解密为逐字节 XOR：`data[i] ^= key_bytes[(offset + i) % len(key_bytes)]`。
- `key_bytes` 由头部 4 字节整数与条目的 `start` 前缀拼接而成；拼接顺序与字节序以 unrpa 源码为准（**需实测**：自实现解密时最容易错的一步）。
- `start` 字段同时承担「原始文件头前若干字节」的校验作用，可用于确认解出的明文是不是正确文件类型。

### RPA-2.0 / RPA-3.2 与其他头部变体

- `RPA-2.0 %016x\n`：只有一个偏移字段，索引同样是 zlib+pickle，但数据**不**做 XOR。
- `RPA-3.2 %016x %08x %08x %08x\n`：多两个十六进制字段（常为 0），索引结构沿用 3.0（需实测：多字段的确切含义在版本间有差异）。
- 变体：`.rpa` 被改名成 `.dat`/`.bin`/`.arc`，或魔数被替换成 `RPA-9.9`、`RENPY` 之类；此时按「一行 ASCII 头 + 16 位十六进制偏移」的结构去套。
- 变体：整个归档再包一层 zlib/zip；变体：索引被单独 XOR 一个固定字节。
- 只有 `game/*.rpyc` 而没有 `.rpa` 的游戏，说明资源是散装目录，重点转向脚本反编译。

### `.rpyc` 的 `RENPY RPC2` 槽结构

- 6.99+ 的 `.rpyc` 以 10 字节魔数 `RENPY RPC2` 开头，随后是若干「槽块」，每块 12 字节小端整数三元组：`slot`、`start`、`length`。
- `start`/`length` 是**相对文件起点**的绝对偏移与长度，槽块本身可以不在数据前面，因此必须按文件绝对偏移去读。
- 槽 1 一般是 zlib 压缩的 pickle，载荷是语句 AST（`PickledModule`/`Module` 对象）；槽 2 常见是源文件元信息或字节码缓存（**需实测**：不同小版本槽位含义会变）。
- 8.x 起用 Python 3 的 pickle 协议，旧版 unrpyc 会因 `encoding=` 或 `bytes` 语义差异报错，需要换分支或用 `pickle.loads(data, encoding="bytes")`。

### 手工解出 AST 并查看

- 先按槽头定位数据，再 `zlib.decompress`，再 `pickle.loads`；若报 `UnpicklingError`，先试 `encoding="bytes"`、再试 `errors="surrogateescape"`。
- AST 顶层是语句列表，`say`、`menu`、`if`、`jump`、`python` 是高频节点；`menu` 的每个选项带 `block` 与条件 `condition`。
- 用 `repr()` 打印前 2000 字符即可肉眼定位剧情分支与关键判断（已验证：3.x/7.x 的 AST 可如此打印）。

### 脚本恢复：unrpyc 与 `rpy` 还原

- `unrpyc` 把 AST 反编译回 `.rpy`，保留缩进与 `label`/`menu` 结构，注释与部分空行会丢。
- 有 `.rpyc` 无 `.rpy` 时，反编译是唯一路径；有 `.rpy` 时优先读原文，`.rpyc` 只用来确认版本。
- 反编译失败常见于：版本不匹配、AST 被自定义节点污染、`.rpyc` 被加密。此时降级为「手工打印 AST 找关键字符串」。
- 定位 flag 逻辑的捷径：先 `grep -a` 归档/脚本里的 `flag`、`password`、`secret`、`input(`、`renpy.input`。

### 图片与音频提取与类型判定

- 图片多为 `.webp`（Ren'Py 7+ 默认）、`.png`、`.jpg`；音频多为 `.ogg`/`.opus`，少量 `.mp3`、`.wav`。
- `.rpa` 里的文件名保留原始路径（如 `images/bg/office_night.webp`），按路径还原即可获得语义线索。
- 无扩展名条目：先 `file` 判类型，再用 `xxd | head` 看魔数（`RIFF....WEBP`、`OggS`、`\x89PNG`）。
- CTF 常见套路：flag 藏在图片像素（LSB）、EXIF、或 `.rpy` 里的字符串拼接，提取后要再过一遍隐写工具。

## 攻击链与解题流程

### Step 1 目录勘察与版本判定

**目的**：确定是「有归档」还是「只有散装脚本」，以及 Ren'Py 大版本，决定用哪套工具。
**命令**：`file game/*`、`grep -a -o 'Ren.Py [0-9.]*' game/*.rpyc`、`head -c 64 game/archive.rpa | xxd`。
**前提**：拿到游戏目录或安装包（`.apk`、`.zip`、`app.asar` 同理拆）。
**失败分支**：只有打包后的可执行文件（PyInstaller/Nuitka）→ 先解包 exe 拿到 `game/` 再回到本流程。

### Step 2 解包 `.rpa`

**目的**：拿到 `images/`、`audio/`、`scripts/*.rpyc`。
**命令**：`python3 -m unrpa -o out game/archive.rpa`，或 `python3 rpatool.py -x game/archive.rpa -o out`。
**前提**：Python 3 环境；归档是标准 2.0/3.0/3.2。
**失败分支**：unrpa 报 `Unknown archive version` → 手工读头（模板 1）确认偏移与 key；若索引都解不开，考虑整档加密，转 Step 2b。

### Step 2b 手工解析头部与索引（自定义变体）

**目的**：在工具不认的变体上，自己拿到文件清单与偏移。
**命令**：用模板 1 打印 `offset/key` 与索引前几条，再 `xxd` 校验解出的字节。
**前提**：头部仍是「一行 ASCII + 十六进制字段」。
**失败分支**：连头部都被加密 → 在二进制里搜 `78 9c`（zlib 头）或 `\x80\x04`（pickle 协议 4）暴力定位索引。

### Step 3 反编译 `.rpyc`

**目的**：把 AST 还原成可读 `.rpy`，理解剧情与校验逻辑。
**命令**：`python3 unrpyc.py game/`；单文件 `python3 unrpyc.py game/script.rpyc -o out/`。
**前提**：`.rpyc` 为 `RENPY RPC2` 或裸 zlib+pickle。
**失败分支**：报 `KeyError`/`AttributeError` → 换 unrpyc 分支或降级为「只打印 AST」（模板 2）。

### Step 4 定位 flag 逻辑

**目的**：找到真正的判断点：可能是菜单选项、输入框比对、或图片里的字符串。
**命令**：`grep -rn -i 'flag\|secret\|password\|input' out/`；`grep -a -o 'flag{[^}]*}' -r out/`。
**前提**：已完成解包/反编译。
**失败分支**：脚本里只有「读取外部文件」→ 回到资源目录找被读的文件名；只有哈希比对 → 转去逆向哈希前的拼接逻辑。

### Step 5 复原与验证

**目的**：把提取到的资源/脚本变成最终答案，并确认不是诱饵。
**命令**：`file out/images/*`；`exiftool out/images/xxx.webp`；`zsteg`/`steghide` 过一遍可疑图片。
**前提**：已定位候选文件。
**失败分支**：图片无隐写 → 检查音频频谱、`.rpy` 里的字符串拼接、`saves/` 目录里的存档（有时存档含已解锁变量）。

## 常见变体与绕过

- 变体 1：`.rpa` 魔数被改（`RPA-3.0` → `RPX-3.0`），unrpa 直接拒收；手工把魔数改回或改脚本里的判断。
- 变体 2：XOR key 被替换成自定义常量（头部第二字段不再是随机值），解密出来是乱码，需要用 `start` 前缀反推 key。
- 变体 3：索引单独再 XOR/再压缩一层，`pickle.loads` 报错，需先试 `zlib` → `lzma` → 原样。
- 变体 4：`.rpyc` 被整体加密（开局不是 `RENPY RPC2` 也不是 zlib），需要在 `renpy/loader.py` 的 `load` 里找解密函数。
- 变体 5：脚本逻辑被移进 `python` 块里的 `exec`，反编译只看到一坨 base64，需要手动 `b64decode` 再 `marshal`/`pickle`。
- 变体 6：flag 不在文件里，而是运行时由多段字符串 + 图片像素拼出，需要读 `.rpy` 的拼接顺序。
- 变体 7：游戏被 PyInstaller 打包成单 exe，`game/` 在 `_MEIxxxx` 临时目录里，运行后从 `/tmp` 抓。
- 变体 8：Android 版 `.apk`，`assets/` 下有 `game/`，解包后流程完全相同。
- 变体 9：`.rpa` 分卷（`archive.rpa.001`），需要先合并再解包。
- 变体 10：`.rpyc` 里混入自定义 AST 节点导致 unrpyc 崩，改用 `renpy.ast` 反序列化后手工遍历（仅推测：需与具体版本对齐）。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
| --- | --- | --- |
| unrpa | 2.3.0 | 解包 RPA-2.0/3.0/3.2 |
| rpatool | 0.7 | 备份解包器，支持 `-l` 列表 |
| unrpyc | git（CensoredUsername 分支） | `.rpyc` → `.rpy` |
| python3 | 3.10+ | 手工解析、AST 打印 |
| file / xxd | 5.45 / 9.4 | 类型与魔数判定 |
| exiftool | 12.76 | 图片元数据 |
| binwalk | 2.3.4 | 可疑二进制分段 |

### 模板 1：读 RPA 头与索引（不依赖 unrpa）

```bash
python3 - <<'PY'
import sys, zlib, pickle
p = sys.argv[1] if len(sys.argv) > 1 else "game/archive.rpa"
with open(p, "rb") as f:
    head = f.readline()
    print("head:", head[:48])
    parts = head.split()
    assert parts[0] in (b"RPA-3.0", b"RPA-3.2"), parts[0]
    off = int(parts[1], 16)
    key = int(parts[2], 16)
    print("index_off =", hex(off), " key =", hex(key))
    f.seek(off)
    raw = f.read()
idx = pickle.loads(zlib.decompress(raw))
print("entries:", len(idx))
for name, infos in list(idx.items())[:8]:
    o, dlen, start = infos[0]
    print(f"  {name:50s} off={o:#x} len={dlen} start={start[:8].hex()}")
PY
```

### 模板 2：打印 `.rpyc` 的槽结构与 AST 片段

```bash
python3 - <<'PY'
import sys, zlib, pickle
p = sys.argv[1] if len(sys.argv) > 1 else "game/script.rpyc"
data = open(p, "rb").read()
print("magic:", data[:10])
if data[:10] == b"RENPY RPC2":
    pos = 10
    while pos + 12 <= len(data):
        slot, start, length = (int.from_bytes(data[pos+i:pos+i+4], "little") for i in (0, 4, 8))
        print(f"slot={slot} start={start} len={length}")
        if slot == 0:
            break
        chunk = data[start:start+length]
        try:
            obj = pickle.loads(zlib.decompress(chunk), encoding="bytes")
            print("  top:", type(obj).__name__, str(obj)[:300])
        except Exception as e:
            print("  unpack failed:", e.__class__.__name__, e)
        pos += 12
PY
```

## 易错点与验证

| 易错点 | 症状 | 验证方法 |
| --- | --- | --- |
| 把 `RPA-3.2` 当 `3.0` 解析 | 偏移字段错位，索引读出一堆乱码 | `head -c 40 \| xxd` 数清十六进制字段个数 |
| 混淆 XOR 时用 `i` 而非 `offset+i` | 解出文件头几个字节对、后面全乱 | `file` 判型 + `xxd \| head` 看魔数是否在前 16 字节 |
| 忘了 key 是「头部 4 字节 + start 前缀」 | 解出后所有文件都差一点点 | 换 unrpa 源码里的拼接顺序重试 |
| 用 Python 2 版 unrpa 跑 Python 3 | `SyntaxError` 或 `print` 报错 | 看脚本 shebang 与 `print()` 写法 |
| 反编译时版本不匹配 | `AttributeError: module 'renpy.ast' has no attribute ...` | 从 `lib/` 里读 `renpy/__init__.py` 的版本号，换对应分支 |
| 认为 `.rpyc` 一定是压缩的 | 直接 `pickle.loads` 整文件失败 | 先看是否 `RENPY RPC2`，再看是否 `78 9c` |
| 只解 `.rpa` 不解 `.rpyc` | 图片拿到了但不知道剧情怎么触发 | 两种都解，`.rpy` 才算逻辑 |
| 忽略存档 | 反复重开游戏，flag 从未触发 | 翻 `~/.renpy/<game>/` 或游戏目录下 `saves/` |

## 进阶方向

- 读 `renpy/loader.py` 的 `load()` 与 `renpy/archives.py`，理解引擎自己的解密钩子——自定义加密变体基本都改在这两处。
- 用 `renpy.ast` 反序列化后做结构化遍历（而不仅是打印），把 `menu` 选项与 `if` 条件导出成决策树。
- 对 `.rpyc` 做字节级 diff：同版本两个脚本对比，能快速看出哪些常量是题面注入的。
- 研究 Ren'Py 的 `config.developer`、`renpy.input`、`store.persistent` 在存档里的体现，从存档反推已解锁状态。
- 把提取流程脚本化（识别 → 解包 → 反编译 → 关键字），方便批量处理多关卡题目。
- Android/iOS 版：`assets/`、`Payload/*.app/game/` 的路径差异，以及签名校验绕过。

## 参考来源

1. Ren'Py 官方文档 — https://www.renpy.org/doc/html/（访问于 2026-12-05）
2. Ren'Py 归档格式说明（archives） — https://www.renpy.org/doc/html/packaging.html（访问于 2026-12-05）
3. unrpa 项目 — https://github.com/Lattyware/unrpa（访问于 2026-12-05）
4. rpatool 项目 — https://github.com/Shizmob/rpatool（访问于 2026-12-05）
5. unrpyc（CensoredUsername） — https://github.com/CensoredUsername/unrpyc（访问于 2026-12-05）
6. Python pickle 协议文档 — https://docs.python.org/3/library/pickle.html（访问于 2026-12-05）
7. zlib 格式说明（RFC 1950） — https://www.rfc-editor.org/rfc/rfc1950.html（访问于 2026-12-05）
8. Ren'Py 源码仓库（archives.py / loader.py） — https://github.com/renpy/renpy（访问于 2026-12-05）
