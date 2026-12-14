---
title: "CTF Misc - APK Signing Block 隐蔽数据"
categories: ["misc"]
topics: ["APK Signing Block", "APK Signature Scheme v2/v3", "ID-value 对", "zipalign", "apksigner", "隐性载荷"]
signals: ["最后一个 zip 条目结束处与 Central Directory 起点之间多出 N 字节空隙", "EOCD 的 cdOffset 字段与按条目推算的 CD 起点不一致", "apksigner verify 通过但 APK 比同源构建产物固定大出若干 KB", "Signing Block 内出现非 0x7109871a 或 0xf05368c0 的 ID", "zipalign -c 4 报 Verification FAILED 而 apksigner 仍通过", "块内前 8 字节 size 与尾 8 字节 size 不相等", "apkanalyzer files list 与 unzip -l 的清单一致但三者的 offset 对不上", "重签名一次后块内容消失，说明它是签名后被追加进去的"]
load_when: "题目给出体积异常但校验通过的 APK、要求在 APK 内藏/取一段不在 zip 条目里的数据，或需要判断某段载荷是签名块、zip 注释还是 v1 条目时加载。"
---

# CTF Misc - APK Signing Block 隐蔽数据

> **适用版本**：Android 7.0–16（API 24–36）；`apksigner` 24.0.3–36.x（build-tools）；v2 自 Android 7.0 起为强制校验，v3 自 Android 9 起，v3.1 自 Android 13 起。
> **最后更新**：2026-12-14
> **覆盖**：Signing Block 的容器布局与 ID-value 单元、v2/v3 摘要的覆盖范围、追加数据后需要修正的三处字段、重签名/重对齐对块的保留语义。
> **参考**：Android 官方 APK 签名方案文档（v2/v3/v4）、`apksig` 参考实现、`apksigner`/`zipalign` 工具文档。
> **边界**：`knowledge/reverse-apk-signing.md` 讲签名校验链、证书链与摘要验证的逆向分析；本文只讲“块内自定义 ID-value 怎么放、偏移怎么修、为什么校验不报错”，不重复证书解析。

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

先记住一件事：**Signing Block 不是 zip 条目**，`unzip -l` 永远看不到它，所以“清单干净”与“没有载荷”不能划等号。可观察信号：

- 最后一个 zip 条目的数据结束位置，与 Central Directory 起点之间有一段**无法解释的空隙**；这段空隙由 `uint64 size + pairs + uint64 size + "APK Sig Block 42"` 占据。
- EOCD（签名 `0x06054b50`，位于文件尾部 22 字节 + 注释处）的 `cdOffset` 字段指向的位置，减去末尾 16 字节 magic 与 8 字节 size，得到的块起点与“条目结束处”不吻合。
- `apksigner verify --print-certs -v app.apk` 全部 `true`，但 APK 体积比同源码、同构建配置的产物固定大出若干 KB（且这个差值不随压缩等级变化）。
- 块内出现了不在已知集合里的 ID：已知值包括 v2 `0x7109871a`、v3 `0xf05368c0`、v3.1 `0x1b93ad61`、source stamp `0x6dff800d`、verity padding `0x42726577`。
- `zipalign -c -v 4 app.apk` 报 `Verification FAILED`，而 `apksigner verify` 通过：说明条目被移动过、v2 摘要却仍自洽——这是“签名后动过偏移”的典型组合。
- `aapt2 dump badging` 一切正常、`apkanalyzer files list` 也正常，但 `zipinfo -v` 里 Central Directory 的偏移与 EOCD 记录不一致。
- 块内前 8 字节的 size 与末尾 8 字节的 size **不相等**，或 `size + 8` 不等于“CD 起点 − 块起点”——手工追加时最容易漏改这两处之一。
- 重签名一次后载荷消失：`apksigner` 以新块整体替换旧块，只有签名前就在的内容才“属于签名结果”。

## 核心知识点

### 容器布局：从 EOCD 反推 Signing Block

zip 的尾部结构是：条目数据 → **Signing Block** → Central Directory → EOCD（+ 注释）。Signing Block 自身是：

```
[uint64 size][pairs...][uint64 size][16 字节 magic "APK Sig Block 42"]
```

- 末尾 magic 固定 16 字节，紧贴在 CD 起点之前，所以 `magic_offset = cdOffset - 16`。
- 末尾 size 在 `cdOffset - 24`，值等于“从块起点到块末尾（不含起始 8 字节）”的长度，即 `总长 = size + 8`。
- 起始 size 在 `cdOffset - 24 - size`，值与末尾 size **相同**（两处冗余，便于从两端校验）。
- 因此解析顺序是：先找 EOCD → 读 `cdOffset` → 读 `cdOffset-16` 的 magic 确认块存在 → 用末尾 size 推出起点 → 逐对遍历。

任何“块起点算错”的后果都不是报错，而是把条目数据当成 pair 长度解析，得到荒谬的 ID 与长度——所以解析器必须做边界检查。

### 块内结构：uint64 长度 + uint32 ID + value 的重复单元

每个 pair 是：

- `uint64 length`：**包含** 4 字节 ID 与 value，即 `length = 4 + len(value)`。
- `uint32 id`：小端。
- `value`：`length - 4` 字节，内容格式由 ID 决定，未知 ID 的 value 对校验器完全不透明。

已知 ID（2023–2026 仍在用）：

| ID | 含义 | 备注 |
|---|---|---|
| `0x7109871a` | v2 签名块 | 含签名者、摘要、证书 |
| `0xf05368c0` | v3 签名块 | 增加 minSdk/maxSdk 与轮换证明 |
| `0x1b93ad61` | v3.1 块 | Android 13 起，带 rotation-targets-sdk |
| `0x6dff800d` | source stamp | Play 分发的来源戳 |
| `0x42726577` | verity padding | 让块长度满足 4096 对齐的填充 |

块内 pair 没有“数量”字段，只有长度，所以**在末尾追加一个 pair 是合法的**——这是隐蔽数据的结构基础。

### 摘要覆盖范围：为什么加数据不影响 verify

v2 的签名摘要（以及 v3 的同类摘要）覆盖三样东西：

1. 每个 zip 条目的**未压缩内容**（按 1 MB 分块做 chunk digest）；
2. Central Directory 的**原始字节**；
3. EOCD，但其中 `cdOffset` 字段被替换成 **Signing Block 的起始偏移**。

关键在第三点：摘要里记录的是“块起点”，而**不包含块自身的长度或内容**。于是：

- 在块**末尾**追加 pair → 块起点不变 → 摘要输入不变 → `apksigner verify` 仍然通过。
- 条目数据一个字节都没动 → 4096 对齐（`zipalign` 关注的对象）也不受影响。
- 唯一必须改的是：块的两个 size 字段（各 +N）、EOCD 的 `cdOffset`（+N），否则 zip 结构自相矛盾。

这就是“APK 体积变大、清单不变、校验全过”的完整机制。反过来，任何**移动条目**的操作（重压缩、重对齐、删条目）都会让第 1 项变化，摘要必然失效。

### 偏移与对齐：插入 N 字节后要改哪些字段

| 字段 | 位置 | 改法 |
|---|---|---|
| 块的末尾 size | `cdOffset - 24` | `+N` |
| 块的起始 size | `cdOffset - 24 - size`（改前的值） | `+N` |
| EOCD 的 `cdOffset` | EOCD 起点 + 16 | `+N` |
| 条目本地头 / CD 条目 | 不动 | 条目未移动，`zipalign` 仍成立 |
| EOCD 的 `cdSize` | 不变 | CD 自身长度没变 |

顺序很重要：先读旧值算出新块起点与新 CD 起点，再一次性写回三处；分步写会把“旧 size 配新 offset”写进文件，得到一个结构性损坏的 APK（`unzip` 报 `End-of-central-directory signature not found` 或 `bad zipfile offset`）。

### 保留语义：谁会在重签名时丢掉你的块

- `apksigner sign` **整体重建** Signing Block：旧块里它不认识的 ID 会被丢弃，source stamp 与 padding 会按需重建。因此“签名后追加”的内容在下一次签名时消失。
- `zipalign` 必须在签名**之前**跑：它移动条目以满足对齐，v2 摘要立刻失效；对已签名 APK 跑 `zipalign -f` 会得到一个 `apksigner verify` 失败的产物。
- Android 安装器只校验已知 ID 对应的块，未知 ID 直接跳过；因此追加的 pair **不影响安装**，这也是它能长期存活的原因。
- v4 签名是独立的 `.idsig` 边车文件（配合增量安装），不在 APK 的块里；把数据放 `idsig` 只对 `adb install --incremental` 有意义。
- Play 的 App Signing 会重写签名块，任何“随 APK 分发”的自定义数据在重新签名后都会丢——这决定了它在真实分发链上的寿命。

### 时效性：当前版本窗口与失效分层

| 能力 | 状态 | 版本/年份锚点 |
|---|---|---|
| Signing Block 布局与未知 ID 被跳过 | 仍然成立 | Android 7.0–16（API 24–36，2023–2026 窗口）一致 |
| 末尾追加 pair 不破坏 v2/v3 摘要 | 仍然成立 | 摘要只覆盖“块起点”，前提是块起点与条目不动 |
| 手工改块后仍能安装 | 条件可用 | 三处字段必须同时自洽；Android 11+ 的安装器对结构错误报错更严格 |
| 重签名后自定义块保留 | 已失效 | `apksigner` 重建块；只有 source stamp/padding 等已知 ID 会被重建 |
| v3.1 块（`0x1b93ad61`）出现 | 窗口收窄 | Android 13（API 33）起引入，新增字段让“伪造块”更易被结构校验发现 |
| v4/`.idsig` 承载数据 | 条件可用 | 仅 `--incremental` 安装路径使用；普通安装忽略 |
| 用 EOCD 注释藏数据 | 已失效（易丢） | 部分工具与商店重打包会清空注释；`apksigner` 也会重写 |
| v1（JAR）签名下的 `META-INF/` 附加条目 | 仅历史题 | v1 摘要覆盖清单内条目，多一个条目就破坏签名；Android 7+ 优先 v2 |

### 检测面：体积、偏移与“块长度异常”

- **体积基线**：同源码、同 `minifyEnabled`/`shrinkResources` 配置下，`classes.dex` 与资源体积可比；APK 总量差值若恰好是“载荷大小 + 一个 pair 头（12 字节）”，基本可锁定。
- **偏移三角**：`zipinfo -v` 的 CD 偏移、EOCD 的 `cdOffset`、块的两个 size，四者必须满足 `cdOffset = blockStart + size + 8`。
- **块内枚举**：任何不在已知 ID 表里的条目都值得展开；value 若是高熵或恰好是压缩流/加密块，可直接取出。
- **对齐**：`zipalign -c -v 4` 通过不代表没被动过（追加 pair 不影响对齐），所以这条只能证伪“移动过条目”，不能证明“块干净”。
- **重签名对照**：重新签一次再看块，消失的部分就是“签名后追加”的；这是最干净的归因实验。

## 攻击链与解题流程

### Step 1：定位 EOCD、Central Directory 与块是否存在（只读）

**目的**：先确认“有没有块”，再谈块里有什么；很多题目其实是 zip 注释或 `META-INF` 条目，不是 Signing Block。

**命令**：

```bash
unzip -l app.apk | tail -n 3
zipinfo -v app.apk | grep -nE 'central directory|offset of local header' | head
python3 - <<'PY'
import struct
d = open("app.apk", "rb").read()
i = d.rfind(b"PK\x05\x06")
cd_off, cd_size = struct.unpack_from("<II", d, i + 16)[0], struct.unpack_from("<I", d, i + 12)[0]
print("eocd@", hex(i), "cd_off", hex(cd_off), "cd_size", hex(cd_size), "file", len(d))
magic = d[cd_off - 16:cd_off]
print("magic:", magic)
if magic == b"APK Sig Block 42":
    size = struct.unpack_from("<Q", d, cd_off - 24)[0]
    print("block size", size, "start", hex(cd_off - 8 - size))
PY
```

**失败分支**：`magic:` 打出别的内容说明没有 Signing Block（可能只有 v1 签名，或是 zip 注释），转去看 EOCD 注释与 `META-INF/`；`struct.error: unpack requires a buffer of 4 bytes` 说明 `rfind` 没找到 EOCD（文件被截断或注释里也含 `PK\x05\x06`），改成从尾部向前搜索并校验 `commentLen` 与文件末尾距离一致。

### Step 2：遍历 ID-value 对，建立基线

**目的**：把“已知块”和“未知块”分开，未知块才是载荷候选。

**命令**：

```bash
python3 - <<'PY'
import struct
d = open("app.apk", "rb").read()
KNOWN = {0x7109871a: "v2", 0xf05368c0: "v3", 0x1b93ad61: "v3.1",
         0x6dff800d: "source-stamp", 0x42726577: "verity-padding"}
i = d.rfind(b"PK\x05\x06")
cd = struct.unpack_from("<I", d, i + 16)[0]
size = struct.unpack_from("<Q", d, cd - 24)[0]
p, end = cd - 8 - size, cd - 24
while p < end:
    ln = struct.unpack_from("<Q", d, p)[0]
    pid = struct.unpack_from("<I", d, p + 8)[0]
    val = d[p + 12:p + 8 + ln]
    print(f"id=0x{pid:08x} len={ln} value={len(val)} {'[' + KNOWN.get(pid, 'UNKNOWN') + ']'}")
    p += 8 + ln
PY
```

**失败分支**：`ln` 大到离谱或 `p` 越过 `end`，说明块起点算错（多减/少减 8 字节），回到 Step 1 用末尾 size 反推；打出 `id=0x00000000 len=0` 说明把条目数据当成了块（magic 位置误判）；遍历正常但只有 `v2`/`v3`/`padding`，说明载荷不在块里，转去看 zip 注释、`META-INF/` 或条目末尾的 slack 空间。

### Step 3：构造自定义 pair 并追加（三处字段一起改）

**目的**：在不移动任何条目的前提下把数据放进块，保证摘要与对齐同时成立。

**命令**：

```bash
python3 - <<'PY'
import struct
p = "app.apk"
d = bytearray(open(p, "rb").read())
i = d.rfind(b"PK\x05\x06")
cd = struct.unpack_from("<I", d, i + 16)[0]
size = struct.unpack_from("<Q", d, cd - 24)[0]
start = cd - 8 - size
payload = b"CTF" + b"\x00" * 13          # 演示用占位，实际按题目要求
new = struct.pack("<Q", 4 + len(payload)) + struct.pack("<I", 0x43544600) + payload
# 新块 = 起始 size | 旧 pairs | 新 pair | 新 size | magic
out = bytearray()
out += struct.pack("<Q", size + len(new))
out += d[start + 8:cd - 24]
out += new
out += struct.pack("<Q", size + len(new))
out += b"APK Sig Block 42"
shift = len(new)
d[start:cd] = out
# 同步 EOCD 的 cdOffset
i = d.rfind(b"PK\x05\x06")
struct.pack_into("<I", d, i + 16, cd + shift)
open("app-patched.apk", "wb").write(d)
print("added", shift, "bytes")
PY
apksigner verify -v --print-certs app-patched.apk | head -n 12
```

**失败分支**：`DOES NOT VERIFY` / `ERROR: Failed to verify APK` 说明摘要输入变了——检查是否动了条目、是否把新 pair 插到了块**中间**（块起点因此改变）；`unzip: End-of-central-directory signature not found` 是 EOCD 的 `cdOffset` 没改或改错；`INSTALL_PARSE_FAILED_NO_CERTIFICATES` 是两个 size 字段不一致，安装器找不到完整块。

### Step 4：验证并交叉检查

**目的**：用三个互相独立的工具确认“结构对、摘要对、对齐对”。

**命令**：

```bash
apksigner verify -v --print-certs app-patched.apk
unzip -t app-patched.apk | tail -n 3
zipalign -c -v 4 app-patched.apk | tail -n 5
zipinfo -v app-patched.apk | grep -nE 'central directory entry|offset' | head -n 6
```

**失败分支**：`zipalign` 报 `Verification FAILED` 说明条目被移动（多半用了“重压缩/删条目”的实现），回到 Step 3 保证“只动块”；`unzip -t` 报 `bad CRC` 说明改到了条目数据区，边界算错；`apksigner` 只报 `WARNING: ... META-INF` 属正常（v1 残留），不算失败。

### Step 5：设备侧安装与残留清点

**目的**：证明“改过的 APK 仍可安装”，并列出会被取证对上的痕迹。

**命令**：

```bash
adb install -r app-patched.apk
adb shell pm path com.example.app
apkanalyzer files list app-patched.apk | head -n 5
ls -l app.apk app-patched.apk
apksigner verify --print-certs app-patched.apk | grep -E 'SHA-256|Signer'
```

**失败分支**：`INSTALL_FAILED_INVALID_APK: Failed to collect certificates from ...` 说明块结构损坏（size/偏移不自洽）；`INSTALL_FAILED_VERIFICATION_FAILURE` 是设备端校验（Play Protect/企业策略）拒绝，`adb shell settings put global verifier_verify_adb_installs 0` 可临时关闭以区分“结构问题”与“策略问题”；`INSTALL_PARSE_FAILED_NO_CERTIFICATES` 是 v2 块缺失或被截断。

## 常见变体与绕过

### 变体 1：末尾追加自定义 pair

最稳的一条：块起点不变、条目不动、只改三处字段。检测差异：块内出现未知 ID，体积固定增长，`apksigner` 仍通过。

### 变体 2：复用 `0x42726577`（verity padding）ID

把载荷伪装成对齐填充，长度仍满足 4096 对齐规则。检测差异：padding 的 value 正常应为全零，出现高熵或非零内容即可疑；长度超出对齐所需也是信号。

### 变体 3：塞进 source stamp 块

`0x6dff800d` 的 value 有内部结构（证书、时间戳、签名），不能随便改。检测差异：内部签名字段自校验失败，`apksigner` 可能直接丢弃整块。

### 变体 4：放进未引用的 zip 条目

新增一个不被代码引用的条目（如 `assets/` 下的随机名），属于正常 zip 结构。检测差异：`unzip -l` 直接可见，条目名/大小/压缩率异常；与 Signing Block 的区别是“清单里看得见”。

### 变体 5：EOCD 注释尾部

在 zip 注释里放数据，结构合法且 `unzip` 不报错。检测差异：注释长度字段异常；重签名与商店重打包会清空，寿命最短。

### 变体 6：`META-INF/` 附加条目（v1 语境）

v1 签名要求清单覆盖所有条目，多一个就破坏摘要。检测差异：`jarsigner -verify` 报 `SecurityException` 或“条目未签名”，而 v2 校验可能仍通过（Android 7+ 优先 v2）。

### 变体 7：`.idsig` 边车承载

v4 签名把 Merkle 树与签名放在独立 `.idsig` 文件，APK 本体不变。检测差异：同目录多出 `<apk>.idsig`，`adb install --incremental` 才用到；普通安装忽略它。

### 变体 8：证书扩展或轮换证明里塞数据

v3 的 proof-of-rotation 结构与证书扩展对长度/编码敏感，能塞的空间小且易被结构校验拒绝。检测差异：解析 `SigningCertificateLineage` 时字段长度异常，`apksigner` 的 v3 校验可能直接失败。

### 变体 9：把数据拆到“块 + 条目 slack”

一部分放块内、一部分放未压缩条目的对齐填充区，单看任一处都不显眼。检测差异：需要同时核对块长度与条目 local header 的 `extra` 字段长度；`zipalign -c` 仍通过是设计使然。

## 工具与脚本模板

| 工具 | 用途 | 关键参数/说明 |
|---|---|---|
| `apksigner` | 签名与校验 | `verify -v --print-certs`；`sign --v2-signing-enabled true` |
| `zipalign` | 对齐与检查 | `-c -v 4` 只检查；`-p` 按 4096 页对齐；必须在签名前 |
| `zipinfo` | 看 CD 与偏移 | `-v` 逐条列 offset/local header |
| `unzip` | 完整性测试 | `-t` 校验 CRC；`-l` 列表 |
| `aapt2` | 读 manifest/badging | `dump badging` |
| `apkanalyzer` | 文件清单与体积 | `files list`、`apk summary` |
| `androguard` | 解析 zip 结构与签名 | Python API，适合写自定义校验 |
| `jarsigner` | v1 签名校验对照 | `-verify -verbose` |
| `adb` | 安装验证 | `install -r`、`--incremental` |
| `xxd` / `od` | 直接看块字节 | 定位 magic 与 size |
| `binwalk` | 扫描内嵌压缩/加密块 | 对 value 内容做快速判型 |
| `python3` + `struct` | 精确读写偏移 | 唯一能“只改三处字段”的方式 |

只读解析脚本（列出块内所有 ID 与长度，不做任何写入）：

```python
#!/usr/bin/env python3
"""只读：解析 APK Signing Block，打印每个 ID-value 的长度与熵估计。"""
import math
import struct
import sys

KNOWN = {0x7109871a: "v2", 0xf05368c0: "v3", 0x1b93ad61: "v3.1",
         0x6dff800d: "source-stamp", 0x42726577: "verity-padding"}

def entropy(b):
    if not b:
        return 0.0
    freq = [0] * 256
    for x in b:
        freq[x] += 1
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in freq if c)

def main(path):
    d = open(path, "rb").read()
    i = d.rfind(b"PK\x05\x06")
    if i < 0:
        print("no EOCD"); return
    cd = struct.unpack_from("<I", d, i + 16)[0]
    if d[cd - 16:cd] != b"APK Sig Block 42":
        print("no signing block at", hex(cd)); return
    size = struct.unpack_from("<Q", d, cd - 24)[0]
    p, end = cd - 8 - size, cd - 24
    print(f"block start=0x{p:x} size={size} apk={len(d)}")
    while p + 12 <= end:
        ln = struct.unpack_from("<Q", d, p)[0]
        pid = struct.unpack_from("<I", d, p + 8)[0]
        val = d[p + 12:p + 8 + ln]
        tag = KNOWN.get(pid, "UNKNOWN")
        print(f"  id=0x{pid:08x} len={ln:<8} value={len(val):<8} H={entropy(val):.2f} [{tag}]")
        if ln < 4 or p + 8 + ln > end:
            print("  !! pair length out of range"); break
        p += 8 + ln

if __name__ == "__main__":
    main(sys.argv[1])
```

脚本对 `UNKNOWN` 且 `H` 接近 8.0 的 value 会自然高亮——那是最像加密载荷的一类。

## 易错点与验证

| 现象 | 原因 | 验证方式 |
|---|---|---|
| `apksigner` 报 `DOES NOT VERIFY` | 摘要输入变了（条目被移动/重压） | 对比改前改后的条目 CRC 与 local header offset |
| `unzip: End-of-central-directory signature not found` | EOCD 的 `cdOffset` 未同步 +N | 用 Step 1 脚本重读 EOCD 与 magic 位置 |
| 安装报 `INSTALL_PARSE_FAILED_NO_CERTIFICATES` | 块的两个 size 不一致，或 magic 位置错 | 打印 `cdOffset-24` 与 `cdOffset-24-size` 两处 size 比对 |
| `zipalign -c 4` 失败 | 动了条目而非只动块 | 对比 `zipinfo -v` 的 offset 表 |
| 载荷在重签名后消失 | `apksigner` 整体重建块 | 重签一次再解析，消失即证明是“签名后追加” |
| 解出的 value 是乱码 | value 本身是压缩/加密后的分片 | `binwalk`、`file`、熵估计三连 |
| `apkanalyzer files list` 看不到 | 它只列 zip 条目，本来就不含块 | 以 `unzip -l` + 块解析两条线为准 |
| 设备能装但 Play Protect 弹窗 | 校验策略而非结构问题 | `adb install` 与 `settings put global verifier_verify_adb_installs 0` 对照 |

## 进阶方向

- 读 `apksig` 参考实现里 `ApkSigningBlockUtils.findSignature` 与 `writeSigningBlock`，把“块起点偏移”在摘要计算中的角色对照到代码行。
- 研究 v3.1 块（`0x1b93ad61`）新增字段的语义，评估“伪造一个结构合法但内容自定义的块”会被哪一步拒绝。
- 拆 `.idsig`：Merkle 树的分块大小、根哈希与签名结构，判断数据放边车与放块内的寿命差异。
- 量化检测：写一个只读扫描器，对一批 APK 统计“块体积 / APK 体积”的分布，找出离群点作为启发式阈值。
- 对比 zip 层的其它隐蔽区：条目 `extra` 字段、local header 与数据之间的 padding、CD 条目注释；给出四类容器的可藏字节数与存活条件。
- 在 4096 页对齐（`zipalign -p`）与 v2 摘要的组合下复现同一手法，确认对齐检查与摘要检查的判定对象完全不同。

## 参考来源

- [Android: APK signing（签名方案总览）](https://source.android.com/docs/security/features/apksigning)（访问于 2026-12-14）
- [Android: APK Signature Scheme v2](https://source.android.com/docs/security/features/apksigning/v2)（访问于 2026-12-14）
- [Android: APK Signature Scheme v3](https://source.android.com/docs/security/features/apksigning/v3)（访问于 2026-12-14）
- [Android: APK Signature Scheme v4](https://source.android.com/docs/security/features/apksigning/v4)（访问于 2026-12-14）
- [apksigner 工具文档](https://developer.android.com/tools/apksigner)（访问于 2026-12-14）
- [zipalign 工具文档](https://developer.android.com/studio/command-line/zipalign)（访问于 2026-12-14）
- [AOSP: apksig 参考实现](https://android.googlesource.com/platform/tools/apksig/)（访问于 2026-12-14）
- [androguard 上游仓库](https://github.com/androguard/androguard)（访问于 2026-12-14）
