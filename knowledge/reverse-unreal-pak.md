---
title: "CTF Reverse - 虚幻引擎资源逆向：Pak、UAsset 与蓝图"
categories: ["reverse"]
topics:
  - "Pak 索引与加密/AES"
  - "UAsset 的名字表与导出表"
  - "蓝图字节码与 Kismet"
  - "IoStore 与 UE5 变化"
signals:
  - "附件是 .pak/.utoc/.ucas 或整个 Content 目录"
  - "文件尾部有 0x5A6F12E1 魔数"
  - "UAsset 头是 0xC1832A9E 或类似 tag"
  - "题面提到蓝图、关卡逻辑、游戏资源"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - 虚幻引擎资源逆向：Pak、UAsset 与蓝图

> **适用版本**：Unreal Engine 4.27 – 5.6（`FPakInfo` 版本常量 v8–v11、UE5 IoStore 路径均已覆盖；逐版本字段差异需实测）
> **最后更新**：2026-12-10
> **覆盖**：容器解包、资产解析、蓝图反编译、CTF 常见简化
> **参考**：Unreal 官方 API 文档与 Zen Loader 说明、FModel、UAssetAPI/UAssetGUI、repak、UnrealPak 命令行

**与既有文章的分工**：通用游戏引擎识别与 Unity/Godot/Cocos 的解包路线见 `reverse-game-engines.md`；本文只展开虚幻引擎一家的资源栈——从 pak/IoStore 容器到 uasset 名字表、导出表，再到蓝图 Kismet 字节码；Valve 的 VPK 属于另一套格式，不在本文范围。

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

**信号一：目录里躺着一坨 `.pak`**

`Content/Paks/` 下出现 `pakchunk0-Windows.pak` 这类分片或单个巨型 `.pak`，`file` 只报 "data"，`xxd` 看开头没有任何容器头——这本身就是特征：pak 没有前端头，全部元数据压在文件尾部。若同目录还躺着 `*.utoc` + `*.ucas`，说明是 UE5 IoStore 打包，先按知识点 6 走，别急着按 pak 解。

**信号二：文件尾部有 `0x5A6F12E1`**

`tail -c 96 game.pak | xxd` 能看到 `E1 12 6F 5A`，紧跟 `version`、`indexOffset`、`indexSize`。这是 `FPakInfo` 的固定起手式；只要这 4 字节在，哪怕索引被 AES 加密，也能先量出索引区的精确位置与长度，再决定要不要找 key。

**信号三：`uasset` 头是 `C1 83 2A 9E`**

hexdump 前 8 字节是 `C1 83 2A 9E`，按小端读出的数值是 `0x9E2A83C1`（`PACKAGE_FILE_TAG`），后跟 `LegacyFileVersion`（常见 -4 / -7 / -8）。能顺着读到 `NameCount`、`NameOffset` 就说明包头是明文，纯 Python 就能把名字表捞出来，不必上 IDA 陪跑。

**信号四：题面或目录出现蓝图痕迹**

资产名带 `BP_` 前缀、字符串里出现 `BlueprintGeneratedClass`、`/Game/Blueprints/`，或题面直接写"关卡逻辑""蓝图"。这说明校验写在 Kismet 字节码里，产物是 `UFunction::Script` 的一段 `uint8` 数组，找 x86 指令会一无所获。

**信号五：只给了一个裸 `.uasset` 或一份 `Crypto.json`**

CTF 常把单个资产直接丢出来，或顺手把打包用的 `Crypto.json` 塞进附件。前者可以跳过解包、直奔 `FPackageFileSummary`；后者直接拿到 32 字节 AES-256 key（`EncryptionKey` 字段的 hex），省掉在 exe 里翻常量的功夫。

Triage 决策（按序命中即停）：

1. 有 `.utoc` / `.ucas` → 走 IoStore（知识点 6），先用 FModel 打开，再考虑手写 chunk 表。
2. 只有 `.pak` → 读尾部 `FPakInfo`，按 `bEncryptedIndex` 决定是否需要先找 key（知识点 1、2）。
3. 拿到明文 `.uasset` → 解析 summary 与名字表，在导出表里筛 `Function` / `BlueprintGeneratedClass`（知识点 3、4）。
4. 确认逻辑在蓝图 → 提 `Script` 字节数组，按 `EX_*` 反汇编，定位 `EX_StringConst` 拼接点（知识点 5）。
5. 以上都不成立 → 回到引擎识别层，本文不适用。

## 核心知识点

### 1. Pak 尾部结构与索引

pak 没有文件头，`FPakInfo` 写在文件最末尾，顺序为 `Magic`（uint32，0x5A6F12E1）、`Version`（int32）、`IndexOffset`（int64）、`IndexSize`（int64）、`IndexHash`（20 字节 SHA1），之后按版本追加 `EncryptionKeyGuid`（16 字节，v7+）、frozen 标志（v9+）、`bEncryptedIndex`（uint8，v4+）。因为结构长度随版本变化，不能用 `filesize - sizeof(FPakInfo)` 定位，必须从尾部向前搜魔数。索引本体是 `FString MountPoint` + `int32 NumEntries`，再逐条 `FString Path` + `FPakEntry`（偏移、大小、未压缩大小、压缩方法、哈希、压缩块表）。
```python
import struct
def read_pak_index(path):
    data = open(path, "rb").read()
    tail = data[-512:]
    pos = tail.rfind(b"\xE1\x12\x6F\x5A")        # FPakInfo.Magic = 0x5A6F12E1
    ver, = struct.unpack_from("<i", tail, pos + 4)
    off, size = struct.unpack_from("<qq", tail, pos + 8)
    idx = data[off:off + size]
    n, = struct.unpack_from("<i", idx, 0)        # MountPoint: FString
    p = 4 + (n if n >= 0 else -2 * n)            # 负长度 = UTF-16
    count, = struct.unpack_from("<i", idx, p)
    return ver, count, idx[p + 4:]
```
失败分支：`rfind` 返回 -1 说明尾部被截断或根本不是标准 pak；索引区解出来全是随机字节时，先看 `bEncryptedIndex` 再决定是否找 key，别急着怀疑偏移算错。

### 2. 加密与 AES key 来源

加密分两层：`bEncryptedIndex` 表示索引整块被 AES-256-ECB 加密（按 16 字节对齐），条目自身是否加密另由 `FPakEntry::bEncrypted` 标记，两者共用同一把 32 字节 key。key 的三条常见来路：打包生成的 `Crypto.json`（`EncryptionKey` 字段是 64 位 hex）、可执行文件里 `FAES::DecryptData` / `FAES::EncryptData` 附近的常量（也可直接按 32 字节高熵常量扫）、以及启动参数或打包脚本里的 `-AES=`。

工具选择：只要清单就用 `UnrealPak -list`；要批量导出、预览蓝图就用 FModel 或 repak；只有工具不认版本、且索引确实被加密时，才值得自己写解析器。
```python
import re
blob = open("Game.exe", "rb").read()
pat = re.compile(rb"(?i)(?<![0-9a-f])(?:0x)?[0-9a-f]{64}(?![0-9a-f])")
for m in pat.finditer(blob):
    key = m.group(0).decode().lower()
    key = key[2:] if key.startswith("0x") else key
    print(hex(m.start()), key)      # 与 Crypto.json 的 EncryptionKey 对照
```
失败分支：hex 搜不到说明 key 是原始二进制或被二次加密，改看 `Crypto.json`、启动 bat/sh、以及 `DecryptData` 的交叉引用；盲目扫 32 字节高熵窗口误报率极高，只适合当最后手段。

### 3. UAsset 头与名字表

`FPackageFileSummary` 以 `Tag = 0x9E2A83C1` 开头，第二个 int32 是 `LegacyFileVersion`：-4 最老、-7 是 UE4 晚期、-8 起多一个 `UE5Version` 字段。其后字段随版本增删（`TotalHeaderSize`、`FolderName`、`PackageFlags`、`NameCount`/`NameOffset`、`ExportCount`/`ExportOffset`、`ImportCount`/`ImportOffset` 等），写解析器必须按 `LegacyFileVersion` 分支，不能照抄某一份博客的结构体。名字表在 `NameOffset` 处，是 `NameCount` 个 `FString`，第 0 项通常是 `None`；蓝图里的类名、属性名、函数名全靠它查。
```python
import struct
def fstring(d, p):
    n, = struct.unpack_from("<i", d, p); p += 4
    raw = d[p:p + (n if n > 0 else -2 * n)]
    dec = "utf-16-le" if n < 0 else "latin-1"
    return raw.decode(dec).rstrip("\0"), p + len(raw)
def read_names(d, off, count):
    out = []
    for _ in range(count):
        s, off = fstring(d, off)
        out.append(s)
    return out
```
失败分支：Tag 断言失败先确认拿到的是 `.uasset` 而不是 `.uexp`；名字表读出一堆不可打印字符，多半是把 UE5 资产当 UE4 解析，版本分支漏了一个 int32 就会整体错位。

### 4. 导出表、import 与属性定位

`FObjectExport` 的关键字段是 `ClassIndex`、`SuperIndex`、`OuterIndex`、`ObjectName`（`FName` = 名字索引 + number）、`SerialSize`、`SerialOffset`。`ClassIndex` 是 `FPackageIndex`：大于 0 指向 export 表，小于 0 指向 import 表第 `-ClassIndex-1` 项，等于 0 表示对象自己就是类。据此就能判断资产是 `BlueprintGeneratedClass`、`Texture2D` 还是 `StaticMesh`；`SerialSize` 偏大、`ObjectName` 像函数名的，通常就是蓝图函数，`SerialOffset` 指向它的属性流，`FloatProperty`、`StrProperty` 在流里按 `FPropertyTag`（名字、类型、size、array index）排列，`FloatProperty` 值是 4 字节 IEEE754、`StrProperty` 值是一个 `FString`，按顺序读即可。
```python
def class_name(exp, imports, exports):
    ci = exp["class_index"]              # >0 export, <0 import, 0 self
    if ci < 0:
        return imports[-ci - 1]["name"]  # 蓝图/贴图/网格靠这条判断
    if ci > 0:
        return exports[ci - 1]["name"]
    return "self"

def fname(name_table, idx, number):
    return name_table[idx] if number == 0 else f"{name_table[idx]}_{number - 1}"
```
失败分支：`ClassIndex` 解析出 `Function` 是正常现象（蓝图函数对象），不代表拿错表；`SerialSize` 为 0 时数据不在导出流里，检查是否读到了纯 native/thunk 函数。

### 5. 蓝图与 Kismet 字节码

蓝图编成 `UFunction` 后，逻辑落在 `Script` 这个 `TArray<uint8>` 属性里，即 Kismet 字节码：`EX_Return`（0x04）、`EX_JumpIfNot`（0x07）、`EX_IntConst`（0x1D）、`EX_StringConst`（0x1F）、`EX_EndOfScript`（0x53）等，每条操作码后跟定长或变长操作数，长度由 opcode 表决定，不能用统一步长扫。实战路径是 UAssetGUI 打开资产、把 `Script` 导出成二进制，再用下面的脚本捞字符串；严格反汇编请交给 UAssetAPI 或 UE4SS 的蓝图 dump，看完 `EvalLog`（属性求值/解析告警）为空再信结果。
```python
def strings_in_script(s):
    out, i = [], 0
    while i < len(s) and s[i] != 0x53:            # EX_EndOfScript
        if s[i] == 0x1F:                          # EX_StringConst
            j = s.index(b"\0", i + 1)
            out.append(s[i + 1:j].decode("latin-1"))
            i = j + 1
        elif s[i] in (0x04, 0x07):                # Return / JumpIfNot
            i += 5                                # 示意：真实操作数按表推进
        else:
            i += 1
    return out
```
失败分支：提出来的是 `K2Node_*` 之类节点名，说明读的是名字表或 import 表而不是 `Script`；`Script` 为空则该函数无字节码，事件图在 `ExecuteUbergraph_` 前缀的另一个函数里。

### 6. UE5 IoStore 与版本判据

UE5 把资产拆成 `.utoc`（表）+ `.ucas`（数据），外加一个很小的 `.pak` 占位；引擎侧读取入口是 `FIoStoreTocResource::Read`，它按 `FIoStoreTocHeader` 布局展开整张表。`FIoStoreTocHeader` 以 16 字节 ASCII 魔数 `-==--==--==--==-` 开头，随后是 `Version`、`TocHeaderSize`、`TocEntryCount`、压缩块表参数、`DirectoryIndexSize`、`ContainerId` 等；条目 `FIoStoreTocEntry` 是 `ChunkId`（12 字节：8 字节 id + 2 字节类型 + 2 字节序号）加偏移与压缩/原始大小，条目长度由头里的 `TocEntrySize` 给出。与 pak 最大的差别是没有文件路径索引：包 `header` 变成 `ContainerHeader` chunk、导出数据在 `ExportBundleData` chunk，必须先重建 package 才能当 uasset 读。版本判据只看目录：有 `.utoc` 同目录出现即为 IoStore，仅 `.pak` 则是传统路径（UE5 也可关闭 IoStore）。
```python
import struct
d = open("pakchunk0-Windows.utoc", "rb").read()
assert d[:16] == b"-==--==--==--==-", d[:16]     # FIoStoreTocHeader.TocMagic
ver, = struct.unpack_from("<I", d, 16)
print("version", ver, "file_size", len(d))
words = struct.unpack_from("<6I", d, 16)        # 头前 6 个 uint32，按版本解读
print([hex(w) for w in words])                  # TocHeaderSize 应远小于 file_size
```
失败分支：魔数对不上但文件确实是 `.utoc`，可能是容器整体加密或头部被改写；先 `strings` 确认 16 字节魔数是否完好，再考虑直接用 FModel 读。

## 攻击链与解题流程

### Step 1：确认容器类型

**目的**：先分清 pak、IoStore、裸 uasset，避免在错误的层次上耗 IDA 时间。

**命令**：`Get-ChildItem -Recurse -Include *.pak,*.utoc,*.ucas,*.uasset | Select-Object FullName,Length`

**失败分支**：只列出 uasset 却读不出 `LegacyFileVersion`，说明资产被整体加密，先按知识点 2 找 key 再回来。

### Step 2：解包或枚举资产

**目的**：把虚拟路径树还原成可 grep 的目录或文件清单。

**命令**：`UnrealPak.exe game.pak -list > list.txt`；有 key 时用 FModel 打开 pak 并 Export；IoStore 直接拖给 FModel。

**失败分支**：`UnrealPak` 报 "Unable to create pak reader"，多半是版本识别错误或 key 缺失，改 FModel 手动指定引擎版本。

### Step 3：筛出可疑资产

**目的**：从几千个资产里挑出承载校验逻辑的那几个，不做全量解析。

**命令**：`Select-String -Path list.txt -Pattern 'BP_|Flag|Check|Validate|StringTable|Level' -CaseSensitive:$false`

**失败分支**：清单里全是 hash 名或 mount 点异常，说明文件名被改写/压缩，改从导出表的 `ObjectName` 与 `ClassIndex` 里筛。

### Step 4：解析资产定位脚本

**目的**：确认资产类型，并把 `Script` 所在导出对象的 `SerialOffset` / `SerialSize` 量出来。

**命令**：`UAssetGUI` 打开同名资产看 Exports 面板；或写 UAssetAPI 脚本遍历 `asset.Exports` 打印 `ObjectName`、`ClassIndex`、`SerialSize`。

**失败分支**：属性区读成乱码，是 UE5 unversioned property，需要 `.usmap` 映射文件，先用 FModel 导出 JSON 对照。

### Step 5：还原 flag

**目的**：把字节码与字符串常量还原成校验逻辑，算出输入。

**命令**：把 `Script` 存成 `script.bin` 后 `strings -a -n 4 script.bin` 粗看，再按知识点 5 提 `EX_StringConst`。

**失败分支**：只有比较没有明文，说明逻辑做了变换（异或、加减、反转），要在字节码里跟 `EX_CallMath` / `EX_IntConst` 的先后顺序手推。

## 常见变体与绕过

- **pak 用了 frozen index（v9+）**：索引不再以字符串表开头，而是由 `FPakEntry` 重建的整数索引，手写解析立刻错位，直接用 FModel 或 repak。
- **只有 `.ucas` 没有 `.utoc`**：表被裁掉就无法反查 chunk 名，先在同名目录找 `.utoc` / `.pak`，找不到只能按 `ContainerHeader`、`ExportBundleData` 类型盲切。
- **UE5 unversioned property**：UE5.1+ 默认不写 `FPropertyTag`，属性名要靠 `.usmap`；没有 mapping 时只能从 `SerialSize` 与 `FName` 分布猜。
- **蓝图 nativize（UE4）**：打包时蓝图转成 C++，pak 里只剩空壳，逻辑回到 exe，改搜 `ExecuteUbergraph_` / `ProcessEvent`。
- **flag 放在 StringTable / DataTable**：逻辑根本不在蓝图里，直接找 `StringTable` 资产或导出 CSV 读行。
- **自研简化 pak**：CTF 常把格式砍成"魔数 + zlib 块 + 文件名表"，先 `xxd` 看块边界，照结构写解包器，别硬套官方布局。

## 工具与脚本模板

枚举 pak 条目：先看文件名里有没有 flag 字样，再决定解包范围。

    import re, struct
    d = open("game.pak", "rb").read()
    base = max(0, len(d) - 512)
    pos = d[base:].rfind(b"\xE1\x12\x6F\x5A")        # 尾部 FPakInfo 的魔数
    ver, = struct.unpack_from("<i", d, base + pos + 4)
    off, size = struct.unpack_from("<qq", d, base + pos + 8)
    idx = d[off:off + size]                          # MountPoint + 条目表
    print("version", ver, "index_offset", off, "index_size", size)
    for s in re.findall(rb"[\x20-\x7e]{4,}", idx):   # 条目名就是 FString 路径
        print(s.decode("latin-1"))

定位 uasset 名字表：不依赖 summary 偏移，拿 `None` 当锚点，适合 summary 字段读不准时救急。

    import struct
    d = open("BP_Check.uasset", "rb").read()
    anchor = d.find(b"\x05\x00\x00\x00None\x00")     # 名字表第 0 项 "None"
    p, i = anchor, 0
    while p + 4 < len(d):
        n, = struct.unpack_from("<i", d, p)
        if n <= 0 or n > 512:
            break                                    # 负数=UTF-16，遇到计数即止
        s = d[p + 4:p + 4 + n].rstrip(b"\0").decode("latin-1")
        if not s.isascii():
            break
        print(i, s)
        p += 4 + n
        i += 1

命令行工具速查：`-list` 只读索引不解压，`-extract` 需要目标目录已存在。

    UnrealPak.exe game.pak -list
    UnrealPak.exe game.pak -extract "out"
    UnrealPak.exe out.pak -create=files.txt -compress
    FModel: Settings 选 UE 版本 -> Add Folder 指向 Paks -> 填 AES Key -> Export JSON
    repak: 同作者 trumank/repak，Rust CLI，适合脚本里批量 list/unpack

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 把 hexdump 字节序当数值 | 断言 `0xC1832A9E` 失败 | 磁盘上 `C1 83 2A 9E` 小端读出的数值是 `0x9E2A83C1` |
| 用 `filesize - sizeof(FPakInfo)` 定位 | 索引偏移全错 | 结构长度随 version 变，改用尾部 `rfind` 魔数 |
| 拿 `.uexp` 当 `.uasset` 解析 | Tag 读出来不是 `PACKAGE_FILE_TAG` | uasset 只放表，导出数据在 uexp，`SerialOffset` 相对 uexp |
| 版本字段硬编码 | 名字表读出乱码 | `LegacyFileVersion` 为 -8 时多一个 `UE5Version`，必须分支 |
| 忽略 `bEncryptedIndex` | 索引像随机字节 | v4+ 索引可能 AES-ECB 加密，先找 32 字节 key |
| 蓝图脚本按固定步长扫串 | 操作数错位、越界 | 必须按 `EExprToken` 逐条推进，别当定长指令流 |

## 进阶方向

- 用 CUE4Parse 以库方式读 IoStore，绕开 FModel GUI 做批量处理。
- 自己写 `EExprToken` 反汇编器加栈模拟，把 `Script` 还原成可读伪代码。
- 追 `FAES::DecryptData` 的交叉引用，在 IDA 里定位二进制形式的 key。
- 还原 `.usmap` mapping，让 unversioned property 重新可读。
- 动态侧用 UE4SS hook `ProcessEvent`，直接打印蓝图函数实参。

## 参考来源

1. [Unreal Engine API：FPakInfo（Pak 尾部结构与版本常量）](https://dev.epicgames.com/documentation/en-us/unreal-engine/API/Runtime/PakFile/FPakInfo) — 访问于 2026-12-10
2. [Zen Loader in Unreal Engine（UE5 IoStore/Zen 装载器总览）](https://dev.epicgames.com/documentation/unreal-engine/zen-loader-in-unreal-engine) — 访问于 2026-12-10
3. [Unreal Engine 命令行参数参考（打包与 UnrealPak 相关开关）](https://dev.epicgames.com/documentation/unreal-engine/unreal-engine-command-line-arguments-reference) — 访问于 2026-12-10
4. [FModel：Unreal Engine 资源浏览器](https://github.com/4sval/FModel) — 访问于 2026-12-10
5. [UAssetAPI：uasset 读写库（UAssetGUI 的底层）](https://github.com/atenfyr/UAssetAPI) — 访问于 2026-12-10
6. [Unreal Engine 源码树（`Engine/Source/Programs/UnrealPak` 与 `Runtime/PakFile` 入口）](https://github.com/EpicGames/UnrealEngine) — 访问于 2026-12-10
