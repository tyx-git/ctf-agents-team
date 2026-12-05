---
title: PDB 符号与类型还原
categories: ["reverse"]
topics: ["msf 容器", "流目录", "符号记录", "类型记录", "符号匹配恢复"]
signals: ["pdb", "msf", "codeview", "publics", "tpi", "dbi", "rsds"]
load_when: Windows 样本附带 .pdb 或 CodeView 调试目录时，需要恢复函数名、全局变量、结构体布局并导入反编译器时加载。
---

# PDB 符号与类型还原

> **适用版本**：MSF 7.00 / PDB 2.0（PDB70）、CodeView C13、LLVM 17、Ghidra 11、IDA 8.3
> **最后更新**：2026-12-05
> **覆盖**：MSF 超级块与流目录、PDB/DBI/TPI 流布局、S_* 符号记录、类型叶子编码、GUID/Age 匹配、导入 IDA/Ghidra
> **参考**：microsoft-pdb 源码、LLVM PDB 文档、PE/COFF 规范调试目录、WinDbg 符号文档

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

**第一信号**：`file` 报 `Microsoft C/C++ MSF 7.00`，或十六进制首 32 字节为 `4d 69 63 72 6f 73 6f 66 74 20 43 2f 43 2b 2b 20 4d 53 46 20 37 2e 30 30 0d 0a 1a 44 53 00 00 00`。二进制侧的第一信号是 CodeView 调试目录里的 `RSDS`，或 `strings -a sample.exe | grep -ia '\.pdb'` 直接命中路径。

**5 分钟命令清单**

```bash
file sample.pdb sample.exe
xxd -l 64 sample.pdb
llvm-pdbutil dump -summary sample.pdb
strings -a sample.exe | grep -iE '\.pdb|RSDS'
objdump -p sample.exe | grep -iA3 'Debug'
python3 -c "d=open('sample.pdb','rb').read(64);print(d[:32])"
```

**现象 → 推断**

| 现象 | 推断 | 下一步 |
|---|---|---|
| 首 32 字节为 `Microsoft C/C++ MSF 7.00` | 标准 MSF 7.00 容器 | 按超级块解析块映射与流目录 |
| `strings` 命中 `RSDS` 与 `.pdb` 路径 | PE 内有 CodeView 调试目录 | 提取 GUID、Age、路径与 PDB 比对 |
| `llvm-pdbutil dump -summary` 报 corrupt | 块映射越界或文件截断 | 先只读超级块，核对 `NumBlocks * BlockSize` 与文件长 |
| PDB 只有 publics、TPI 为空 | `/DEBUG:FASTLINK` 或符号被裁剪 | 类型需回原 `.obj`（TypeServer 流）或放弃结构恢复 |
| GUID 相同但 Age 不同 | 重新链接使 Age 递增 | 抽样验证函数边界，再决定是否使用 |
| 只有 `.pdb` 没有二进制 | 无法把 section:offset 换算成 RVA | 从 DBI 的 SectionMap 或配套 DLL 取节表 |

## 核心知识点

### MSF 超级块、块映射与流目录

MSF 7.00 超级块（小端）字段偏移（[已验证]）：0x00 32 字节魔数、0x20 `u32 BlockSize`（常见 0x1000，也有 0x200/0x400/0x800）、0x24 `u32 FreeBlockMapBlock`、0x28 `u32 NumBlocks`、0x2C `u32 NumDirectoryBytes`、0x30 `u32 Unknown`、0x34 `u32 BlockMapAddr`。

文件按 `BlockSize` 切成等长块，第 N 块起点 = `N * BlockSize`。`BlockMapAddr` 指向“块映射”块：当 `NumDirectoryBytes > BlockSize` 时该块存放一组 `u32` 块号（二级映射，BigMSF），指向存放目录数据的各块；否则该块内容就是目录数据。目录结构为 `u32 NumStreams`、`u32 StreamSizes[NumStreams]`、再按流序排列 `u32` 块号列表；流的第 i 个字节位于 `BlockSize * block_list[i / BlockSize] + i % BlockSize`，因此同一流的内容在文件中可以不连续。

固定流号（[已验证]）：0 旧目录（MSF 早期遗留）、1 PDB Stream、2 TPI Stream、3 DBI Stream、4 IPI Stream；5 起为命名流映射（`/names`、`/LinkInfo` 等）及哈希辅助流，布局随工具链版本不同（[需实测] 后再依赖具体偏移）。

### PDB Stream、DBI 与符号子流

PDB Stream 头（[已验证]）：`u32 Version`（VC70 = 20000404）、`u32 Signature`、`u32 Age`、`GUID UniqueId` 16 字节，随后是命名流哈希表。`UniqueId + Age` 是与 PE 侧 `RSDS` 比对的唯一依据。

DBI Stream 头（64 字节，`VersionSignature = 0xFFFFFFFF`）含 `GlobalStreamIndex`、`PublicStreamIndex`、`SymRecordStream`、`ModInfoSize`、`SectionContributionSize`、`SectionMapSize`、`SourceInfoSize`、`TypeServerMapSize`、`OptionalDbgHeaderSize`、`ECSubstreamSize`、`Machine` 等字段。头后依次是 ModInfo → SectionContribution → SectionMap → FileInfo → TypeServerMap → EC → Optional Debug Header 子流；Optional 头是 `u16` 数组：0 FPO、1 Exception、2 Fixup、3 OmapToSrc、4 OmapFromSrc、5 SectionHdr、6 TokenRidMap、7 Xdata、8 Pdata、9 NewFPO、10 SectionHdrOrig。

符号记录流每条为 `u16 Reclen`（不含自身 2 字节、含 `Kind`）、`u16 Kind`，记录体长度 4 字节对齐。全局符号与局部符号都在这条流里按 kind 区分。

### CodeView 符号记录与地址换算

常用 kind（[已验证]）：`S_PUB32` 0x110E、`S_LDATA32` 0x110C、`S_GDATA32` 0x110D、`S_LPROC32` 0x110F、`S_GPROC32` 0x1110、`S_THUNK32` 0x1102、`S_BLOCK32` 0x1103、`S_LABEL32` 0x1105、`S_CONSTANT` 0x1107、`S_UDT` 0x1108、`S_PROCREF` 0x1125、`S_INLINESITE` 0x114D、`S_END` 0x0006。

`S_PUB32` 体：`u32 Offset`、`u16 Segment`（1 起节号）、`u16 Flags`（0x1 fCode、0x2 fFunction、0x4 fData、0x8 fManaged、0x10 fMSIL、0x20 fLocal），随后 NUL 结尾名字。`S_GPROC32` 体：`u32 Parent`、`u32 End`、`u32 Next`、`u32 Length`、`u32 DebugStart`、`u32 DebugEnd`、`u32 TypeIndex`、`u32 Offset`、`u16 Segment`、`u8 Flags`、`u32 CodeOffset`，名字在最后；`Length` 是函数长度，比按地址间隙推断可靠。`S_GDATA32` 体：`u32 TypeIndex`、`u32 Offset`、`u16 Segment`、名字。

地址换算：`RVA = 节表[Segment-1].VirtualAddress + Offset`。PDB 内不含镜像基址，必须从 PE 节表或 DBI 的 SectionMap 取节信息。

### TPI 类型记录与结构体恢复

TPI 头（[已验证]）：`u32 Version`（V80 = 20040203）、`u32 HeaderSize`、`u32 TypeIndexBegin`（0x1000）、`u32 TypeIndexEnd`、`u32 TypeRecordBytes`、`u16 HashStreamIndex`、`u16 HashAuxStreamIndex`、`u32 HashKeySize`（4）、`u32 NumHashBuckets`，随后哈希桶。用户类型索引自 0x1000 递增；`0x0000–0x0FFF` 为内置基本类型：0x0003 `T_VOID`、0x0010 `T_CHAR`、0x0030 `T_BOOL08`、0x0040 `T_REAL32`、0x0041 `T_REAL64`、0x0070 `T_RCHAR`、0x0074 `T_INT4`、0x0075 `T_UINT4`、0x0076 `T_INT8`、0x0077 `T_UINT8`。

用户类型叶子（[已验证]）：`LF_MODIFIER` 0x1001、`LF_POINTER` 0x1002、`LF_PROCEDURE` 0x1008、`LF_ARGLIST` 0x1201、`LF_FIELDLIST` 0x1203、`LF_BITFIELD` 0x1205、`LF_BCLASS` 0x1400、`LF_FRIENDFCN` 0x1403、`LF_INDEX` 0x1404、`LF_ARRAY` 0x1503、`LF_CLASS` 0x1504、`LF_STRUCTURE` 0x1505、`LF_UNION` 0x1506、`LF_ENUM` 0x1507、`LF_MEMBER` 0x150D、`LF_ENUMERATE` 0x1502。

`LF_STRUCTURE` 体：`u16 MemberCount`、`u16 Property`、`u32 FieldList`、`u32 Derived`、`u32 VShape`、numeric `Size`、名字。成员偏移是 numeric leaf：`LF_CHAR` 0x8000、`LF_SHORT` 0x8001、`LF_USHORT` 0x8002、`LF_LONG` 0x8003、`LF_ULONG` 0x8004、`LF_QUADWORD` 0x8009、`LF_UQUADWORD` 0x800A；`LF_INDEX` 表示 fieldlist 续接，超过节内边界的类型必须把多段 `LF_FIELDLIST` 串起来，这是恢复大结构体最易出错的一步。

### GUID/Age 匹配与符号恢复语义

PE 的 CodeView 调试目录项（`IMAGE_DEBUG_TYPE_CODEVIEW = 2`）数据以 `RSDS`（0x53445352）开头，随后 `GUID` 16 字节、`u32 Age`、NUL 结尾 PDB 路径。[已验证] 只有 GUID 与 Age 同时一致，符号地址才可信；时间戳与路径差异不影响符号有效性，但按路径分发的符号服务器需要原路径才能命中。

符号语义：`S_PUB32` 是公开符号表，strip 后常只剩它，可给函数名而无类型；`S_GDATA32`/`S_LDATA32` 给全局/静态变量名与地址；`S_UDT` 把类型索引绑定到名字。MSVC 名称修饰 64 位形如 `?fn@@YAHH@Z`，32 位 stdcall 为 `_fn@8`、cdecl 为 `_fn`；用 `llvm-undname` 还原签名，`c++filt` 对 MSVC 修饰支持有限（[需实测] 视版本）。

## 攻击链与解题流程

### Step 1 — 核对 PDB 与二进制是否匹配

**目的**：先确认符号可用，避免在错误偏移上继续分析。
**命令**：
```bash
objdump -p sample.exe | grep -iA4 'Debug'
llvm-pdbutil dump -summary sample.pdb | grep -Ei 'guid|age|version'
```
**前提**：同时拿到 `.pdb` 与对应 PE。
**失败分支**：GUID 不一致说明 PDB 来自另一次构建，符号地址不可信；只能按 publics 名字做模糊匹配，或改用 FLIRT 签名。

### Step 2 — 解 MSF 容器取出各流

**目的**：得到 PDB/DBI/TPI 三条流的原始字节，供后续按结构解析。
**命令**：
```bash
llvm-pdbutil dump -summary sample.pdb
llvm-pdbutil dump -streams sample.pdb | head -30
```
**前提**：超级块完整，`NumBlocks * BlockSize` 与文件长度相符。
**失败分支**：`BlockMapAddr` 或流块号越界多为文件截断；可只在 `NumDirectoryBytes` 范围内容错读取并重算块表。

### Step 3 — 导出 publics 与函数地址

**目的**：把 `S_PUB32`/`S_GPROC32` 转成 `RVA,name` 表，供 IDA/Ghidra 批量改名。
**命令**：
```bash
llvm-pdbutil dump -publics sample.pdb | awk '$1 ~ /^0x/ {print $1, $NF}' | head
llvm-pdbutil dump -symbols sample.pdb | grep -E 'S_GPROC32|S_GDATA32' | head
```
**前提**：符号流未裁剪，节表可得。
**失败分支**：输出为空说明符号流缺失（FASTLINK 情形），改走 TypeServer 流指向的 `.obj`，或退化为只恢复类型。

### Step 4 — 恢复类型与结构体布局

**目的**：把 TPI 的 `LF_STRUCTURE`/`LF_MEMBER` 还原成 C 结构体，用于 pwn 偏移计算与伪代码美化。
**命令**：
```bash
llvm-pdbutil dump -types sample.pdb | grep -A12 -E 'LF_STRUCTURE|LF_UNION'
llvm-pdbutil dump -types -type-index=0x1000 sample.pdb
```
**前提**：TPI 流完整，`LF_INDEX` 链可解析。
**失败分支**：只见 fieldlist 索引而无成员，说明把 `LF_INDEX` 当成了终止符；续接后重算偏移再读成员。

### Step 5 — 导入反编译器并抽样验证

**目的**：把符号与类型落到反汇编视图，验证函数边界与调用约定。
**命令**：
```bash
llvm-pdbutil dump -publics sample.pdb | head -3
objdump -d --start-address=0x1000 --stop-address=0x1100 sample.exe
# IDA: File -> Load file -> PDB file；Ghidra: File -> Import PDB / PDB Universal
```
**前提**：GUID/Age 一致，反编译器支持该 CodeView 版本。
**失败分支**：导入后函数边界错乱，多为 `S_GPROC32.Length` 为 0（增量构建）；改用相邻符号地址差或节边界推断（[需实测]）。

## 常见变体与绕过

- **只剩 publics 的 PDB**：`/DEBUG:FASTLINK` 或发布前裁剪类型；函数名可恢复，结构体只能靠反汇编。
- **TypeServer 引用**：TPI 的 `LF_TYPESERVER2` 指向原始 `.obj`，PDB 本身不含类型；需找到构建机上的 obj 或缓存。
- **伪造 PDB**：构造 GUID/Age 相同但符号错误的 PDB，可诱导错误定位；以“导出函数与调用点数量是否自洽”校验。
- **Age 递增**：每次 `/DEBUG` 链接 Age 加 1，GUID 也可能变；源码未改但符号地址已漂移。
- **多 PDB 合并**：批量构建把多个模块符号合进一个 PDB，符号名带模块前缀，需按模块过滤。
- **Rust/LLVM 产物**：LLVM 生成 PDB 时名称修饰与 MSVC 一致，但内联记录差异大，导入 Ghidra 偶有解析失败。
- **符号服务器延迟**：`symchk /r /s srv*symbols` 可能拉到旧版本，务必核对 GUID 与 Age。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
|---|---|---|
| llvm-pdbutil | 17.x | 流/符号/类型转储，跨平台首选 |
| microsoft-pdb（cvdump） | 主干 | 官方 MSF/CodeView 参考实现 |
| DIA SDK / dia2dump | Win SDK | 官方 COM 接口，语义最准 |
| pdbparse（Python） | 1.0 | 纯 Python MSF 解析 |
| pefile | 2024.x | 读 PE 调试目录与节表 |
| IDA Pro | 8.3 | 直接加载 PDB 并重建类型 |
| Ghidra | 11.0 | PDB Universal 插件导入 |

**bash 快速画像**：

```bash
xxd -l 32 sample.pdb | head -2
llvm-pdbutil dump -summary sample.pdb | head -20
llvm-pdbutil dump -publics sample.pdb | wc -l
```

**Python 模板：手工解 MSF 流目录**（不要求实跑）：

```python
#!/usr/bin/env python3
import struct, sys

def parse(path):
    d = open(path, 'rb').read()
    assert d[:32] == b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00', 'not msf 7.00'
    bs, free, nblocks, ndirbytes, unknown, bmaddr = struct.unpack_from('<6I', d, 0x20)
    print(f'block={bs:#x} blocks={nblocks} dirbytes={ndirbytes} blockmap={bmaddr}')
    if ndirbytes > bs:                      # 二级块映射
        need = (ndirbytes + bs - 1) // bs
        blocks = struct.unpack_from(f'<{need}I', d, bmaddr * bs)
        raw = b''.join(d[b * bs: b * bs + bs] for b in blocks)[:ndirbytes]
    else:
        raw = d[bmaddr * bs: bmaddr * bs + ndirbytes]
    nstreams = struct.unpack_from('<I', raw, 0)[0]
    sizes = struct.unpack_from(f'<{nstreams}I', raw, 4)
    print('streams', nstreams, 'sizes', sizes[:8])
    off = 4 + 4 * nstreams
    for i, size in enumerate(sizes):
        n = (size + bs - 1) // bs if size != 0xFFFFFFFF else 0
        idx = struct.unpack_from(f'<{n}I', raw, off)
        off += 4 * n
        if i == 1:                          # PDB Stream
            data = b''.join(d[b * bs: b * bs + bs] for b in idx)[:size]
            ver, sig, age = struct.unpack_from('<3I', data, 0)
            print(f'pdbstream ver={ver} age={age} guid={data[12:28].hex()}')

if __name__ == '__main__':
    parse(sys.argv[1])
```

模板只覆盖 MSF 层，不解析 DBI/TPI；日常用 `llvm-pdbutil`，手写版本用来核对工具输出。

## 易错点与验证

| 现象 | 原因 | 验证/修正 |
|---|---|---|
| 流内容拼接后乱码 | 二级块映射未展开（`NumDirectoryBytes > BlockSize`） | 先读块号数组再拼目录 |
| GUID 匹配但符号全错 | 只比对了时间戳或文件名 | 必须比对 `UniqueId` 16 字节加 Age 4 字节 |
| TPI 类型读到一半跳变 | `LF_INDEX` 续接未处理 | 按 `LF_INDEX` 链拼接后再读成员 |
| 结构体大小异常偏小 | 漏读 numeric leaf 的 `LF_*` 长度前缀 | numeric 值前 2 字节是 leaf，其后才是数据 |
| 函数地址全为 0 | 用了 `S_PROCREF` 却未回查符号流 | 用 `S_GPROC32`，或解析 `S_PROCREF` 的偏移引用 |
| 32 位节偏移换算错 | 忘记 `Segment` 从 1 起 | 节表索引减 1 再加 `VirtualAddress` |
| 名字乱码 | 名称修饰未还原或编码非 UTF-8 | 先 `llvm-undname`，再按原始编码处理 |

## 进阶方向

- 符号服务器与增量 PDB：`symchk`、`pdbstr`、`.srcsrv` 流的完整工作流。
- 跨工具链：Rust/LLVM、MinGW（DWARF + PDB 双份）产物的符号差异。
- 用 PDB 驱动自动化分析：把结构体与函数签名导入 Binary Ninja/IDA 做污点追踪。
- FLIRT 与 PDB 的取舍：无 PDB 时用签名库恢复库函数。
- 与异常信息结合：从 DBI 的 Exception 子流恢复 C++ 异常表，理解 try/catch 布局。
- 反取证：识别伪造或裁剪的 PDB，检测符号与代码不一致的方法。

## 参考来源

- [microsoft-pdb 官方源码仓库](https://github.com/microsoft/microsoft-pdb)
- [MSF 容器实现（msf.cpp）](https://github.com/microsoft/microsoft-pdb/blob/master/PDB/msf/msf.cpp)
- [LLVM PDB 文档](https://llvm.org/docs/PDB/index.html)
- [LLVM CodeView 类型定义（CodeView.h）](https://github.com/llvm/llvm-project/blob/main/llvm/include/llvm/DebugInfo/CodeView/CodeView.h)
- [llvm-pdbutil 命令文档](https://llvm.org/docs/CommandGuide/llvm-pdbutil.html)
- [PE/COFF 规范：调试目录与 CodeView](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [Windows 符号与符号服务器](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/symbols)
- [pdb crate 文档（Rust 实现参考）](https://docs.rs/pdb/latest/pdb/)

以上 URL 均访问于 2026-12-05。
