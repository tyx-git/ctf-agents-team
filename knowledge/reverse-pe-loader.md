---
title: PE 加载器视角逆向
categories: ["reverse"]
topics: ["pe 头与节表", "导入表与 iat", "基址重定位", "tls 回调与资源", "手动映射"]
signals: ["mz 魔数", "imagebase", "iat", "重定位表", "tls callback", "节表", "手动映射"]
load_when: 当样本是 Windows PE 且需要从加载器视角还原节映射、导入修复、重定位或 TLS 回调时加载。
---

# PE 加载器视角逆向

> **适用版本**：PE/COFF（PE32 与 PE32+，Windows XP–11），工具基线 binutils 2.42、pefile 2023.2.7、LIEF 0.14.1
> **最后更新**：2026-12-05
> **覆盖**：DOS/NT 头字段与偏移、节表、导入/导出/重定位/TLS/资源目录，手工映射与 IAT 修复全流程
> **参考**：Microsoft PE Format 规范、winnt.h、corkami pe101、pefile 与 LIEF 官方文档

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

**第一信号**：`file` 报 `PE32+ executable (GUI) x86-64`，或开头为 `4d 5a`（`MZ`）且 `0x3c` 处 dword 指向 `50 45 00 00`（`PE\0\0`）。先区分 RVA（映射地址）与 FOA（文件偏移）：二者只在节内满足 `FOA = PointerToRawData + (RVA - VirtualAddress)`。

**5 分钟命令清单**

```bash
file sample.exe
xxd -l 0x40 sample.exe                      # MZ + e_lfanew
python3 -c "import struct;d=open('sample.exe','rb').read();e=struct.unpack_from('<I',d,0x3c)[0];print(hex(e),d[e:e+4],hex(struct.unpack_from('<H',d,e+4)[0]))"
objdump -x -p sample.exe | head -80          # 头 + 节 + 导入
llvm-readobj --file-headers --sections --coff-imports --coff-exports sample.exe
rabin2 -I -S -i -E -zz sample.exe
diec sample.exe                              # Detect It Easy：编译器/加壳器判定
python3 -c "import pefile;pe=pefile.PE('sample.exe');print(hex(pe.OPTIONAL_HEADER.ImageBase),hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))"
```

**现象 → 推断**

| 现象 | 推断 | 下一步 |
|---|---|---|
| 入口点位于最后一个节，该节可写可执行 | 加壳或自解压 | 看节名与熵，先脱壳再静态分析 |
| 导入表只剩 `LoadLibraryA`/`GetProcAddress` | 运行时动态解析 API | 断在解析循环，记录解析出的函数 |
| 节 `SizeOfRawData=0` 而 `VirtualSize` 很大 | 预留解压/解密空间 | 内存写断点抓解压结果 |
| 多个节 RVA 范围重叠 | 反 dump 手法 | 按内存镜像整体 dump，不逐节 dump |
| 有 TLS 目录且回调数组非空 | 入口前已执行反调试 | 在回调处下断，先于 EP 分析 |

## 核心知识点

### DOS 头与 NT 头：字段与偏移

| 字段 | 偏移 | 说明 |
|---|---|---|
| `e_magic` | 0x00 | `0x5A4D`（`MZ`） |
| `e_lfanew` | 0x3C | 指向 `IMAGE_NT_HEADERS` 的文件偏移 |
| `Signature` | e_lfanew+0x00 | `0x00004550`（`PE\0\0`） |
| `Machine` | e_lfanew+0x04 | 0x014C i386、0x8664 amd64、0xAA64 arm64 |
| `NumberOfSections` | e_lfanew+0x06 | 节数量，节表紧随可选头 |
| `SizeOfOptionalHeader` | e_lfanew+0x14 | PE32 常为 0xE0，PE32+ 常为 0xF0 |
| `Characteristics` | e_lfanew+0x16 | 0x0002 可执行、0x0100 32 位、0x2000 DLL |
| `Magic` | optional+0x00 | 0x10B PE32、0x20B PE32+ |
| `AddressOfEntryPoint` | optional+0x10 | RVA，DLL 可为 0 |
| `ImageBase` | optional+0x1C / +0x18 | PE32 为 4 字节，PE32+ 为 8 字节 |
| `SectionAlignment` | optional+0x20 | 通常 0x1000 |
| `FileAlignment` | optional+0x24 | 通常 0x200，最小 0x200 |
| `SizeOfImage` | optional+0x38 | 映射后总大小，按 SectionAlignment 上取整 |
| `SizeOfHeaders` | optional+0x3C | 头总大小，映射起点 |
| `Subsystem` | optional+0x44 | 1 NATIVE、2 GUI、3 CUI |
| `DataDirectory` | optional+0x60 / +0x70 | 16 项 × 8 字节（RVA + Size） |

`DataDirectory` 索引（[已验证]）：0 导出、1 导入、2 资源、3 异常、4 安全（该项是文件偏移而非 RVA）、5 基址重定位、6 调试、7 架构、8 全局指针、9 TLS、10 加载配置、11 绑定导入、12 IAT、13 延迟导入、14 COM 描述符。PE32+ 的 `BaseOfData` 字段不存在，`ImageBase` 由此前移 4 字节，这是解析器最容易错位的地方（[已验证]）。

### 节表与 RVA/FOA 映射

节头固定 40 字节：`Name[8]`(0x00)、`VirtualSize`(0x08)、`VirtualAddress`(0x0C)、`SizeOfRawData`(0x10)、`PointerToRawData`(0x14)、`PointerToRelocations`(0x18)、`PointerToLinenumbers`(0x1C)、`NumberOfRelocations`(0x20)、`NumberOfLinenumbers`(0x22)、`Characteristics`(0x24)。常用标志位：0x00000020 `CNT_CODE`、0x00000040 `CNT_INITIALIZED_DATA`、0x00000080 `CNT_UNINITIALIZED_DATA`、0x02000000 `MEM_DISCARDABLE`、0x20000000 `MEM_EXECUTE`、0x40000000 `MEM_READ`、0x80000000 `MEM_WRITE`。

映射规则（[已验证]）：`VirtualSize` 是内存长度，`SizeOfRawData` 是文件长度，加载器按 `SectionAlignment` 对齐 `VirtualSize` 分配，`VirtualSize > SizeOfRawData` 时尾部补零（`.bss` 类节即 `PointerToRawData=0`）；反过来多出的文件字节不映射进内存，常用于藏数据。

RVA→FOA：找满足 `VirtualAddress <= rva < VirtualAddress + max(VirtualSize, SizeOfRawData)` 的节；`rva < SizeOfHeaders` 时 `foa = rva`，否则 `foa = rva - VirtualAddress + PointerToRawData`，且需满足 `rva - VirtualAddress < SizeOfRawData`，否则该字节不在文件中。

### 导入表、IAT 与延迟导入

`IMAGE_IMPORT_DESCRIPTOR` 20 字节：`OriginalFirstThunk`(0x00，INT)、`TimeDateStamp`(0x04)、`ForwarderChain`(0x08)、`Name`(0x0C，DLL 名字符串 RVA)、`FirstThunk`(0x10，IAT RVA)。数组以全零项结尾。`OriginalFirstThunk=0` 的旧式样本直接用 `FirstThunk` 当查询表，修复时不能原地覆写，否则丢失名字。

thunk 解析（[已验证]）：32 位最高位 0x80000000 置位表示按序号导入，低 16 位为序号；64 位最高位为 0x8000000000000000。未置位时指向 `IMAGE_IMPORT_BY_NAME`：2 字节 Hint + 0 结尾的 ASCII 函数名。

导出侧：`IMAGE_EXPORT_DIRECTORY` 40 字节，关键字段 `Base`(0x10，序号基数)、`NumberOfFunctions`(0x14)、`NumberOfNames`(0x18)、`AddressOfFunctions`(0x1C，EAT)、`AddressOfNames`(0x20，名字表)、`AddressOfNameOrdinals`(0x24)。第 i 个名字的 EAT 下标 = `NameOrdinals[i]`，对外序号 = `Base + NameOrdinals[i]`；EAT 值落在导出目录区间内是转发器，指向 `"DLL.Func"`。

绑定导入（目录 11）把解析结果预写进 IAT 并记录时间戳，时间戳过期后加载器会静默重解析，静态看到的 IAT 值可能与运行时不符（[需实测]）。延迟导入（目录 13）的 `ImgDelayDescr` 在 `Attributes` bit0=1 时字段按 RVA 解释，由 `__delayLoadHelper2` 在首次调用时触发，静态工具常漏掉这部分引用。

### 基址重定位

重定位数据（目录 5）是一串 `IMAGE_BASE_RELOCATION` 块：`VirtualAddress`(0x00，页 RVA)、`SizeOfBlock`(0x04，含 8 字节头)，随后每 2 字节一条目（高 4 位类型、低 12 位页内偏移）。类型（[已验证]，winnt.h）：0 `ABSOLUTE`、1 `HIGH`、2 `LOW`、3 `HIGHLOW`、4 `HIGHADJ`、5 `MIPS_JMPADDR/ARM_MOV32/RISCV_HIGH20`、7 `RISCV_LOW12I`、8 `RISCV_LOW12S`、10 `DIR64`。

算法：`delta = 实际基址 - ImageBase`，按类型把 delta 加到目标字段（`HIGHLOW` 32 位、`DIR64` 64 位）。ASLR 取决于 `DllCharacteristics` 的 0x0040 `DYNAMICBASE` 与 `.reloc` 是否存在；手工映射到非首选基址时必须自行应用，否则绝对地址全部失效。

### TLS 回调与资源目录

TLS 目录（索引 9）在 PE32+ 下 40 字节：`StartAddressOfRawData`(0x00)、`EndAddressOfRawData`(0x08)、`AddressOfIndex`(0x10)、`AddressOfCallbacks`(0x18)、`SizeOfZeroFill`(0x20)、`Characteristics`(0x24)；PE32 对应 0x00/0x04/0x08/0x0C/0x10/0x14。`AddressOfCallbacks` 指向 VA 数组（是 VA 不是 RVA），空指针结尾，加载器在入口前以 `DLL_PROCESS_ATTACH` 逐个调用，反调试与初始化逻辑常藏于此（[已验证]）。

资源目录（索引 2）是三层树：类型 → 名称/ID → 语言。每层 `IMAGE_RESOURCE_DIRECTORY` 16 字节（`Characteristics`、`TimeDateStamp`、`MajorVersion`、`MinorVersion`、`NumberOfNamedEntries`、`NumberOfIdEntries`），后跟 8 字节条目 `Name/Id`(0x00) + `OffsetToData`(0x04)；`OffsetToData` 最高位 0x80000000 表示子目录（低 31 位为相对资源段偏移），否则指向 `IMAGE_RESOURCE_DATA_ENTRY`（RVA、Size、CodePage、Reserved）。顶层 id 常见 3 图标、10 `RCDATA`、16 版本、24 manifest。

加载配置（索引 10）在 x64 上携带 CFG 的 `GuardCFCheckFunctionPointer`、`GuardCFDispatchFunctionPointer`、`GuardFlags`；启用 CFG 的样本被手工映射后，间接调用可能因目标表缺失而崩溃（[需实测]）。

### 手工映射与 IAT 修复要点

顺序（[已验证]）：`VirtualAlloc` 在 `ImageBase` 按 `SizeOfImage` 保留并提交（`PAGE_EXECUTE_READWRITE`）→ 拷 `SizeOfHeaders` 字节头 → 逐节拷 `min(SizeOfRawData, VirtualSize)` 字节 → 基址不同则应用重定位 → 解析导入写 IAT → 设置节最终保护 → 执行 TLS 回调 → 调入口（EXE 直接跳，DLL 以 `DLL_PROCESS_ATTACH` 调 `DllMain`）→ `FlushInstructionCache`。

三个易忽略点：x64 异常目录（`.pdata`/`RUNTIME_FUNCTION`）须保持可读，否则栈展开与 SEH 失效；IAT 写入必须在节保护改为只读前完成；`IMAGE_SUBSYSTEM_NATIVE`（驱动）需按内核映像规则处理，用户态映射器不适用。

## 攻击链与解题流程

### Step 1 — 静态画像与头解析

**目的**：确认架构、子系统、入口、节布局与编译器指纹，决定后续按原生 C、Go、.NET 还是加壳样本处理。
**命令**：
```bash
file sample.exe && diec sample.exe
python3 -c "import pefile;pe=pefile.PE('sample.exe');oh=pe.OPTIONAL_HEADER;print(hex(pe.FILE_HEADER.Machine),oh.Subsystem,hex(oh.AddressOfEntryPoint),hex(oh.ImageBase));print([(i,hex(e.VirtualAddress)) for i,e in enumerate(oh.DATA_DIRECTORY) if e.VirtualAddress])"
```
**前提**：样本可读，Python 环境装有 pefile；不要求能运行。
**失败分支**：`pefile` 抛 `PEFormatError` 说明头被截断或篡改，改用 `xxd` 手工读 `e_lfanew`，必要时按 `SizeOfHeaders` 截取再解析；`Machine` 为 0xAA64/0x01C4 时换 ARM64 工具链。

### Step 2 — 建立 RVA/FOA 映射并抽取节

**目的**：把每个节的虚拟布局与文件布局对齐，得到可复现的 dump 基线，识别补零节与隐藏数据。
**命令**：
```bash
python3 -c "import pefile;[print(s.Name.rstrip(b'\x00').decode('latin1'),hex(s.VirtualAddress),hex(s.Misc_VirtualSize),hex(s.PointerToRawData),hex(s.SizeOfRawData),hex(s.Characteristics)) for s in pefile.PE('sample.exe').sections]"
```
**前提**：Step 1 已确认节表可信；`NumberOfSections` 与 `SizeOfOptionalHeader` 自洽。
**失败分支**：节名重复或 RVA 重叠时，按 `SizeOfHeaders` 到 `SizeOfImage` 顺序线性重建，不要信任节名（`.text` 可能被改名成 `.data`）；`PointerToRawData=0` 的节按全零处理并标记为运行时生成。

### Step 3 — 重建导入表与 IAT

**目的**：得到真实的外部 API 依赖集合，为后续 hook、符号标注和 IAT 修复提供依据。
**命令**：
```bash
python3 -c "import pefile;[print(d.dll.decode(),[(i.name.decode() if i.name else i.ordinal,hex(i.address)) for i in d.imports]) for d in getattr(pefile.PE('sample.exe'),'DIRECTORY_ENTRY_IMPORT',[])]"
```
**前提**：导入目录未被清空；`OriginalFirstThunk` 指向的 INT 未被加密。
**失败分支**：导入目录 Size 为 0 或只有两条 API 时，判为动态解析样本；此时在 `GetProcAddress` 返回处下断并 dump 名字缓冲区，或直接扫描 `.rdata` 中的 `"xxx.dll"` 与函数名散列常量（[需实测]，取决于样本的散列算法）。

### Step 4 — 处理重定位、TLS 与入口调用

**目的**：让手工映射的映像在非首选基址下仍能正确执行，并覆盖入口前的 TLS 初始化路径。
**命令**：
```bash
python3 -c "import pefile;[print(hex(b.struct.VirtualAddress),[(hex(e.rva),e.type) for e in b.entries]) for b in getattr(pefile.PE('sample.exe'),'DIRECTORY_ENTRY_BASERELOC',[])]"
objdump -p sample.exe | grep -i -A3 'TLS'
```
**前提**：已获得完整内存镜像或文件镜像；已知实际加载基址。
**失败分支**：`.reloc` 被剥掉且 `DYNAMICBASE` 仍置位，只能映射到 `ImageBase`，否则绝对地址全部错位；TLS 回调地址落在未映射区间时先补映射该节再调用，否则在回调内触发访问违例且难以定位。

### Step 5 — 动态验证与 dump 修复

**目的**：在调试器里跑通到 `OEP`，dump 内存镜像并用 Scylla 一类工具重建 IAT，产出可再次静态分析的样本。
**命令**：
```bash
# x64dbg：勾选 TLS 回调/入口断点；到 OEP 后用 Scylla Autosearch → Get Imports → Dump → Fix Dump
rabin2 -I dumped.exe && objdump -x dumped.exe | head -40
```
**前提**：样本能在当前系统运行（无内核态依赖、无强反虚拟机）。
**失败分支**：dump 后 IAT 仍有大量 `?`，说明存在运行时填充的延迟导入或手动解析，需要补跑一次到首个 API 调用之后；若 dump 文件无法被 `objdump` 解析，检查 `SizeOfHeaders` 是否被写坏、节对齐是否仍满足 `FileAlignment`。

## 常见变体与绕过

- **UPX 类压缩壳**：特征为 `UPX0`/`UPX1` 节名、`UPX!` 标记、入口在 `UPX1`；直接 `upx -d` 常失败（被改过魔数），改为在 `pushad` 后的 `popad` 附近下断，或对 `VirtualProtect` 下断后 dump。
- **商业壳（VMProtect/Themida 类）**：入口在虚拟化节、导入表极简、`.vmp`/`.themida` 节名可被抹掉；静态还原代价高，优先动态跟踪关键 API 与内存写，必要时只针对校验函数做符号执行。
- **Go/Rust 产物**：无 Rich 头、`.text` 巨大、含 `Go build id`/`runtime.morestack`；不要按 MSVC 约定找 `main`，Go 用 `gopclntab` 恢复函数名，Rust 用 `rustfilt` 还原符号。
- **.NET/CLR**：存在 COM 描述符目录（索引 14），入口是 `_CorExeMain` 跳板；用 dnSpy/ILSpy 直接看 IL，不要按原生 x86 反汇编硬啃。
- **节重叠/节名伪造的反 dump**：重叠节使逐节 dump 得到错误镜像，必须按 `SizeOfImage` 整体 dump；伪造节名会误导“入口在 `.text`”的判断，改看 `AddressOfEntryPoint` 落点。
- **TLS 回调反调试**：回调里 `IsDebuggerPresent`/`NtQueryInformationProcess`，在入口前就决定退出；对策是把 `AddressOfCallbacks` 指向的数组清零或直接在回调首字节下断。

## 工具与脚本模板

### 依赖与版本

| 工具 | 版本 | 用途 |
|---|---|---|
| binutils（objdump） | 2.42 | 头/节/导入的快速文本视图 |
| llvm-readobj | 17.x | COFF 导入导出、重定位条目 |
| pefile | 2023.2.7 | Python 解析头、导入、重定位 |
| LIEF | 0.14.1 | 解析与重建 PE，改节/加段 |
| radare2 | 5.9 | `rabin2 -I -S -i -E` 批量信息 |
| Detect It Easy | 3.09 | 编译器与壳识别 |
| x64dbg + Scylla | 2024 版 | 动态调试与 IAT 修复 |

**bash 快速流水线**：`objdump -h`/`-p` 导出节与头，`rabin2 -zz` 导出字符串。

**Python 解析模板**（不要求实跑，字段名以 pefile 2023.2.7 为准）：

```python
#!/usr/bin/env python3
"""最小 PE 画像：头、节、导入、重定位"""
import struct, sys
import pefile

def rva2foa(pe, rva):
    if rva < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return rva
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            delta = rva - s.VirtualAddress
            if delta < s.SizeOfRawData:
                return s.PointerToRawData + delta
            return None
    return None

def main(path):
    pe = pefile.PE(path, fast_load=False)
    oh = pe.OPTIONAL_HEADER
    print(f'base={oh.ImageBase:#x} ep={oh.AddressOfEntryPoint:#x} size={oh.SizeOfImage:#x}')
    for s in pe.sections:
        name = s.Name.rstrip(b'\x00').decode(errors='replace')
        print(f'{name:8s} va={s.VirtualAddress:#x} raw={s.PointerToRawData:#x}')
    for d in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
        print(f'-- {d.dll.decode(errors="replace")}')
        for imp in d.imports:
            print('   ', imp.name.decode() if imp.name else f'ord#{imp.ordinal}', hex(imp.address))
    for blk in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []):
        types = {}
        for e in blk.entries:
            types[e.type] = types.get(e.type, 0) + 1
        print(f'reloc page={blk.struct.VirtualAddress:#x} {types}')

if __name__ == '__main__':
    main(sys.argv[1])
```

模板统一用 `imp.address`（IAT 条目 VA）而非 `imp.thunk_rva`，后者在不同 pefile 版本语义不一致，跨版本复用前需核对（[需实测]）。

## 易错点与验证

| 现象 | 原因 | 验证/修正 |
|---|---|---|
| 解析出的 `ImageBase` 偏移 4 字节错位 | 把 PE32 的 `BaseOfData` 规则套到 PE32+ | 按 `Magic` 分支取 +0x1C 或 +0x18，并打印前后 16 字节人工核对 |
| 按节 dump 后入口处指令花屏 | 节存在重叠或 `SizeOfRawData < VirtualSize` | 按 `SizeOfImage` 整体 dump，检查每节 RVA 是否单调 |
| IAT 全是 `?` | 延迟导入或运行时手动解析 | 跑到首个 API 调用后再 dump；查目录 13 与 `GetProcAddress` 调用点 |
| 手工映射后立刻崩溃在间接调用 | 缺少重定位或节保护未设好 | 先校验 `delta==0`，再逐节 `VirtualProtect` 到 `R-X`/`RW-` |
| 32 位样本 thunk 高位置位仍按名字解析 | 误把 0x80000000 当普通数值 | 先判最高位，再读低 16 位序号 |
| 导出函数名对不上实现 | 忘了 `Base` 序号偏移或转发器 | `NameOrdinals[i] + Base` 定位 EAT，检查 EAT 值是否落在导出目录内 |
| `.NET` 样本当原生分析 | 忽略 COM 描述符与 `_CorExeMain` | 查目录 14，改用 IL 反编译器 |

## 进阶方向

- 内核映像与驱动：`IMAGE_SUBSYSTEM_NATIVE`、`DriverEntry`、`IRP` 分发，手工映射器需处理 `MmImageLoadEvents` 类似的回调语义。
- CFG/CET 缓解：x64 CFG 的合法目标表、Intel CET 的 shadow stack 与 `endbr64`（`f3 0f 1e fa`）对 ROP/JOP 的影响。
- 加壳器实现细节：压缩壳的 aPLib/LZMA 变体、虚拟化壳的 handler 表与字节码解释器结构。
- 与符号结合：PDB 缺失时用 FLIRT 签名或 `.pdata` 边界恢复函数划分（见 PDB 篇）。
- 跨平台加载器：自己实现一个最小 PE 加载器，是理解 Windows 加载语义最有效的方式。

## 参考来源

- [Microsoft PE Format Specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [winnt.h 结构定义（Windows SDK）](https://learn.microsoft.com/en-us/windows/win32/api/winnt/)
- [corkami pe101 图解](https://github.com/corkami/pics/blob/master/binary/pe101/pe101.pdf)
- [pefile 文档](https://pefile.readthedocs.io/en/latest/)
- [LIEF PE 文档](https://lief.re/doc/latest/formats/pe/index.html)
- [radare2 book](https://book.rada.re/)
- [x64dbg 文档](https://help.x64dbg.com/en/latest/)
- [Scylla 导入表修复工具](https://github.com/NtQuery/Scylla)

以上 URL 均访问于 2026-12-05。
