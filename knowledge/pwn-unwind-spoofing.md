---
title: "CTF Pwn - 栈展开伪造"
categories: ["pwn"]
topics:
  - "RUNTIME_FUNCTION 与 .pdata 契约"
  - "UNWIND_INFO 位域与 unwind code 语义"
  - "代理函数篡改（BYOUD）"
  - "隐藏距离与 TEB StackBase 扫描"
  - "双展开器差异与完整性检测"
signals:
  - ".pdata 里的 RUNTIME_FUNCTION 数量与干净副本不一致"
  - "UNWIND_DATA 指针落在 .rdata 之外或跨页边界"
  - "某个代理函数的 CountOfCodes 比编译期预期多 1"
  - "展开器经过代理函数时整段栈被跳过"
  - "dbghelp 与 OS 展开器结论不同（一个截断、一个完整）"
  - "异常目录大小被改（+0x0C 或整表重定向）"
  - ".pdata/.xdata 页权限被改为可写，或大小被缩小"
load_when: "需要理解或复现'栈看起来正常但整段被隐藏'时加载，或需要判断 .pdata 是否已被篡改"
---
# CTF Pwn - 栈展开伪造
> **适用版本**：x64 Windows 的 `RUNTIME_FUNCTION` / `UNWIND_INFO` 契约自 Vista 起稳定；`.pdata` 篡改在 BYOUD（Black Hat Europe 2025）中系统化；CET 环境下成为主要路线
> **最后更新**：2026-12-14
> **覆盖**：unwind 数据结构与展开算法、四类篡改变体、隐藏距离计算、双展开器差异、完整性与页权限检测
> **参考**：x64 exception handling、RtlInstallFunctionTableCallback、BYOUD、UnwindInspector、影子栈交叉验证
> **边界**：调用栈合成与 desync 见 `pwn-callstack-spoofing.md`，CFG/XFG 对间接调用的校验见 `pwn-windows-cfg-bypass.md`，处理器链改写见 `pwn-windows-seh-overwrite.md`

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

栈展开伪造的判据全部落在"元数据"上：栈内容可以是假的，但 `.pdata` 与 `.xdata` 的字节错一处就露。

- 看到某代理函数（如 `NdrServerCall2`、`InitOnceRunOnce`）的 `CountOfCodes` 比同源编译产物大 1 → 意味着有人追加了一条 unwind code → 下一步：与干净副本逐字节 diff 该 `UNWIND_INFO`。
- 看到 `SizeOfProlog` 恰好是 7 且指令是 `add rsp, imm32` → 意味着追加项是 `UWOP_ALLOC_LARGE` 的 7 字节形态，专门用来"吃掉"一段栈 → 下一步：算 `imm32/8` 得到被隐藏的距离。
- 看到 `Flags` 从 `UNW_FLAG_EHANDLER` 变成 `UNW_FLAG_UHANDLER` → 意味着只有一个语言处理器，异常展开会绕过用户处理器 → 下一步：检查是否影响 `__except` 路径。
- 看到 `UNWIND_DATA` 的 RVA 指向 `.rdata` 之外的节 → 意味着条目被重定向（offset hijacking）→ 下一步：查目标地址处是否有合法 `UNWIND_INFO` 头部。
- 看到异常目录大小被改（典型 +0x0C）→ 意味着新增了一个 `RUNTIME_FUNCTION`（runtime function injection）→ 下一步：找它指向的代码区间，通常是 shellcode。
- 看到 `.pdata`/`.xdata` 页权限是 `PAGE_READWRITE` 或 `PAGE_NOACCESS` → 意味着篡改或强制 miss（后者用于让展开器"查不到"）→ 下一步：与文件镜像对比页属性。
- 看到 `dbghelp` 的 `StackWalk64` 输出截断，而 `RtlVirtualUnwind` 能走完 → 意味着动态条目只对 OS 展开器可见 → 下一步：确认是 JIT 场景还是 `.pdata` 被改。
- 看到线程栈上"少了一段"但 `RSP` 连续 → 意味着某帧的 unwind 数据把 `RSP` 直接推过整段 → 下一步：定位那一帧的 `UNWIND_INFO`。
- 看到 `LdrpInvertedFunctionTable` 里某模块 `ImageSize` 被缩小 → 意味着用"看不见模块"来让查找失败 → 下一步：与 `PEB->Ldr` 的模块大小交叉核对。
- 看到 `RtlAddFunctionTable` 或 `RtlInstallFunctionTableCallback` 被调用 → 意味着动态代码自己注册了展开数据，`.pdata` 里没有 → 下一步：看注册的地址范围与回调返回值。
- 看到同一份二进制在两台机器上展开结果不同 → 意味着 fast-path 缓存状态不同（基址/异常目录大小缓存）→ 下一步：清缓存后复测，别急着下结论。

## 核心知识点

### RUNTIME_FUNCTION 与异常目录契约
- 每个 `RUNTIME_FUNCTION` 是 12 字节：`BeginAddress`、`EndAddress`、`UnwindData`，全部是相对映像基址的 RVA，且按 `BeginAddress` 升序排列。
- 数组本身位于 `.pdata`（异常目录，数据目录索引 3），必须 DWORD 对齐；展开器用二分查找定位函数。
- `UnwindData` 指向 `UNWIND_INFO`（通常位于 `.xdata`），极简情况下可以与 `RUNTIME_FUNCTION` 相邻，官方给出的最小 unwind 数据是 8 字节。
- 找不到条目时按 leaf 函数处理：`[RSP]` 即返回地址、`RSP += 8`；这条兜底规则是"删条目"类篡改能生效的前提。
- 动态生成的代码必须用 `RtlAddFunctionTable` 或 `RtlInstallFunctionTableCallback` 注册，否则异常处理与调试都不可靠。
- 回调表的 `TableIdentifier` 低 2 位必须置位（常见写法 `BaseAddress | 0x3`），回调按地址返回对应 `RUNTIME_FUNCTION`；与代码生成器共用时要注意死锁。
- 模板化或一次性生成的代码适合 `RtlAddFunctionTable`；需要按需计算的场景用回调表。

### UNWIND_INFO 位域与 unwind code 语义
- 头部 4 字节：`Version:3`（当前为 1）、`Flags:5`、`SizeOfProlog`、`CountOfCodes`、`FrameRegister:4`、`FrameOffset:4`。
- `Flags`：`UNW_FLAG_EHANDLER 0x01`、`UNW_FLAG_UHANDLER 0x02`、`UNW_FLAG_CHAININFO 0x04`。
- 头部之后是 `UNWIND_CODE` 数组：`CodeOffset` + `UnwindOp:4` + `OpInfo:4`；数组按 prolog 偏移降序排列，`CodeOffset` 等于该指令结束偏移 + 1。
- 常用操作：`UWOP_PUSH_NONVOL 0`（1 槽）、`UWOP_ALLOC_LARGE 1`（2–3 槽，opinfo 0 时下一槽存 size/8，opinfo 1 时两槽存未缩放值）、`UWOP_ALLOC_SMALL 2`（1 槽，size = opinfo*8 + 8）、`UWOP_SET_FPREG 3`、`UWOP_SAVE_NONVOL 4`（2 槽）、`UWOP_SAVE_NONVOL_FAR 5`（3 槽）、`UWOP_SAVE_XMM128 8`（2 槽）、`UWOP_SAVE_XMM128_FAR 9`（3 槽）、`UWOP_PUSH_MACHFRAME 10`。
- 数组之后可选：若有 `EHANDLER`/`UHANDLER` 则跟一个 ULONG 异常处理器地址（可有处理器专属数据）；若是 `CHAININFO` 则跟 3 个 ULONG 指向父 `UNWIND_INFO`。
- `CHAININFO` 要求清空 `EHANDLER`/`UHANDLER`，且帧寄存器、固定栈大小与主项一致；否则展开器行为未定义。
- MASM 的 `PROC FRAME`、`.PUSHREG`、`.ALLOCSTACK`、`.SETFRAME`、`.SAVEREG`、`.SAVEXMM128`、`.PUSHFRAME`、`.ENDPROLOG` 就是这些数据的源码级写法，且必须位于函数前 255 字节内。

### 展开算法：leaf、prolog、epilog 与链式
- 给定 `RIP`：先查 `RUNTIME_FUNCTION`；查不到 → 按 leaf：`[RSP]` 是返回地址，`RSP += 8`，继续。
- 查到后在 prolog 内（距函数起点 ≤ `SizeOfProlog`）：扫描 unwind code，找到第一条 `CodeOffset ≤ 当前偏移` 的项，撤销其余项（模拟"prolog 已执行部分"）。
- 查到但在 epilog 内：按指令流匹配合法 epilog 的尾部，模拟剩余部分，再撤销 unwind 数组。
- 两者都不是：若有语言处理器则先调用它，然后撤销 unwind 数组并继续；否则直接撤销并继续。
- `RSP` 的推进量等于"所有已执行 unwind code 的总和"；这就是伪造者必须让 `SizeOfProlog` 与 alloc 项一致的原因。
- 链式信息：走到数组末尾后按 `CHAININFO` 链接到父项，直到 `CHAININFO` 清零；多重 shrink-wrapping 会产生多级链。
- 这套算法意味着：只要"看起来"合法的 meta 存在，展开器不会再校验它是否真是编译器生成的。

### 四类篡改：代理函数、注入、复用、JIT
- 代理函数篡改（BYOUD 主路线）：直接改已有函数的 `UNWIND_INFO`，让展开器把一段合法栈"归并"掉，使栈看起来短了一截。
- 具体四步：`CountOfCodes + 1`、`SizeOfProlog` 设为 7（`add rsp, imm32` 形态）、把 `UWOP_ALLOC_SMALL` 改成 `UWOP_ALLOC_LARGE` 并把 `size/8` 写进下一个缩放槽、`Flags` 置为 `UNW_FLAG_UHANDLER` 让展开器按新数据还原。
- offset hijacking：改 `RUNTIME_FUNCTION.UnwindData`，让它指向同一张表里的另一项，复用别人的合法 unwind 数据。
- runtime function injection：把 `RUNTIME_FUNCTION` 追加进异常目录，覆盖面可以是"节页对齐空隙里的 shellcode"，也可以是直接改现有项的 `begin`/`end`。
- runtime function reuse：复用已有条目，不动表，只让目标地址落在既有区间内。
- JIT edition：用 `RtlAddFunctionTable` 给动态代码注册条目，`.pdata` 里看不到任何改动。
- 四类的共同点是"改元数据而非改栈"；差别在可见面：前两类改 `.pdata`/`.xdata` 字节，后两类改注册路径。

### 隐藏距离与 TEB StackBase
- 要隐藏多长，由"从当前 `RSP` 到栈基"的距离决定；栈基在 `TEB` 的 `StackBase`（x64 为 `gs:[08h]`）。
- 典型算法：从 `RSP` 向 `StackBase` 逐 8 字节扫描，找第一个 `BaseThreadInitThunk` 的返回地址，二者之差就是"合法帧区"的大小。
- 为什么找它：`BaseThreadInitThunk` 是线程栈上最稳的锚点，任何正常线程栈在末尾都有它。
- 得到距离后，`UWOP_ALLOC_LARGE` 的 `size/8` 就取这个值；`imm32` 形态受 32 位限制，隐藏距离不能超过 4GB（实际远小于此）。
- 隐藏距离过大会直接被页边界暴露：`RSP` 一旦越过栈提交区，下一次访问就缺页。
- 隐藏距离过小则"隐藏不彻底"：真实帧还留在可见区间内，检测器照常能看到。
- 校准方式：改完后跑一次展开，确认链尾正好落在 `BaseThreadInitThunk` 之后。

### 双展开器差异与完整性检测
- `dbghelp` 侧：`StackWalk64` + `SymFunctionTableAccess64` 使用内部模块库与缓存过的 `.pdata`，对动态条目不敏感 → 栈被截断。
- OS 侧：`RtlVirtualUnwind` 走 `RtlLookupFunctionEntry` → `RtlpxLookupFunctionTable`（已加载模块）→ 未命中再查动态条目 `RtlpLookupDynamicFunctionEntry` → 覆盖更全。
- `RtlLookupFunctionEntry` 有 fast path：缓存"模块基址 + 异常目录大小"，因此只要缓存里的尺寸没变，就不会做全表查找。
- 三条强制 miss 的手法：清掉 fast path 缓存里的尺寸、缩小 `LdrpInvertedFunctionTable` 中该模块的 `ImageSize`、把 `.pdata` 置 `PAGE_NOACCESS`。
- 强制 miss 的后果是"展开器认为这个模块没有异常数据"→ 按 leaf 处理 → 栈被"合法地"截断。
- 检测侧的核心是 diff：`UnwindInspector` 与干净副本比对四项——`RUNTIME_FUNCTION` 数量、`UNWIND_DATA` 地址、`begin`/`end` 偏移、`UNWIND_DATA` 内容。
- 完整性监控还应覆盖 `.pdata`/`.xdata`/`.rdata` 的页权限变化；这三处正常进程里永远只读。
- 影子栈交叉验证：CET 下主栈被伪造时，影子栈仍存真实返回地址，两者不一致即高置信（工具 `ShadowStackWalk`）。
- JIT 场景的注意点：shellcode 在所有模块范围之外时，`dbghelp` 查不到会回退到 `RtlLookupFunctionEntry` 命中动态表，栈能正确展开，但帧没有符号——这是"符号问题"不是"展开问题"。

### 时效性：当前版本窗口与失效分层
- 2020 前：`.pdata` 篡改多用于反调试与"让栈看起来短"，工具化程度低 → 条件可用但脆弱。
- 2021 起：CET 影子栈逐步部署，改返回地址路线失效，`unwind` 元数据成为"不经过 `RET`"的主要出口 → 当前主路线。
- 2023–2024：`dbghelp` 与 OS 展开器的差异被系统整理，检测器开始同时跑两条管线 → 单一展开器上的"干净"不再有意义。
- 2025（BYOUD，Black Hat Europe 2025）：四类变体与 JIT 版本被系统化，并给出 `UnwindInspector` 的四项 diff → 篡改的"工程成本"下降、检测成本同步下降。
- 2025-12：Moonwalk++ 把"被隐藏帧区内用 ROP 改权限/加密"补齐，说明元数据篡改与栈清洗正在合流。
- 已封堵对照：只改栈不改元数据（第 31 篇）在 CET 下失效；反过来，只改元数据不动栈，在未做完整性监控的环境里仍然有效。
- 版本敏感点：`RtlLookupFunctionEntry` 的 fast path 实现与 `LdrpInvertedFunctionTable` 布局随 build 变化，跨版本必须重测。

## 攻击链与解题流程

CTF 里这条链的目标是"让展开器少看到一段栈"，且不破坏正常执行。五步按依赖顺序排列。

### Step 1 · 定位代理函数与它的 .pdata 条目
**目的**：找一个"每次调用都会出现在链上"的函数作为篡改对象，保证效果稳定。
**命令**：
```
dumpbin /unwindinfo C:\Windows\System32\rpcrt4.dll | Select-String -Pattern "NdrServerCall2" -Context 0,3
```
**失败分支**：目标函数没有独立 `RUNTIME_FUNCTION`（被合并或内联）→ 换一个导出函数，或改用 runtime function injection。

### Step 2 · 计算隐藏距离
**目的**：算出从当前 `RSP` 到 `BaseThreadInitThunk` 返回地址的距离，作为 alloc 的 `size/8`。
**命令**：
```c
// 从 RSP 向 TEB.StackBase 扫描，找 BaseThreadInitThunk 的返回地址
uintptr_t *base = (uintptr_t *)__readgsqword(0x08);   // TEB.StackBase
for (uintptr_t *p = (uintptr_t *)_AddressOfReturnAddress(); p < base; ++p) {
    // 命中即得距离，注意按 8 字节对齐扫描
}
```
**失败分支**：扫到 `StackBase` 都没命中 → 当前线程不是由 `BaseThreadInitThunk` 进入的（如线程池），换锚点或直接按栈提交区上限估算。

### Step 3 · 篡改 UNWIND_INFO 四处
**目的**：让展开器按新数据把一段栈"归并"掉。
**命令**：
```c
// 四处修改：CountOfCodes+1、SizeOfProlog=7、ALLOC_SMALL→ALLOC_LARGE、Flags|=UHANDLER
pUnwind->CountOfCodes += 1;
pUnwind->SizeOfProlog = 7;                       // add rsp, imm32 的指令长度
// 原 ALLOC_SMALL 槽位改成 ALLOC_LARGE，并在下一缩放槽写入 size/8
```
**失败分支**：展开器直接崩溃或走飞 → `UNWIND_CODE` 数组越界（`CountOfCodes` 增加后没有对应槽位），或 `CountOfCodes` 与 `SizeOfProlog` 不一致。

### Step 4 · 触发展开并观察
**目的**：确认链确实少了一段，且执行流没被破坏。
**命令**：
```
cdb -p <pid> -c "kn 30; q" > after.txt
# 再与 after.txt 的干净版本对比帧数
```
**失败分支**：链完全没变 → 可能命中了 fast path 缓存（模块基址与异常目录大小未变），需要清缓存或强制 miss 后复测。

### Step 5 · 检测侧自检
**目的**：用检测器视角验证篡改是否可被 diff 出来。
**命令**：
```
python pdata_dump.py C:\Windows\System32\rpcrt4.dll > clean.txt
# 对篡改后的模块副本再跑一次，diff 两项即可
```
**失败分支**：diff 无差异 → 说明改的不是 `.pdata` 而是动态注册表（JIT 路线），换用注册回调表检查。

## 常见变体与绕过

- 代理函数篡改：改 `NdrServerCall2`（发布版常见 `InitOnceRunOnce`）的 `UNWIND_INFO`，让整段栈被归并；失效条件是完整性监控。
- offset hijacking：只改 `UnwindData` 指向同表另一项，字节最少；检测靠"指向地址与函数不匹配"。
- runtime function injection：把条目塞进节页对齐空隙，或直接改现有项 `begin`/`end`；异常目录大小会变化（典型 +0x0C）。
- runtime function reuse：不动表，让目标地址落进既有区间；最难发现，但可用区间受限。
- JIT edition：`RtlAddFunctionTable` 注册动态条目，`.pdata` 干净；检测要看注册 API 与内存归属。
- 强制 miss：`.pdata` 置 `PAGE_NOACCESS` 或缩 `ImageSize`，让展开器"查不到"；副作用是合法异常也走不回来。
- chained 插入：利用 `CHAININFO` 追加父项，改变"数组末尾之后"的行为；要求帧寄存器与固定栈大小一致。
- leaf 化：清掉 `EHANDLER`/`UHANDLER` 并让展开器按 leaf 处理，效果是"函数没有处理器"；会影响真实异常路径。
- 与栈清洗合流：被隐藏帧区内放 ROP 链做权限修改/加密，使"展开少一段"与"内容不可读"同时成立。
- ARM64 变体：`.pdata` 条目与 unwind 编码不同（打包格式），思路一致但工具要重写。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 关键点 |
| --- | --- | --- |
| `dumpbin /unwindinfo` | 打印 `RUNTIME_FUNCTION` 与 unwind code | 最直接的对照来源 |
| `dumpbin /headers` | 看异常目录大小 | 判断是否被注入 |
| `pdata_dump.py`（本文） | 纯 Python 解析 `.pdata` | 无需调试器 |
| WinDbg `!dh` | 看异常目录 RVA/大小 | 与文件头交叉核对 |
| WinDbg `dt nt!_UNWIND_INFO` | 现场解析结构 | 需要符号 |
| `RtlVirtualUnwind` | OS 侧逐帧展开 | 动态条目可见 |
| `StackWalk64` | dbghelp 侧展开 | 与 OS 侧对比 |
| UnwindInspector | 四项 diff 检测 | BYOUD 官方对照工具 |
| `RtlAddFunctionTable` | 给动态代码注册 | JIT 路线入口 |
| `!address` | 看 `.pdata` 页权限 | 只读被改即可疑 |
| PE-sieve | 检测节区篡改 | 与人工 diff 互补 |
| `ShadowStackWalk` | 影子栈交叉验证 | CET 下的真相来源 |

下面脚本只读：解析 PE 文件的异常目录，打印 `RUNTIME_FUNCTION` 与解码后的 unwind code，用于与干净副本对比。

```python
# pdata_dump.py —— 只读：解析 PE 的 .pdata 并解码 UNWIND_INFO
import struct
import sys

OPS = {0: "PUSH_NONVOL", 1: "ALLOC_LARGE", 2: "ALLOC_SMALL", 3: "SET_FPREG",
       4: "SAVE_NONVOL", 5: "SAVE_NONVOL_FAR", 8: "SAVE_XMM128",
       9: "SAVE_XMM128_FAR", 10: "PUSH_MACHFRAME"}


def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def parse_sections(data):
    """返回 (异常目录 RVA, 大小, 节表)，全部按文件布局计算。"""
    e_lfanew = u32(data, 0x3C)
    if data[e_lfanew:e_lfanew + 4] != b"PE\0\0":
        raise ValueError("不是 PE 文件")
    coff = e_lfanew + 4
    nsec, opt_size = u16(data, coff + 2), u16(data, coff + 16)
    opt = coff + 20
    dd = opt + (112 if u16(data, opt) == 0x20B else 96)   # PE32+ / PE32
    exc_rva, exc_size = u32(data, dd + 3 * 8), u32(data, dd + 3 * 8 + 4)
    secs, sec_off = [], opt + opt_size
    for i in range(nsec):
        o = sec_off + i * 40
        secs.append((u32(data, o + 12), u32(data, o + 8), u32(data, o + 20), u32(data, o + 16)))
    return exc_rva, exc_size, secs


def rva2off(rva, secs):
    for va, vsize, raw, rsize in secs:
        if va <= rva < va + max(vsize, rsize):
            return raw + (rva - va)
    return None


def dump(data, secs, rva, idx):
    off = rva2off(rva, secs)
    if off is None:
        print(f"[{idx}] RVA {rva:#x} 不在任何节内")
        return
    begin, end, unwind = u32(data, off), u32(data, off + 4), u32(data, off + 8)
    print(f"[{idx}] {begin:#010x}-{end:#010x} unwind={unwind:#x}")
    uo = rva2off(unwind, secs)
    if uo is None:
        return
    ver, sp, cnt, frame = data[uo], data[uo + 1], data[uo + 2], data[uo + 3]
    print(f"      ver={ver & 7} flags={ver >> 3} prolog={sp} codes={cnt} "
          f"frame={(frame >> 4) & 0xF}/{frame & 0xF}")
    for i in range(cnt):
        c = u16(data, uo + 4 + i * 2)
        print(f"      code[{i}] off={c & 0xFF:#04x} op={OPS.get(c >> 8 & 0xF, '?')}"
              f" info={(c >> 12) & 0xF}")


def main(path):
    data = open(path, "rb").read()
    exc_rva, exc_size, secs = parse_sections(data)
    print(f"异常目录 RVA={exc_rva:#x} 大小={exc_size:#x}（{exc_size // 12} 项）")
    for i in range(min(exc_size // 12, 8)):          # 前 8 项足够对照
        dump(data, secs, exc_rva + i * 12, i)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else sys.executable)
```

用法：`python pdata_dump.py <某个 exe/dll>`。把输出与干净副本对比，`异常目录大小`、`unwind` 地址、`codes` 三项任一不同即可疑。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 展开器崩溃 | `CountOfCodes` 与槽位不匹配（越界） | 按 op 的槽位数重算数组长度 |
| 链没变化 | 命中 fast path 缓存（基址+目录大小未变） | 清缓存或换进程复测 |
| 隐藏距离算错 | 锚点不是 `BaseThreadInitThunk` | 打印栈尾地址与 `StackBase` 距离 |
| 合法异常也失效 | `Flags` 只留 `UHANDLER`，`__except` 走不到 | 改回 `EHANDLER` 或两者都留 |
| 修改后第一次正常、第二次崩 | `UNWIND_INFO` 被多处引用（共享） | 先拷贝再改，或换独立函数 |
| 进程启动即崩 | `.pdata` 被置 `PAGE_NOACCESS` 影响正常异常 | 只对目标模块、限定时间窗 |
| `dbghelp` 看不到差异 | 它缓存了旧 `.pdata` | 换 OS 展开器或新进程复测 |
| 32 位目标解析错位 | `.pdata` 条目在 x86 上为 8 字节 | 按 machine 选宽度 |

## 进阶方向

- 研究 `UNWIND_INFO` 共享：编译器常让多个函数指向同一项，篡改前先确认引用计数。
- 把 fast path 缓存行为做成可复现的检测项，而不是当成实现的偶然。
- 关注动态注册表（`RtlpLookupDynamicFunctionEntry`）的内存布局，JIT 路线的检测依赖它。
- 对比 ARM64 的打包 unwind 格式，判断工具链迁移成本。
- 在 CET 环境下把元数据篡改与影子栈交叉验证放在同一时间窗内建模。
- 研究 `CHAININFO` 多级链在 shrink-wrapping 密集代码里的表现，找出"看起来合法"的边界。
- 跟踪 UnwindInspector 的 diff 粒度，评估更小改动（例如只改 `CodeOffset`）的可检测性。
- 把 `.pdata`/`.xdata` 页权限监控做成常驻项，这是成本最低的兜底检测。

## 参考来源

- [x64 exception handling](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)（访问于 2026-12-14）
- [RtlInstallFunctionTableCallback function](https://learn.microsoft.com/en-us/windows/win32/api/winnt/nf-winnt-rtlinstallfunctiontablecallback)（访问于 2026-12-14）
- [Prolog and Epilog (x64)](https://learn.microsoft.com/en-us/cpp/build/prolog-and-epilog)（访问于 2026-12-14）
- [Byoud: Blurring Your Own Unwind Data（2026-03）](https://klezvirus.github.io/posts/Byoud/)（访问于 2026-12-14）
- [klezVirus/byoud](https://github.com/klezVirus/byoud)（访问于 2026-12-14）
- [Finding Truth in the Shadows（Elastic）](https://www.elastic.co/security-labs/finding-truth-in-the-shadows)（访问于 2026-12-14）
- [gabriellandau/ShadowStackWalk](https://github.com/gabriellandau/ShadowStackWalk)（访问于 2026-12-14）
- [R.I.P ROP: CET Internals in Windows 20H1](https://windows-internals.com/cet-on-windows/)（访问于 2026-12-14）
