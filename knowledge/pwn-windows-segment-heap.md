---
title: Windows 10/11 Segment Heap 利用与调试
categories: ["pwn"]
topics:
  - NT Heap 与 Segment Heap 判定
  - _HEAP 与 _SEGMENT_HEAP
  - VS chunk header 编码
  - LFH subsegment 与位图
  - RtlAllocateHeap 分配路径
  - 溢出/UAF/任意释放原语
  - WinDbg !heap 与偏移推导
signals:
  - 附件为 Windows PE，运行在 Win10/11，报错模块在 ntdll
  - 题目给 ntdll.dll/ntdll.pdb 或要求本地复现
  - crash 落在 RtlpHpVsContextAllocateInternal/RtlpHpVsChunkFree
  - checksec 显示 CFG/ASLR/DEP 开启
  - 题目 API 出现 HeapCreate/HeapAlloc/RtlAllocateHeap
load_when: Windows 用户态堆题在 Win10/11 上崩溃于 ntdll!RtlpHp*，或需要判断目标堆是 NT Heap 还是 Segment Heap 时加载。
---

# Windows 10/11 Segment Heap 利用与调试

> **适用版本**: Windows 10 19H1–11 23H2 的用户态堆；内核 Segment Heap 仅作结构对照
> **最后更新**: 2026-11-29
> **覆盖**: NT Heap/Segment Heap 判定、_HEAP/_SEGMENT_HEAP、LFH 与 VS 分配器、chunk header 编码、溢出/UAF/任意释放、WinDbg !heap、偏移推导与 CTF 利用链
> **参考**: 见文末「参考来源」

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 附件是 `.exe`，题目说明“Windows 10/11”，崩溃栈里出现 `ntdll!RtlpHpVsContextAllocateInternal`、`RtlpHpVsChunkFree`、`RtlpHpLfhContextAllocate`：目标几乎肯定是 Segment Heap。
- 崩溃在 `ntdll!RtlpAllocateHeap`、`RtlpFreeHeap`、`RtlpInsertFreeBlock`：更可能是 NT Heap（含 LFH）。
- 题目给 `ntdll.dll`/`.pdb`，或要求“本机复现”：偏移必须以目标 build 的符号为准，不能照抄博客。
- `checksec`/`winchecksec` 显示 CFG、ASLR、DEP 全开：先想泄露与数据-only，不要直接跳 shellcode。
- 题目 API 出现 `HeapCreate`/`HeapAlloc`/`RtlAllocateHeap`：先确认它建的是私有堆还是默认堆，二者可能分别是 Segment/NT。

### 5 分钟检查清单

```text
0:000> lm m ntdll
0:000> !heap
0:000> !heap -s
0:000> dt ntdll!_HEAP
0:000> dt ntdll!_SEGMENT_HEAP
0:000> dt ntdll!_HEAP_VS_CHUNK_HEADER
0:000> x ntdll!RtlpHpHeapGlobals
```

```bash
# 静态侧
rabin2 -I chall.exe
winchecksec chall.exe
# 找堆 API 交叉引用
rabin2 -i chall.exe | grep -i heap
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| `!heap` 输出类型为 `Segment heap` | 走 VS/LFH 子分配器 | 看 `_SEGMENT_HEAP->VsContext/LfhContext` |
| `!heap` 输出类型为 `NT heap` | 走 `_HEAP` + LFH/FreeLists | 看 `_HEAP->FrontEndHeapType` |
| 溢出 0x10 后下一次 free 崩 | 踩到编码后的 VS header | 先泄露 heap key 与 chunk 地址 |
| free 后立即分配拿不回同地址 | VS free tree 按大小/地址排序，不是 LIFO | 用同尺寸批量喷，别假设 LIFO |
| `!heap -triage` 报 LFH 损坏 | LFH 位图/子段被写坏 | 定位 subsegment，检查 bitmap |
| 调试器下行为与直接运行不同 | 调试器/AppVerifier 会禁用 LFH | 以非调试运行的结果为准 |

## 核心知识点

### 1. NT Heap 与 Segment Heap 怎么判定

- `HeapCreate` 返回的 handle 可能是 `_HEAP`（NT Heap）或 `_SEGMENT_HEAP`（Segment Heap）；`RtlAllocateHeap` 先看堆签名再分派。
- Win10 起部分系统进程/应用默认使用 Segment Heap；Win11 更常见，但是否启用取决于进程策略与堆的创建方式，必须用 `!heap` 判定，不能按“Win11 一定是 Segment”假设。
- NT Heap 的核心是 `_HEAP` + `_HEAP_SEGMENT` + `FreeLists` + 可选 LFH；Segment Heap 的核心是 `_SEGMENT_HEAP` + `_HEAP_VS_CONTEXT` + `_HEAP_LFH_CONTEXT` + 大块分配上下文。
- 私有堆与默认堆要分开看：题目自己 `HeapCreate` 的堆可能是 NT，进程默认堆可能是 Segment；两个 handle 的利用手法不同。

### 2. `_HEAP`、`_HEAP_SEGMENT` 与 LFH

- `_HEAP` 关键字段：`Entry`（堆入口）、`Segment`（段链表）、`Flags`/`ForceFlags`（校验位）、`FrontEndHeap`/`FrontEndHeapType`（LFH 或 lookaside）、`FreeLists`、`LockVariable`、`VirtualMemoryThreshold`。偏移随 build 变化，用 `dt ntdll!_HEAP` 取。
- NT Heap 的块头是 `_HEAP_ENTRY`：`Size`、`PreviousSize`、`SegmentIndex`、`Flags`、`UnusedBytes` 等；`Size` 以 8/16 字节为单位编码，`Flags` 含 `BUSY`。
- LFH 是 NT Heap 的前端分配器：小尺寸按 bucket 分配，块来自 `_HEAP_LFH_SUBSEGMENT`；子段用位图管理空闲块，位图被改写可造成重叠分配。
- LFH 的边界：约 16KB 以上的分配不走 LFH；`HEAP_NO_SERIALIZE`、固定大小堆、调试器/Application Verifier 下也不能启用 LFH（官方文档明确）。

### 3. `_SEGMENT_HEAP` 与 VS 分配器

- `_SEGMENT_HEAP` 关键字段：`Signature`、`GlobalFlags`、`UserFlags`、`TotalReserved`、`RtlpHpHeapGlobals`、`VsContext`、`LfhContext`、`LargeAllocContext`、`MemoryLimit`；用 `dt ntdll!_SEGMENT_HEAP` 取实际偏移。
- `_HEAP_VS_CONTEXT`：`FreeChunkTree`（按大小组织的空闲树）、`SubsegmentList`、`DelayFreeContext`、`BackendCtx`、`Callbacks`、`Config`；用户态 `EnableDelayFree` 通常为 0，free 一般立即处理（需实测）。
- `_HEAP_VS_CHUNK_HEADER`：在用户数据前，字段含 `UnsafeSize`、`UnsafePrevSize`、`Allocated`、`EncodedSegmentPageOffset`、`UnusedBytes`；header 大小常见 0x10（32 位可能 0x8），以 `dt` 为准。
- 分配：`RtlpHpVsContextAllocateInternal` 在 `FreeChunkTree` 找最合适块；找不到就向 backend 申请子段；大块可能拆分，余块回树；请求小于块时把未用字节写进块尾。
- 释放：校验 header 的 `Allocated` 与子段 signature，读 `UnusedBytes` 还原用户大小，插入 free tree，再与相邻块 `RtlpHpVsChunkCoalesce` 合并；合并会校验红黑树父子关系，写坏链接会崩。
- 大块：超过 VS 上限走 large allocation，通常是独立的 `_HEAP_LARGE_ALLOC_DATA`/虚拟内存路径，和 VS 的利用手法不同。

### 4. VS header 编码与偏移推导

- VS header 不是明文：常见编码为 `encoded = field ^ chunk_address ^ heap_key`，其中 `heap_key` 来自 `RtlpHpHeapGlobals`；`EncodedSegmentPageOffset` 也参与地址混淆。具体异或顺序/字段宽度随 build 变化（需实测）。
- 因此盲目溢出 0x10 字节改 `UnsafeSize` 通常会立刻崩；必须先泄露 chunk 地址与 heap key，或改打不编码的 LFH 元数据/用户数据。
- 推导步骤：

```text
0:000> dt ntdll!_HEAP_VS_CHUNK_HEADER 0xADDR-0x10
0:000> dt ntdll!_SEGMENT_HEAP
0:000> dt ntdll!RtlpHpHeapGlobals
0:000> !heap -x 0xADDR
0:000> !heap -p -a 0xADDR
```

- `!heap -x` 找包含地址的块；`!heap -p -a` 在页堆模式下给分配栈；`!heap -triage` 是官方文档中唯一能验证 LFH 破坏的方式。
- 没有符号时：用 `lm` 取 ntdll 版本，加载 Microsoft 符号服务器；仍无符号则用 `!heap` 输出与已知字段模式做差分，标“仅推测”。

### 5. 可打的原语与检查点

| 原语 | 目标 | 关键检查 | 失败表现 |
|---|---|---|---|
| 线性溢出 | 下一个 VS header / LFH 子段 | header 编码、`Allocated`、子段 signature | free 时 `RtlpHpVsChunkCoalesce` 崩 |
| UAF 写 | 已 free 的 VS chunk | free tree 节点是否已被复用 | 写到树节点，下一次分配崩 |
| 任意 free | 伪造 chunk 指针 | header 编码、`Allocated=1`、子段 signature | `RtlpHpVsChunkFree` 校验失败 |
| 改 LFH bitmap | 相邻 subsegment | bitmap 与 `BlockCount` 一致 | `!heap -triage` 报 LFH 损坏 |
| 大块重叠 | large allocation 元数据 | 页对齐、size 字段 | 直接 AV |

- 任意 free 的常见目标是让一个“可写对象”与“目标对象”重叠；不要一上来就改函数指针，CFG 会拦间接调用。
- 数据-only 路线优先：改 token/权限字段、改对象长度/指针、改 `PipeAttribute`/文件对象字段，绕过 CFG。

## 攻击链与解题流程

### Step 1：判定堆类型与目标对象

```text
0:000> !heap
0:000> !heap -s
0:000> dt ntdll!_SEGMENT_HEAP <heap_addr>
```

前提：能附加调试器；失败分支：反调试/远程无 WinDbg，改用本地同 build 复现 + ETW/日志。记录 heap handle、`VsContext`、`LfhContext`，不要只记一个地址。

### Step 2：复现漏洞并 groom

```python
import ctypes
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
k32.HeapCreate.restype = ctypes.c_void_p
k32.HeapAlloc.restype = ctypes.c_void_p
k32.HeapAlloc.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_size_t]
k32.HeapFree.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
h = k32.HeapCreate(0, 0, 0)
# 先 !heap 确认该 handle 是 Segment；0x300 用于避开小尺寸 LFH（阈值需实测）
ptrs = [k32.HeapAlloc(h, 0, 0x300) for _ in range(0x200)]
# 释放中间一段，制造空洞；VS 空闲树按大小/地址组织，不是 LIFO
for p in ptrs[0x80:0x100]:
    k32.HeapFree(h, 0, p)
```

前提：题目允许调用 heap API；失败分支：分配被 LFH 接管（尺寸太小），换 0x200–0xfe0 的尺寸或先耗尽 LFH bucket。

### Step 3：泄露 heap key 与 chunk 地址

- 先用 UAF/越界读读回一个仍 allocated 的 VS header，反推 `chunk_addr ^ heap_key`；或用题目给的任意读读 `RtlpHpHeapGlobals`。
- 若拿不到 key，改打 LFH：LFH 用户数据/位图不含 VS 编码，溢出到相邻子段更可控（需实测目标 build 布局）。
- 失败分支：读回全 0 或乱码，说明读到的是 free chunk 的树节点而非 header；先确认对象状态。

### Step 4：构造重叠或改元数据

```text
# 目标：让 chunk A 与 chunk B 重叠
# 1) 溢出 A 的 UnusedBytes/Size（需先编码）
# 2) free A，让 coalesce 把 B 并入
# 3) 重新分配，返回覆盖 B 的块
```

前提：溢出长度足够到下一个 header；失败分支：coalesce 校验树关系失败，改为只改用户数据、不碰树。

### Step 5：触发与提权

- 数据-only：改对象指针/长度，读任意地址，找 token 或回调表；CFG 下只能跳合法函数。
- 控制流：若必须劫持函数指针，先找 CFG 合法目标（`__guard_dispatch_icall` 允许的函数），或改 `PipeAttribute` 等数据对象。
- 验证：在 `RtlpHpVsChunkFree`、`RtlpHpVsChunkCoalesce`、目标函数下断点，确认参数与写值。

### Step 6：稳定性

- 同一 exp 连跑 20 次统计成功率；记录堆布局随机化（Segment Heap 的 bucket/子段分配）影响。
- 失败分支：命中率低就增大 groom 数量、固定线程、关闭调试器；崩溃在 header 解码说明 key/地址算错。

## 常见变体与绕过

- **NT Heap + LFH**：目标不是 Segment；打 `_HEAP_ENTRY` 的 `Size/Flags` 或 LFH 位图，注意 `_HEAP_ENTRY` 的 size 编码单位。
- **Segment Heap 的 LFH 子分配器**：小尺寸走 LFH，溢出目标是 `_HEAP_LFH_SUBSEGMENT` 的位图/块计数，而不是 VS header。
- **32 位/WOW64**：指针 4 字节，header 可能 8 字节，编码与对齐都不同；不要用 x64 偏移。
- **调试器/Page Heap**：`gflags /p /enable chall.exe /full` 会改变分配路径；利用时用非页堆，验证时再用页堆。
- **内核 Segment Heap**：`RtlpHpVsContext*` 同名但结构/阈值不同（内核 `PageAlignLargeAllocs` 默认 1、`EnableDelayFree` 默认 1），不能把用户态偏移套到内核。
- **CFG**：间接调用只允许合法目标；优先数据-only，或找 `__guard_dispatch_icall_fptr` 可达的 vfgadget。

## 工具与脚本模板

### WinDbg 常用命令

```text
!heap
!heap -s
!heap -x 0x41414141
!heap -p -a 0x41414141
!heap -flt s 0x100
!heap -triage
dt ntdll!_HEAP
dt ntdll!_SEGMENT_HEAP
dt ntdll!_HEAP_VS_CHUNK_HEADER
dt ntdll!_HEAP_LFH_SUBSEGMENT
ba e 1 ntdll!RtlpHpVsContextAllocateInternal
ba e 1 ntdll!RtlpHpVsChunkFree
```

### 最小 ctypes 复现

```python
import ctypes
k32 = ctypes.WinDLL('kernel32', use_last_error=True)
h = k32.HeapCreate(0, 0, 0)
p = k32.HeapAlloc(h, 0, 0x300)
print(hex(p))
k32.HeapFree(h, 0, p)
```

### 偏移自检脚本（需实测）

```python
# 在目标进程内读 ntdll 导出，配合 WinDbg dt 使用
import ctypes
ntdll = ctypes.WinDLL('ntdll')
# RtlpHpHeapGlobals 不是导出符号，需符号或模式扫描
# 仅作占位，不要在未验证时硬编码偏移
```

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 假设 Win11 默认 Segment | 实际 `!heap` 是 NT | 每个 heap 单独 `!heap` 判定 |
| 把内核 VS 偏移套用户态 | 解码后字段全错 | `dt ntdll!_HEAP_VS_CHUNK_HEADER` 实读 |
| 忽略 header 编码 | 改 size 后 free 崩 | 先泄露 chunk 地址与 heap key |
| 用 LIFO 预期 free tree | 重分配地址不对 | VS 空闲树按大小/地址组织，批量同尺寸喷 |
| 调试器下 groom | 行为与直接运行不同 | 非调试复现，页堆只用于验证 |
| 溢出长度算错 | 只踩到用户数据 | `!heap -x` 找块，确认 header 与 data 边界 |
| `_HEAP_ENTRY` size 单位 | 改大/改小越界 | 用 `dt` 与 `!heap -p -a` 对照 |

## 进阶方向

- LFH 位图重叠：精确控制 `BlockBitmap` 与 `BlockCount`，制造两个句柄指向同一块。
- VS free tree 的节点伪造：在 `RtlpHpVsChunkCoalesce` 的父子校验下构造合法树关系，做受限任意写。
- Segment Heap 随机化：统计子段/桶分配规律，做稳定 groom。
- 与 CFG/COOP 结合：伪造对象 + vfgadget，绕过 CFG 且不碰返回地址（参见 CET/COOP 文件）。

## 参考来源

- [Windows Segment Heap: VS Allocator（内核）](https://mrt4ntr4.github.io/winheapbook/04-variable-size-allocation.html) — 访问于 2026-11-29
- [WinHeap 利用技术（内核）](https://mrt4ntr4.github.io/winheapbook/09-exploitation-techniques.html) — 访问于 2026-11-29
- [WinDbg !heap 命令](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-heap) — 访问于 2026-11-29
- [Windows Heap Functions](https://learn.microsoft.com/en-us/windows/win32/memory/heap-functions) — 访问于 2026-11-29
- [Low Fragmentation Heap](https://learn.microsoft.com/en-us/windows/win32/memory/low-fragmentation-heap) — 访问于 2026-11-29
- [HeapCreate](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapcreate) — 访问于 2026-11-29
- [HeapAlloc](https://learn.microsoft.com/en-us/windows/win32/api/heapapi/nf-heapapi-heapalloc) — 访问于 2026-11-29
