---
title: "CTF Reverse - Transacted Hollowing 事务镂空"
categories: ["reverse"]
topics:
  - "TxF 事务与事务化文件"
  - "SEC_IMAGE 映射与加载器时序"
  - "镂空、映射与回滚的顺序"
  - "与 Process Hollowing/Herpaderping 的差异"
  - "事务与节的检测面"
signals:
  - "样本导入 CreateTransaction、CreateFileTransactedW、RollbackTransaction 与 NtCreateSection/NtMapViewOfSection"
  - "进程以 CREATE_SUSPENDED 创建后原映像被 NtUnmapViewOfSection 卸载"
  - "内存中 MEM_IMAGE 类型的区域带有映射文件名，但该路径在磁盘上打不开"
  - "PEB 模块列表里没有该映像，base 处却有完整 PE 头与节"
  - "ETW 的 Kernel-TransactionManager 提供者出现事务创建与回滚事件"
  - "卷根 $TxfLog 目录的访问时间变化，但找不到对应载荷文件"
  - "Procmon 中文件操作带事务化标志，且随后同一路径不再存在"
  - "Sysmon 7 里缺少该映像的 image load 事件，但进程内确实有它的代码"
load_when: "样本导入 TxF 与节映射 API，或内存现场出现“映像文件名打不开、模块列表缺失”的异常时，需要还原事务镂空的完整时序、判断当前构建上 TxF 是否仍可用、以及如何取证与验证时加载本文。"
---

# CTF Reverse - Transacted Hollowing 事务镂空

> **适用版本**：Windows 10 22H2 (19045)、Windows 11 23H2 (22631) 与 24H2 (26100)、Server 2019/2022；仅本地 NTFS 卷可用，ReFS 与 SMB 远端不支持
> **最后更新**：2026-12-14
> **覆盖**：TxF 事务化文件、`SEC_IMAGE` 节的创建与映射、镂空时序、回滚后的内存/磁盘残留、检测与取证；不覆盖通用进程镂空与模块覆盖的完整实现
> **参考**：Microsoft Learn《Transactional NTFS》《Deprecation of TxF》《NtCreateSection》《NtMapViewOfSection》、MITRE ATT&CK T1055.012
> **边界**：经典 Process Hollowing 的卸载/写入/改上下文流程见 `knowledge/misc-windows-process-hollowing.md`；把载荷覆盖进已加载合法模块的时序见 `knowledge/misc-windows-module-stomping.md`；本文只讲“事务节 + 映射”这条与磁盘无落地的路线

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

事务镂空的独特之处是“内存里有映像、磁盘上没有文件”。Triage 要同时从导入表、内存映射类型和事务子系统三条线取证，任何一条单独看都会误判。

- **导入表同时出现 TxF 与节映射两组 API** → 极可能在做事务节注入；只看 `NtMapViewOfSection` 会把它误认成普通节注入 → `dumpbin /imports sample.exe | findstr /i "Transaction Transacted CreateSection MapViewOfSection UnmapViewOfSection"`。
- **`CreateProcess` 带 `CREATE_SUSPENDED`，随后对目标调用 `NtUnmapViewOfSection`** → 经典“先腾出映像基址再映射”的前奏；事务路线与普通镂空共用这一步 → 在 Procmon 里看进程创建后紧邻的 `Process Profiling`/内存操作，或用 API Monitor 下断。
- **内存区域的 `Type` 是 `MEM_IMAGE`，但 `GetMappedFileName` 返回的路径 `CreateFile` 失败** → 事务镂空最硬的证据：内核认为它是文件映射，文件系统里却没有这个文件 → 用本文工具节的脚本扫一遍目标进程的 `MEM_IMAGE` 区域，逐个尝试打开映射路径。
- **PEB 模块列表里找不到该基址对应的模块** → 映像是直接 `NtMapViewOfSection` 进来的，没走 loader 的模块登记，因此 `LDR` 链表里没有它 → WinDbg `!peb` 与 `lm` 对比基址；pe-sieve 也会报“模块外映像”。
- **Sysmon 7 缺少该映像的 image load 事件** → 同上，`LdrLoadDll` 没参与，映像加载事件自然没有；这既是检测缺口也是异常信号 → 用 4687/映像加载审计或内存工具补证。
- **ETW 的 `Microsoft-Windows-Kernel-TransactionManager` 出现事务创建与回滚** → KTM 在事务生命周期上的事件比文件系统事件更早、更稳 → `wpr -start` 时加载该提供者，或直接用 Procmon 看事务类操作。
- **卷根 `$TxfLog` 目录有活动** → 该卷上有 TxF 事务；但日志不保留可直接还原的文件内容，别指望从日志里抠出载荷 → `fsutil transaction list` 看当前活动事务，`dir C:\$TxfLog` 看是否存在。
- **Procmon 里 `CreateFile` 带 transacted 标志，且路径随后消失** → 事务化打开 + 回滚的典型形态；注意 Procmon 的列名随版本变化，按“事务/Transacted”关键字过滤更稳 → 过滤 `Operation is CreateFile` 并搜索 `Transacted`。
- **目标进程句柄表里有指向匿名文件的 Section 句柄** → 事务节在进程里表现为 section 对象，句柄页能看到它没有普通文件路径 → System Informer 的句柄页按类型 `Section` 过滤。
- **磁盘全盘找不到载荷文件，但内存里有完整可执行 PE** → 排除“落地后删除”（会有删除痕迹与 USN 日志），优先怀疑事务/内存加载 → 比对 `$UsnJrnl` 与内存映像哈希，找不到创建记录即支持事务结论。

## 核心知识点

### TxF 的三件套：事务、事务化文件、可回滚的命名空间

TxF（Transactional NTFS）把文件操作包进内核事务管理器（KTM）的事务里：`CreateTransaction` 拿到事务句柄，`CreateFileTransactedW` 以事务上下文打开/创建文件，之后所有写入都只在该事务的视图里可见；`CommitTransaction` 落盘，`RollbackTransaction` 丢弃。对注入的意义在于：

- 事务里创建的文件在提交前**不在正常命名空间中可见**，回滚后连目录项都不留，磁盘扫描与“落地后删除”的取证路径都失效。
- 事务化文件仍是一个真正的文件对象，可以正常 `NtCreateSection`——这是整条链的枢纽：文件不可见，但它的节可以被映射。
- 事务绑定卷：只对本地 NTFS 生效，ReFS 不支持，SMB 远端被明确限制。这意味着该技术在云原生/网络盘环境里天然不可用。
- KTM 是内核组件，事务生命周期有独立遥测（`Microsoft-Windows-Kernel-TransactionManager`），比文件系统层的事件更难被样本规避。

关键调用序列是 `CreateTransaction` → `CreateFileTransactedW` → 写入 PE 内容 → `NtCreateSection(SEC_IMAGE)`。注意最后一步必须用**事务化文件句柄**，用普通 `CreateFile` 打开同一路径会得到“文件不存在”。

### 从文件句柄到镜像节：NtCreateSection 的 SEC_IMAGE 路径

`SEC_IMAGE` 告诉内核“把这个文件按 PE 映像展开成节”，而不是当普通数据文件映射。几个约束决定了这条链能不能走通：

- 文件句柄需要读与执行权限（`GENERIC_READ | GENERIC_EXECUTE`），否则 `NtCreateSection` 返回拒绝访问。
- 节创建时内核会解析 PE 头、校验节表；文件不是合法 PE 或节对齐异常会直接失败，这是“写进去但建节失败”的主因。
- 映像节的保护属性由 PE 节表决定，`NtMapViewOfSection` 传入的 `Protect` 对映像节基本不起作用；映射后各节按 `.text` 可执行、`.data` 可写的原始属性出现。
- **映像按首选基址映射**：直接 `NtMapViewOfSection` 不经过 loader，不会做重定位。所以载荷的首选基址必须与目标进程腾出来的基址一致（64 位 EXE 常见 `0x140000000`），否则要么映射冲突，要么绝对地址全错。
- 导入表也不会被自动解析：正常加载时由 loader 填 IAT，直接映射不会。这正是“必须在 loader 运行前完成映射”的原因（见下一节）。

对一个已经跑起来的进程做同样的事，得到的是一张 IAT 全空的映像，调用第一个导入函数就崩——这是复现时最常见的失败点。

### 镂空时序：卸载原映像再映射事务节

把上面两块拼起来，事务镂空的完整时序是“抢在 loader 之前换掉映像”：

1. 以 `CREATE_SUSPENDED` 创建目标进程（选一个体积小、启动快的合法 EXE）。此时主线程尚未运行，`LdrInitializeThunk` 还没执行。
2. 开事务，创建事务化文件，把载荷 PE 写进去；用该文件句柄 `NtCreateSection(SEC_IMAGE)` 建映像节。
3. 对目标进程 `NtUnmapViewOfSection` 卸载原映像，腾出基址。
4. `NtMapViewOfSection` 把事务节映射到同一基址；因为还没恢复线程，loader 尚未处理导入。
5. 回滚事务（也可在恢复后回滚），恢复线程。线程首次进入用户态时 loader 按 PEB 记录的基址处理“当前映像”的导入与 TLS，于是载荷的 IAT 被正确填充。

第 5 步是整条链的关键，也是最容易被忽略的一步：如果先恢复线程再卸载/映射，loader 已经处理过原映像，之后换进来的载荷不会被重新初始化。另外，`NtUnmapViewOfSection` 需要 `PROCESS_VM_OPERATION`，`NtMapViewOfSection` 需要目标句柄的 `PROCESS_VM_OPERATION` 与节句柄的 `SECTION_MAP_EXECUTE`，权限不齐会在第 3、4 步报拒绝访问。

### 回滚之后：内存里留下什么、磁盘上留下什么

回滚之后的状态要分三层描述，混在一起就会写出错误结论：

- **磁盘**：事务化文件的目录项与数据被丢弃，正常路径下查不到该文件；但卷上的 `$TxfLog` 仍可能留有事务元数据，属于“有活动痕迹、无载荷内容”。
- **内存**：已映射的节仍被进程引用，已触及的页继续有效；进程继续运行不依赖磁盘上的文件。未触及的页在回滚后能否按需调页，取决于节与事务的引用关系，需在目标构建上实测（未验证）。
- **加载器状态**：如果映射发生在 loader 之前，`LDR` 里记录的是目标进程原本的模块名与路径，映像基址处却是载荷内容——模块名与内容不一致，这是内存取证最可靠的判据之一。

由此得到取证优先级：先看“模块名对应的文件哈希”与“内存基址处 PE 的哈希”是否一致（不一致即被换过），再看映射路径能否打开，最后才去磁盘找文件。反过来按“找落地文件”的思路查，会一无所获并误判为无文件攻击。

### 与 Process Hollowing / Herpaderping / Doppelgänging 的差异

四条路线都涉及“换掉映像”，差别在替换手段与文件可见性：

| 路线 | 替换手段 | 文件可见性 | 主要痕迹 |
| --- | --- | --- | --- |
| Process Hollowing | 卸载原映像 + `NtWriteVirtualMemory` 写入 + 改上下文 | 载荷从不落地 | 大量跨进程写内存；线程上下文被改 |
| Herpaderping | 写载荷 → 建节 → 把磁盘文件内容改回良性 → 从节创建进程 | 磁盘上是良性文件 | 文件内容与节内容不一致；文件写入时序异常 |
| Process Doppelgänging | 事务文件 → 建节 → 从节 `NtCreateProcessEx` | 事务回滚后无文件 | 没有经 `CreateProcess` 的映像路径；进程创建链路异常 |
| Transacted Hollowing | 事务文件 → 建节 → 卸载原映像 → 映射到原基址 | 事务回滚后无文件 | 模块名与内存内容不一致；映射文件名不可达 |

与镂空最本质的差别是**没有跨进程写内存**：载荷内容是在事务文件里写完再随节映射进去的，`WriteProcessMemory`/`NtWriteVirtualMemory` 一次都不出现，这让“远程写内存”类规则失效。与 Doppelgänging 的差别是**进程是正常创建的**：进程创建事件、父进程、命令行都正常，异常只出现在映像内容上。

### 时效性：当前版本窗口与失效分层

| 环节 | 版本窗口 | 当前状态 | 说明 |
| --- | --- | --- | --- |
| `CreateFileTransacted` / TxF | Windows 10 1809 起标记弃用，Win11 23H2·24H2 (26100) 仍在 | 弃用但可用 | 微软文档明确不推荐使用；仅本地 NTFS；ReFS 与 SMB 远端不支持 |
| 事务化文件上 `NtCreateSection(SEC_IMAGE)` | 同上 | 条件可用 | 需要读+执行权限与合法 PE；节创建时校验节表 |
| 卸载原映像后按原基址映射 | 同上 | 条件可用 | 载荷首选基址必须与目标基址一致，否则重定位缺失直接崩 |
| 依赖 loader 填 IAT 的时序 | 同上 | 条件可用，窗口极窄 | 必须在恢复线程前完成映射；先恢复再换映像必失败 |

近 24 个月（2024–2026）的变化可以概括为“没有被移除，但适用面在缩小”：TxF 仍是“弃用但可用”，微软持续推荐用替代方案；ReFS 与容器化环境让这条路线在新架构上直接不可用；检测侧则更多依赖内存映射路径与模块一致性，而不是磁盘文件。写作时按三层分开：`原语仍成立`（TxF 与 `SEC_IMAGE` 都还在）、`需要额外前置条件`（本地 NTFS、基址一致、loader 未运行）、`已被默认策略封堵`（网络盘、ReFS、容器卷上不可用）。

## 攻击链与解题流程

### Step 1：从导入与字符串定位 TxF 链

**目的**：确认样本走的是事务路线，而不是普通镂空或 Herpaderping。

**命令**：

```powershell
dumpbin /imports sample.exe | Select-String -Pattern 'Transaction|Transacted|CreateSection|MapViewOfSection|UnmapViewOfSection'
strings -n 6 sample.exe | Select-String -Pattern 'Txf|Rollback|Commit|Transacted'
```

**失败分支**：导入表被抹掉时改看 syscall 序列（`NtCreateTransaction` 的系统调用号随构建变化，不能写死）；也可以看 PE 里是否引用了 `ktmw32.dll`——这个 DLL 只有 TxF 相关导出，出现即强指示。

### Step 2：还原调用顺序

**目的**：确认“建事务 → 建节 → 卸载 → 映射 → 回滚 → 恢复”的顺序，顺序错则整条链不成立。

**命令**：

```text
# 在 IDA/Ghidra 里按调用点排时间线，重点看三处
1) NtCreateSection 的第二个参数是否含 SEC_IMAGE(0x1000000)
2) NtUnmapViewOfSection 的目标基址与后续 NtMapViewOfSection 的 BaseAddress 是否相同
3) ResumeThread 与 NtMapViewOfSection 的先后
```

**失败分支**：如果 `NtCreateSection` 前面没有事务调用，说明载荷来自普通文件（Herpaderping 或落地加载）；如果 `ResumeThread` 早于映射，说明它不依赖 loader 填 IAT，改为自行解析导入——这时要去找它的导入解析代码。

### Step 3：在受控环境复现最小链路

**目的**：验证目标构建上 TxF 与 `SEC_IMAGE` 的组合是否仍按预期工作。

**命令**：

```text
hTx   = CreateTransaction(NULL, 0, 0, 0, 0, 0, NULL)
hFile = CreateFileTransactedW(L"C:\\temp\\stage.bin", GENERIC_READ|GENERIC_WRITE|GENERIC_EXECUTE,
                              FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                              NULL, hTx, NULL, NULL)
WriteFile(hFile, pe_bytes, pe_size, &written, NULL)
NtCreateSection(&hSec, SECTION_MAP_READ|SECTION_MAP_EXECUTE, NULL, 0, PAGE_READONLY,
                SEC_IMAGE, hFile)
RollbackTransaction(hTx)   # 回滚后磁盘上不应出现 stage.bin
```

**失败分支**：`CreateFileTransactedW` 返回 `ERROR_TRANSACTIONS_UNSUPPORTED_REMOTE` 说明路径落在网络盘；返回拒绝访问检查卷是否 NTFS；`NtCreateSection` 失败先验证 PE 是否合法（用 `dumpbin /headers` 看节表），再确认句柄带执行权限。

### Step 4：内存侧取证

**目的**：证明“映像在内存里、文件在磁盘上不存在”，拿到可复核的证据。

**命令**：

```powershell
# 扫描目标进程的 MEM_IMAGE 区域，检查映射路径是否可达（脚本见工具节）
python triage_image_map.py <pid>
# 对照 PEB 模块列表与基址
windbg -p <pid> -c "!peb; lm; q"
```

**失败分支**：脚本报“路径可达”但内容与模块哈希不符时，说明是 Herpaderping 而非事务镂空；`!peb` 里模块名与 `lm` 不一致时，以内存基址处的 PE 头为准，不要相信 LDR 记录。

### Step 5：回滚验证与清理

**目的**：确认没有磁盘残留，并区分“回滚”与“落地后删除”。

**命令**：

```powershell
fsutil transaction list           # 是否还有活动事务
dir C:\$TxfLog                    # TxF 日志目录是否存在及其时间
fsutil usn readjournal C: | Select-String 'stage.bin'   # 正常的创建/删除会留 USN 记录
```

**失败分支**：USN 日志里出现该文件的创建记录说明它不是事务路线（事务内创建不进正常命名空间）；`fsutil transaction list` 为空但内存仍有映像，说明事务早已回滚，属于正常终态。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 事务节 + 挂起进程（经典） | 本地 NTFS、基址可对齐 | 抢在 loader 前换映像，IAT 由 loader 填 | 卸载/映射两步都在目标进程上留内存操作痕迹 |
| 事务节映射进已运行进程 | 不依赖 loader | 需自行解析导入与重定位，代码量大 | 私有映像 + 手工修 IAT，内存扫描更显眼 |
| Doppelgänging（从节建进程） | 需要完全脱离 `CreateProcess` 路径 | 进程创建链路异常，映像路径来自节 | 进程创建事件缺失或参数异常，是独立检测项 |
| Herpaderping（回滚换成改文件） | 不需要 TxF | 磁盘上留下良性文件，节内容仍是载荷 | 文件内容与节内容不一致，易被哈希比对发现 |
| 事务节 + 模块覆盖 | 目标已加载合法模块 | 映射到合法 DLL 的基址，保留模块名 | 模块名与内容不一致，与 module stomping 同类检测 |
| 事务文件放在系统目录 | 需要更好的路径信誉 | 路径看起来合法，但事务回滚后同样不存在 | 写入系统目录本身需要权限，且路径异常会被记录 |
| 事务节 + `SEC_IMAGE_NO_EXECUTE` | 映射后自行改页属性 | 映射时不校验执行权限，之后改保护再执行 | 保护属性变更序列是强特征 |
| 回滚后重建同名文件 | 需要误导取证 | 磁盘上出现“正常”文件，与内存内容不同 | 文件时间线与节内容矛盾，反而更可疑 |
| 在 ReFS/网络盘上尝试 | 无 | 直接失败，`CreateFileTransacted` 拒绝 | 不可行变体，用于排除误判 |

## 工具与脚本模板

- **Process Monitor**：过滤 `CreateFile` 的事务标志与 `Process/Thread` 事件，还原“建事务—写文件—建节—回滚”的时间线。
- **WPR / xperf**：抓 `Microsoft-Windows-Kernel-TransactionManager` 提供者，事务生命周期比文件系统事件更完整。
- **fsutil transaction**：`list`/`query`/`rollback` 子命令直接操作与查看活动事务，验证“回滚后是否还有残留”。
- **System Informer**：句柄页按 `Section`/`File` 过滤，看目标进程是否持有事务节的句柄。
- **WinDbg**：`!peb`、`lm`、`!vad` 对照模块列表与虚拟地址描述符，判断映像是否由 loader 登记。
- **pe-sieve**：扫描“模块外的 PE 映像”“映射文件不可达”的异常，`/pid` 指定目标。
- **HollowsHunter**：批量扫描多进程，适合一次检查多个靶进程。
- **Volatility 3**：`windows.malfind`、`windows.vadinfo` 在内存镜像上找私有可执行页与异常映射。
- **IDA / Ghidra**：定位 `NtCreateSection` 的 `SEC_IMAGE` 参数与 `NtMapViewOfSection` 的基址来源。
- **API Monitor**：对 `NtCreateSection`/`NtMapViewOfSection`/`NtUnmapViewOfSection` 下断，看参数与调用进程。
- **dumpbin**：`/headers` 校验 PE 节表与首选基址，`/imports` 确认 TxF 依赖。

体检脚本（只读，扫描目标进程的映像映射是否指向真实文件）：

```python
# 用途：找出 Type=MEM_IMAGE 但映射路径在磁盘上打不开的区域（事务镂空的典型残留）
import ctypes, ctypes.wintypes as wt, os, sys

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
PROCESS_QUERY_INFORMATION, PROCESS_VM_READ = 0x0400, 0x0010
MEM_IMAGE = 0x1000000

class MBI(ctypes.Structure):
    _fields_ = [('BaseAddress', ctypes.c_void_p), ('AllocationBase', ctypes.c_void_p),
                ('AllocationProtect', wt.DWORD), ('RegionSize', ctypes.c_size_t),
                ('State', wt.DWORD), ('Protect', wt.DWORD), ('Type', wt.DWORD)]

def dos_path(nt_path: str) -> str:
    """把 \\Device\\HarddiskVolumeN\\... 转成盘符路径，失败则原样返回。"""
    for letter in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ':
        dev = ctypes.create_unicode_buffer(512)
        if k32.QueryDosDeviceW(f'{letter}:', dev, 512):
            if nt_path.lower().startswith(dev.value.lower()):
                return letter + ':' + nt_path[len(dev.value):]
    return nt_path

pid = int(sys.argv[1])
h = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
if not h:
    sys.exit(f'OpenProcess 失败: {ctypes.get_last_error()}')

mbi, buf, addr = MBI(), ctypes.create_unicode_buffer(1024), 0
while addr < 0x7FFFFFFFFFFF:
    if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)):
        break
    size = mbi.RegionSize or 0x1000
    if mbi.State == 0x1000 and mbi.Type == MEM_IMAGE:
        n = k32.GetMappedFileNameW(h, ctypes.c_void_p(mbi.BaseAddress), buf, 1024)
        if n:                                     # 有映射名才继续
            path = dos_path(buf.value)
            if not os.path.exists(path):          # 文件名在、文件不在 → 事务/幽灵映像
                print(f'[!] {hex(mbi.BaseAddress)}  {path}  <不可达>')
    addr = (mbi.BaseAddress or 0) + size
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 建节报“参数无效” | 文件句柄没有执行权限，或文件不是合法 PE | `dumpbin /headers` 校验 PE；打开文件时加 `GENERIC_EXECUTE` |
| 映射成功但进程一恢复就崩 | 载荷首选基址与腾出的基址不一致，重定位缺失 | 用 `dumpbin /headers` 看 `ImageBase`，与目标进程基址比对 |
| 恢复后才映射，导入全空 | loader 已经处理过原映像，不会再处理新映像 | 调整顺序：卸载与映射都在 `ResumeThread` 之前 |
| 映射报“地址冲突” | 原映像没卸干净，或目标基址仍被占用 | 确认 `NtUnmapViewOfSection` 的基址取自 PEB 的 `ImageBaseAddress` |
| `CreateFileTransacted` 拒绝访问 | 路径在 ReFS/网络盘，或卷不支持 TxF | 换到本地 NTFS 路径重试；`fsutil fsinfo volumeinfo` 看文件系统 |
| 回滚后进程立刻异常 | 依赖了尚未触及的事务页 | 在回滚前让关键页被访问，或把回滚放到进程稳定之后（需实测） |
| 磁盘上找不到文件但 USN 有创建记录 | 不是事务路线，是落地后删除 | `fsutil usn readjournal` 找创建/删除对，与内存映像比对哈希 |
| 内存里基址正确但模块名对不上 | 映像绕过了 loader 登记 | `!peb` 与 `lm` 对比；以内存 PE 头为准 |

## 进阶方向

- **回滚后按需调页的可靠性**：未触及页在事务回滚后是否仍可换入，不同构建的行为缺少公开数据，需要在 26100 上实测（未验证）。
- **`SEC_IMAGE_NO_EXECUTE` 路线**：先以不可执行方式映射、改保护后再执行，能否规避“映射即执行”类检测，尚未系统验证（未验证）。
- **TxF 在容器卷上的行为**：容器内 NTFS 卷是否支持事务化文件，取决于宿主与存储驱动，缺少公开结论（未验证）。
- **与内存完整性（HVCI）的交互**：内核映射的映像节在 HVCI 下是否有额外校验，影响面未知（未验证）。

## 参考来源

- [Transactional NTFS (TxF)](https://learn.microsoft.com/en-us/windows/win32/fileio/transactional-ntfs-portal) （访问于 2026-12-14）
- [Deprecation of TxF](https://learn.microsoft.com/en-us/windows/win32/fileio/deprecation-of-txf) （访问于 2026-12-14）
- [CreateFileTransactedW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createfiletransactedw) （访问于 2026-12-14）
- [CreateTransaction](https://learn.microsoft.com/en-us/windows/win32/api/ktmw32/nf-ktmw32-createtransaction) （访问于 2026-12-14）
- [NtCreateSection](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatesection) （访问于 2026-12-14）
- [NtMapViewOfSection](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntmapviewofsection) （访问于 2026-12-14）
- [MITRE ATT&CK T1055.012: Process Hollowing](https://attack.mitre.org/techniques/T1055/012/) （访问于 2026-12-14）
- [hasherezade/transacted_hollowing](https://github.com/hasherezade/transacted_hollowing) （访问于 2026-12-14）
