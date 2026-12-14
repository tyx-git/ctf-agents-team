---
title: "CTF Forensics - Process Hollowing 与 Doppelgänging 的内存残片"
categories: ["forensics"]
topics:
  - "Process Hollowing 的映像替换残片"
  - "Doppelgänging 与 TxF 事务证据"
  - "PEB、VAD 与节对象的三层交叉"
  - "内存映像与磁盘映像的哈希对账"
  - "Sysmon 25 与 ETW-TI 的检测面"
signals:
  - "malfind 命中 MZ 头，但该区的 VadInfo 无文件映射且保护为 PAGE_EXECUTE_READWRITE"
  - "PEB 的 ImageBaseAddress 指向页首时读不到该进程磁盘映像的 PE 签名"
  - "Sysmon EID 25 的 Type 为 Image is replaced，同 PID 的 EID 1 Image 路径与内存节不一致"
  - "windows.hollowprocesses 的输出与 windows.pslist 的映像路径对不上"
  - "VAD 中存在 SEC_IMAGE 节，但 ControlArea 的 FilePointer 为空或带 DeletePending"
  - "主映像的 SizeOfImage 与 VAD 覆盖跨度相差超过一个页"
  - "内存 dump 出的 .text 节哈希与磁盘同名文件同节哈希不同"
  - "同一 PID 先出现 EID 10 的 GrantedAccess=0x1F0FFF，随后 EID 1 的父进程不是 explorer"
load_when: "进程列表与内存节区对不上、需要判断是空洞化、模块踩踏还是 Doppelgänging，并据残片反推替换时序时加载"
---

# CTF Forensics - Process Hollowing 与 Doppelgänging 的内存残片

> **适用版本**：Windows 7 – Windows 11 25H2（x64/WOW64 均涉及）；Volatility 3 2.8.0 及以上（`windows.hollowprocesses` 自 2.8.0 起提供）
> **最后更新**：2026-12-14
> **覆盖**：映像替换类注入在内存镜像中留下的结构矛盾、PEB/VAD/节对象三层如何交叉、TxF 事务路径的残留、以及内存与磁盘哈希对账的边界
> **参考**：文末 8 条，优先 Microsoft 官方文档、MITRE ATT&CK 与工具仓库 Release 说明
> **边界**：`knowledge/misc-windows-process-hollowing` 写注入原语与代码实现，`knowledge/misc-windows-edr-telemetry` 写遥测字段全集；本文只写「替换完成后镜像里还剩什么、这些残片如何互相矛盾」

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

CTF 里的 hollowing 题通常给一份内存镜像加一句「某进程行为异常」，或者直接给 `malfind` 的原始输出让你判断到底是哪一种映像替换。先把判据按「结构矛盾」而不是「恶意特征」排序：结构矛盾在静态镜像里是稳定的，恶意特征会被睡眠混淆、加密、时间戳伪装轻易抹掉。

| # | 判据（看到 X） | 说明（说明 Y） | 首选手法 |
|---|---|---|---|
| 1 | 主映像 VAD 的 `File` 字段为空 | 正常进程主映像必为 `SEC_IMAGE` 且挂在一个 `_CONTROL_AREA` 上，`FilePointer` 指向磁盘文件；为空说明映像是凭空映射的 | `windows.vadinfo --pid` |
| 2 | `ImageBaseAddress` 处读不到 `MZ`/`PE\0\0` | PEB 记的基址与真正放了 PE 头的页不是同一处，替换方通常在自己的分配里放镜像 | `windows.volshell` + `db` |
| 3 | 入口点 RVA 落在最后一个节之外 | 合法链接器产物里 `AddressOfEntryPoint` 必落在某个节内；落在 `SizeOfImage` 之外是手工构造镜像的信号 | `pefile` 解析 dump |
| 4 | `SizeOfImage` 与 VAD 覆盖跨度差 > 0x1000 | 替换方按自己算的尺寸映射，或原映像已被 unmap 后重映射，两者对不上 | `windows.vadinfo` + `windows.malfind` |
| 5 | 内存 .text 节哈希 ≠ 磁盘同节哈希 | 映像被就地改写或整段替换；但要注意 loader 重定位会导致必然差异，见易错点 3 | 逐节 SHA256 对账 |
| 6 | 私有 `PAGE_EXECUTE_READWRITE` 页里含完整 PE | `malfind` 的经典命中；单独出现只能说明「有一份 PE 在私有页」，需与 1/2 联合 | `windows.malfind --dump` |
| 7 | 线程起始地址落在私有页而非任何模块 | 线程在替换后的映像里启动，`_ETHREAD` 的 `StartAddress` 不在 `dlllist` 范围内 | `windows.suspicious_threads`（2.8.0+） |
| 8 | Sysmon EID 25 `Type=Image is replaced` | v13（2021）起 Sysmon 用 ETW-TI 上报进程映像被替换；这是**行为时刻**证据，静态镜像里没有 | 事件日志 / `windows.evtx` 侧信道 |
| 9 | `dlllist` 列出路径，但该路径在磁盘镜像上不存在 | 映像来源是已删除文件或伪造路径，与 Ghosting/Phantom DLL 交界，转 `knowledge/forensics-ghosting-deleted-file-evidence` | 路径存在性 grep |
| 10 | 父进程启动时间晚于子进程 | 父进程字段被伪造，或用了 `NtCreateProcessEx` 直接传 section，没有真实父进程创建链 | `pstree` + `_EPROCESS.CreateTime` |

排序原则：先做 1/2/4 这三条「结构不变量」检查（成本低、误报少），再看 6/7 的页级证据，最后用 8 的行为证据定性。只做 `malfind` 会在两类题上翻车：模块踩踏（映像合法、只有内容被改）和入口点劫持（映像完全合法、只改 8 个字节）。

## 核心知识点

### 三层可见性：磁盘映像、节对象、VAD

进程的可执行映像在 Windows 上同时存在于三个层次，hollowing 的本质是「只让第三层指向第二层，而第二层不再指向第一层」：

- **第一层，磁盘文件**：NTFS 上的 `$DATA`，`_FILE_OBJECT` 的 `FileName` 指向它。hollowing **不动**这一层，所以磁盘上永远有一份干净的原程序——这是它与 Ghosting 最大的区别。
- **第二层，节对象**：`_SECTION` → `_CONTROL_AREA` → `_SEGMENT` → 原型 PTE。`SEC_IMAGE` 节在创建时由内存管理器解析 PE 并建立节区映射，`ControlArea.FilePointer` 是唯一把映像绑回磁盘的指针。
- **第三层，VAD 与页表**：`_EPROCESS.VadRoot` 下的平衡树描述地址区间，`_MMVAD.Core.VadFlags.PrivateMemory` 区分私有页与映射页，`Protection` 记录保护位；页表项（或原型 PTE）决定这块地址实际读到哪里。

经典 hollowing 序列（`CreateProcess(SUSPENDED)` → `NtUnmapViewOfSection` → `NtWriteVirtualMemory` → `SetThreadContext` → `ResumeThread`）造成的后果是：第二层的 `SEC_IMAGE` 节被 unmap 掉，第三层换成一段私有提交页，第一层的磁盘文件毫发无损。于是判据天然是「第一层与第三层对不上」。

反过来，如果题目里的进程主映像 VAD **仍然**是 `SEC_IMAGE` 且 `FilePointer` 完好，那么要么是模块踩踏（改内容不改映射），要么是入口点劫持（改 8 字节），要么根本没被注入——这三种情况的处置完全不同。

### PEB 与 VAD 的字段级交叉

x64 下 `_PEB.ImageBaseAddress` 固定在偏移 `0x10`（Win7 到 Win11 25H2 未变），`_PEB.Ldr` 在 `0x18`。这个字段是**可以随便写的**：替换方把自己的映像映射到任意地址后，会把 `ImageBaseAddress` 改成那个地址，甚至不改（于是 PEB 指向一段已被 unmap 的空洞，读出来全 0 或全是旧页）。因此 PEB 只能当「声明」，不能当「事实」，必须回到 VAD：

1. 从 `_EPROCESS.Peb` 读出 `ImageBaseAddress`。
2. 在 `VadRoot` 里找覆盖该地址的 VAD 节点，看 `Core.VadFlags.PrivateMemory`：0 表示映射（可能是 `SEC_IMAGE`），1 表示私有页。
3. 若为映射，顺着 `Core.ControlArea` 读 `FilePointer` 与 `FileObject.FileName`；若为私有，直接判「主映像不是映射来的」。
4. 再读该 VAD 的 `Protection`：正常主映像常见 `PAGE_EXECUTE_WRITECOPY`，替换后常见 `PAGE_EXECUTE_READWRITE`。

`_EPROCESS` 里还有两个常被忽略的字段：`SectionObject`（指向映像节，正常进程非空）与 `ImageFileName`（15 字节，截断的短名，池扫描时靠它认进程）。hollowing 之后 `SectionObject` 往往仍指向一个已被 unmap 的旧节或为空，这与 `VadRoot` 里「主映像地址段没有对应 `SEC_IMAGE` 节」互为印证。

`ldrmodules` 的三列（`InLoad` / `InInit` / `InMem`）在这里只用于判断**模块链表**是否被断，不用于判断主映像：主映像本来就不在 `InLoadOrderModuleList` 里（它是 exe 不是 dll）。把 exe 的 `ldrmodules` 全 False 当成 hollowing 是常见误判，正确做法是查 `dlllist` + VAD。

### Doppelgänging 的 TxF 事务残片

Doppelgänging（Black Hat Europe 2017）走的是另一条路：用 `NtCreateTransaction` 开事务 → 在事务内 `NtCreateFile` 写载荷 → `NtCreateSection(SEC_IMAGE)` → `NtRollbackTransaction`。回滚把文件名与内容一起抹掉，但**已经建立的节**仍然有效，接着 `NtCreateProcessEx` 传节句柄即可执行。

它对内存取证的意义是：镜像里看到的进程主映像有完整 `SEC_IMAGE` 节，磁盘上却**既没有同名文件、也没有删除记录**——因为事务回滚不产生普通的「删除」语义。判据因此变成三种：

- `$MFT` 里找不到该名字的 in-use 记录，`$UsnJrnl` 的 `$J` 里也找不到 `FILE_DELETE`，但内存里确有对应节；
- `$Extend\$Txf` 目录下存在事务元数据（TxF 的 `$Txf` 与 `$TxfLog`），时间落在进程启动前后；
- `$LogFile` 中出现与事务提交/回滚相关的 redo/undo 记录，其 LSN 与 `$MFT` 记录的 `$STANDARD_INFORMATION` 更新时间不连续。

2026 年的现状要写清楚：Microsoft 的 TxF 文档至今仍是「strongly recommends 不要依赖、未来版本可能移除」，但截至 2026-12-14 该 API 并未出现在 Windows 客户端的 removed-features 列表中；因此 Doppelgänging 在 Win11 24H2/25H2 上**仍可能工作**，只是 TxF 的第三方使用率极低，一旦出现就是强异常信号。具体 build 上 `NtCreateTransaction` 是否被策略关闭，需现场验证（未验证）。

### 内存与磁盘的哈希对账

对账的目标不是「证明被改」，而是「证明哪一段被改」。做法是按 PE 节表切分，而不是整文件哈希：

```text
读内存 dump 的 DOS/NT 头 → 取 SectionTable → 对每个节取 [VirtualAddress, VirtualAddress+SizeOfRawData)
读磁盘文件的同名节     → 同样切分
逐节 SHA256 → 差异列表
```

三个必须避开的假阳性：

1. **重定位**：ASLR 下 `.reloc` 已被 loader 应用，`.text` 里的绝对地址被改写，逐字节比对必然不同。要么先按 `ImageBase` 还原重定位，要么只比对 PE 头 + 节表 + 未被重定位引用的尾部数据。
2. **IAT 填充**：`.idata` 在加载后被写入真实函数地址，与磁盘文件天然不同；`.text` 若被 CFG/retpoline 打补丁也会变。
3. **写时复制**：只要进程写过某页，该页就变私有，与文件脱钩；比对时应先看该页是否仍是原型 PTE。

因此实务上把「哈希对账」降级为**辅助判据**：头部与节表一致 + `.text` 大面积不一致 + VAD 仍是 `SEC_IMAGE`，这三条同时成立才判模块踩踏；若 VAD 已变私有，则直接走结构判据，不必对账。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| 经典 hollowing（unmap + write + setcontext） | Win7 起全版本可用 | 未封堵；EDR 依赖 ETW-TI 与页级扫描，纯静态镜像靠 VAD 判据 |
| Doppelgänging（TxF，2017） | 依赖 `NtCreateTransaction` + 回滚语义 | 仍可用；TxF 官方标注「未来可能移除」但未移除，出现即异常 |
| Transacted Hollowing（2021，hasherezade） | TxF + 节 + 回滚，文件最终消失 | 仍可用；回滚后 `$MFT` 无 in-use 记录是核心判据 |
| Phantom DLL Hollowing（2022） | 节来自 `%TEMP%` 下不存在的 DLL 路径 | 仍可用；磁盘上永远找不到源文件 |
| Sysmon EID 25（v13，2021 起） | `Image is replaced` / `Process is hidden` | 需 ETW-TI 未被致盲；致盲手法见边界文 |
| Volatility 3 `windows.hollowprocesses` | 2.8.0 起提供，按 VAD/节对象判空洞 | 2.28.x 仍提供，符号依赖 `_EPROCESS` 布局 |
| Volatility 3 `windows.processghosting` | 2.8.0 起提供，查 `DeletePending`/`FILE_OBJECT=0` | 2.28.x 仍提供；对 Doppelgänging 无效（文件已回滚） |
| Windows 11 24H2/25H2 内存完整性（HVCI） | 约束内核代码完整性 | 与用户态映像替换无关，不构成封堵 |

结论：**这条攻击链在 2026 年没有「失效」，只有「检测面搬家」**——内核态封堵没有出现，检测压力全部落在 ETW-TI 与静态镜像结构上，而这两者都可以被致盲或伪造，于是 CTF 题里结构矛盾才是主证据。

## 攻击链与解题流程

下面按「拿到镜像 → 定性 → 定量」的顺序走。每一步都给出失败后的替代路径，因为 CTF 镜像经常缺符号、缺磁盘、缺事件日志。

### Step 1 固定证据与符号

**目的**：确认镜像可用、KDBG 能定位、符号版本与镜像匹配；不匹配的符号会让 `_EPROCESS` 字段整体错位，后面所有判断都报废。

**命令**：

```bash
python3 vol.py -f mem.raw windows.info
python3 vol.py -f mem.raw -r json windows.pslist > out/pslist.json
python3 vol.py -f mem.raw -r json windows.psscan > out/psscan.json
```

**失败分支**：`windows.info` 报 `Unsatisfied requirement` 说明 KDBG 没扫到，先换 `banners`/`kdbgscan` 手工给 `--kdbg`；符号下载失败时用 `--symbol-dirs ./symbols` 指向离线包，或在 `volatility3/symbols/windows` 放 `ntkrnlmp.pdb` 的 JSON。若镜像本身被裁剪（大小远小于物理内存），先转 `knowledge/forensics-anti-memory-acquisition` 判断是不是短读。

### Step 2 进程层初筛

**目的**：把「活着的进程」与「池里残留的进程」分开，再对活进程做主映像结构检查；池扫描能补断链进程，但 `psscan` 出来的进程没有 VAD，不能直接做结构判据。

**命令**：

```bash
python3 vol.py -f mem.raw windows.pstree
python3 vol.py -f mem.raw windows.hollowprocesses
python3 vol.py -f mem.raw windows.malfind --dump --output-dir out/malfind
```

**失败分支**：`hollowprocesses` 不存在（版本 < 2.8.0）→ 用 `malfind` + `vadinfo` 手工交叉；`malfind` 全空但怀疑入口点劫持 → 说明没有私有可执行页，转 Step 4 直接比对入口点字节。

### Step 3 VAD 与节对象交叉

**目的**：把「声明的主映像」与「实际映射」对齐。这一步是全篇的核心，输出应是一张 `pid → 主映像 VAD 属性 → 是否有文件背衬` 的表。

**命令**：

```bash
python3 vol.py -f mem.raw windows.vadinfo --pid 4321
python3 vol.py -f mem.raw windows.dlllist --pid 4321
python3 vol.py -f mem.raw windows.handles --pid 4321 --object-type Section
python3 vol.py -f mem.raw windows.memmap --pid 4321 --dump
```

**失败分支**：`vadinfo` 对某 PID 直接报错 → 进程可能已退出但 `_EPROCESS` 未回收，改用 `psscan` 的物理地址偏移做 `poolscanner` 定位；`handles` 看不到 Section → 节句柄可能已关闭（`NtCreateProcessEx` 传完就关），此时只能靠 VAD 的 `ControlArea` 反查。

### Step 4 PEB 与镜像内容核对

**目的**：确认 PEB 的声明与页内容是否自洽，并取出可离线解析的 PE。`windows.pedump`（2.8.0+）能直接从节对象导出映像，比手工 `memmap` 拼页可靠。

**命令**：

```bash
python3 vol.py -f mem.raw windows.pedump --pid 4321 --output-dir out/pe
python3 - <<'PY'
import pefile, hashlib
pe = pefile.PE("out/pe/4321.dmp", fast_load=True)
print(hex(pe.OPTIONAL_HEADER.ImageBase), hex(pe.OPTIONAL_HEADER.SizeOfImage))
print(hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in pe.sections:
    print(s.Name.rstrip(b"\x00").decode(errors="replace"), hex(s.VirtualAddress), hex(s.Misc_VirtualSize))
PY
```

**失败分支**：`pedump` 失败（节对象被摘或 `_SECTION` 结构不符）→ 用 `memmap --dump` 拿整段再按 VAD 起点切；若 PE 头本身被加密（睡眠混淆期），只能等唤醒窗口或直接放弃内容比对，改用 Step 3 的结构判据定性。

### Step 5 磁盘对账与时间线

**目的**：把内存结论钉到磁盘与事件上，形成可复述的时间线。CTF 评分通常看「有没有把注入时刻与文件操作对上」。

**命令**：

```bash
# 1) 逐节哈希对账（只比头部与节表，避免重定位假阳性）
python3 scripts/section_diff.py out/pe/4321.dmp /mnt/disk/Windows/System32/notepad.exe

# 2) 事件侧：进程创建与映像替换
python3 vol.py -f mem.raw windows.evtx --file /mnt/disk/Windows/System32/winevt/Logs/Sysmon.evtx \
  --xpath "*[System[(EventID=1 or EventID=25)]]"
```

**失败分支**：没有磁盘镜像 → 结论降级为「内存侧疑似」，并在报告里显式标注未验证；Sysmon 日志被清 → 用 `$MFT` 的 `$STANDARD_INFORMATION` 时间与进程 `CreateTime` 对齐，或从 `$UsnJrnl` 找 `FILE_CREATE` 记录补位（方法见边界文 `knowledge/forensics-windows-usn`）。

## 常见变体与绕过

1. **经典 Unmap + Write**：`NtUnmapViewOfSection` 摘掉原映像，`NtWriteVirtualMemory` 写入新 PE，`SetThreadContext` 改 `Rip`。残片：主映像 VAD 变私有、原 `SectionObject` 悬空、PEB 基址可能未更新。
2. **入口点劫持（Entry Point Patching）**：映像完全合法，只把 `AddressOfEntryPoint` 指到附加节或改入口 5 字节跳转。残片：哈希对账只在入口附近有差异，VAD 仍是 `SEC_IMAGE`。
3. **模块踩踏（Module Stomping）**：加载一个合法 DLL，把载荷写进它的 `.text`，执行时栈回溯看起来属于该 DLL。残片：VAD 合法、磁盘文件存在，只有逐节哈希能看出 `.text` 被改。
4. **Doppelgänging**：TxF 事务内建节后回滚。残片：磁盘无文件、`$J` 无删除记录、`$Extend\$Txf` 有事务元数据。
5. **Transacted Hollowing**（2021）：TxF 建节 + 事务回滚 + `NtCreateProcessEx`，与 Doppelgänging 的差别在于它还处理了导入与重定位，节内容更完整。
6. **Phantom DLL Hollowing**（2022）：节来自一个从未存在的 DLL 路径（如 `%TEMP%\phantom.dll`），进程正常启动，`dlllist` 会列出该路径但磁盘上没有。
7. **`NtCreateProcessEx` 直接传节**：跳过 `CreateProcess`，没有 `EID 1`、没有父进程创建链，父进程字段可任意伪造。
8. **Section 来自 `\KnownDlls` 或匿名页**：`\KnownDlls\kernel32.dll` 之类的节对象共享给新进程，磁盘路径指向系统目录但内容可被替换；匿名节则完全没有路径。
9. **双进程接力**：A 注入 B，B 再注入 C，只在 B→C 留下一次 `EID 10`，A→B 的时间被日志滚动吃掉。判据是三个进程的 `CreateTime` 与句柄表的跨进程引用。

## 工具与脚本模板

| 工具/命令 | 用途 | 局限 |
|---|---|---|
| `windows.hollowprocesses` | 按 VAD/节对象直接列空洞进程 | 2.8.0 起才有；依赖符号 |
| `windows.processghosting` | 查 `DeletePending`、`FILE_OBJECT=0` 的映像 | 对 TxF 路径无效 |
| `windows.malfind` | 找私有可执行页里的 PE/Shellcode | 只覆盖页级特征，漏入口点劫持 |
| `windows.vadinfo` | 主映像 VAD 属性、`File`/`Protection` | 输出量大，需过滤 |
| `windows.dlllist` | 模块路径与基址 | 不校验路径是否真实存在 |
| `windows.ldrmodules` | 三条链表交叉 | 对 exe 主映像无意义 |
| `windows.handles` | 找残留 Section/File 句柄 | 句柄可能已关闭 |
| `windows.memmap --dump` | 按 VAD 导出整段内存 | 大进程耗时 |
| `windows.pedump` | 从节对象直接导 PE | 依赖节结构完好 |
| `windows.suspicious_threads` | 起始地址不在模块内的线程 | 2.8.0 起 |
| `pe-sieve` | 活体扫描，按节比对内存与磁盘 | 需目标仍在运行 |
| `hollows_hunter` | 全系统扫可疑进程 | 噪声大，需人工筛 |
| `capa` | 对 dump 出的 PE 做能力识别 | 加密/混淆后失效 |
| `System Informer` | 活体看 VAD、线程、句柄 | 只适用于在线主机 |
| `WinDbg`（`!vad`、`!pte`） | 页表级验证原型 PTE | 需内核调试环境 |

下面这个脚本只读 Volatility 3 的 JSON 渲染结果，把 `malfind` 命中与 `vadinfo` 的主映像属性拼在一起，输出待人工确认的进程清单。它不做任何写操作，也不依赖第三方库。

```python
#!/usr/bin/env python3
"""hollow_triage.py — 只读汇总 Volatility3 JSON 输出，列出疑似映像替换的进程。

生成输入（在镜像所在目录执行）：
  python3 vol.py -f mem.raw -r json windows.pslist  > pslist.json
  python3 vol.py -f mem.raw -r json windows.malfind > malfind.json

用法：
  python3 hollow_triage.py pslist.json malfind.json

说明：vol3 的 json 渲染是一个列表，每项形如 {"columns": [...], "rows": [[...]]}，
不同版本字段名可能带大小写差异，脚本做了小写归一化。
"""
import json
import sys
from collections import Counter


def iter_rows(path):
    """逐行读取一个 vol3 JSON 渲染文件，产出 dict。"""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict):          # 某些版本把单表包成对象
        data = [data]
    for table in data:
        cols = [str(c).strip().lower() for c in table.get("columns", [])]
        for row in table.get("rows", []):
            yield dict(zip(cols, row))


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    pslist_path, malfind_path = sys.argv[1], sys.argv[2]

    names = {}
    for row in iter_rows(pslist_path):
        pid = row.get("pid")
        if pid is None:
            continue
        names[int(pid)] = row.get("imagefilename") or row.get("image") or "?"

    hits = Counter()
    protections = {}
    for row in iter_rows(malfind_path):
        pid = row.get("pid")
        if pid is None:
            continue
        pid = int(pid)
        hits[pid] += 1
        prot = str(row.get("protection") or "").upper()
        if prot:
            protections.setdefault(pid, Counter())[prot] += 1

    if not hits:
        print("[*] malfind 无命中：若仍怀疑入口点劫持，请直接比对 AddressOfEntryPoint")
        return 0

    print(f"{'PID':>6}  {'IMAGE':<24} {'HITS':>4}  主要保护位")
    for pid, cnt in hits.most_common():
        prot = ", ".join(f"{k}({v})" for k, v in protections.get(pid, Counter()).most_common(2))
        print(f"{pid:>6}  {names.get(pid, '?'):<24} {cnt:>4}  {prot}")

    print("\n[!] 以下情况需 vadinfo 复核，不能仅凭 malfind 定性：")
    print("    - 命中页里没有完整 PE（可能只是 JIT / 压缩数据 / 壳）")
    print("    - 主映像 VAD 仍是 SEC_IMAGE 且有磁盘文件（考虑模块踩踏）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把 .NET JIT / V8 的 RWX 页当 hollowing | `malfind` 大量命中且都是 `PAGE_EXECUTE_READWRITE` 私有页 | 检查页内是否有完整 PE 头；再看该进程是否 `clr.dll`/`jscript9.dll` 加载 |
| 用 `malfind` 命中数直接定论 | 报告写「发现注入」但说不出替换了哪一段 | 必须与 `vadinfo` 的主映像属性、`SizeOfImage` 联合 |
| 忽略重定位导致 `.text` 哈希必然不同 | 逐字节比对全红，误判为被改 | 只比 PE 头 + 节表；或先按 `ImageBase` 还原重定位再比 |
| 把模块踩踏误判为 hollowing | VAD 是 `SEC_IMAGE`，但内容确实被改 | 逐节哈希 + `pe-sieve` 的 `implanted` 计数 |
| 只信 PEB 的 `ImageBaseAddress` | 地址处读不到 PE 就下结论「映像被 unmap」 | PEB 可被任意写，必须回到 VAD/页表确认 |
| 忘记核对父子进程时间关系 | 父进程字段看起来正常 | 比较 `_EPROCESS.CreateTime`，父晚于子即矛盾 |
| 32 位进程只看一个 PEB | WOW64 下 x86/x64 两个 PEB 都在 | `windows.pedump` 分别取；或 `!peb` 两次 |
| 把挂起状态当成已 hollow | `CreateProcess(SUSPENDED)` 后尚未写入 | 此时主映像 VAD 仍合法，需看是否已 `ResumeThread` |

## 进阶方向

1. 用 ETW-TI 的 `NtCreateUserProcess` 事件重建 section 句柄来源，判断节是从文件、`\KnownDlls` 还是匿名页来的（字段在 25H2 上的稳定性未验证）。
2. 比较原型 PTE 与硬件 PTE，判定 COW 之后哪些页仍与文件共享、哪些已成私有，从而把「在哪个时刻被写」精确到页。
3. 用 `pagefile.sys` / `hiberfil.sys` 补回被换出的映像页；hollowing 后大量页可能被换出，仅靠内存镜像会缺内容（方法见 `knowledge/forensics-windows-hiberfil`）。
4. 针对 Windows 11 24H2 之后 `_SECTION` / `_CONTROL_AREA` 的布局变化维护符号补丁（未验证具体字段偏移）。
5. 把 `$LogFile` 中的 TxF redo/undo 记录与进程 `CreateTime` 对齐，为 Doppelgänging 建立可复现的时间线。

## 参考来源

- [Process Hollowing, T1055.012 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/012/) （访问于 2026-12-14）
- [Process Doppelgänging, T1055.013 — MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/013/) （访问于 2026-12-14）
- [Alternatives to using Transactional NTFS — Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/fileio/deprecation-of-txf) （访问于 2026-12-14）
- [Volatility 3 v2.8.0 Release（新增 hollowprocesses / processghosting / pedump）](https://github.com/volatilityfoundation/volatility3/releases/tag/v2.8.0) （访问于 2026-12-14）
- [Volatility 3 `windows.processghosting` 模块文档](https://volatility3.readthedocs.io/en/stable/volatility3.plugins.windows.processghosting.html) （访问于 2026-12-14）
- [Sysmon — Microsoft Sysinternals（EID 25 ProcessTampering）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [transacted_hollowing — hasherezade](https://github.com/hasherezade/transacted_hollowing) （访问于 2026-12-14）
- [Process Hollowing and PE Relocations — ired.team](https://www.ired.team/offensive-security/code-injection-process-injection/process-hollowing-and-pe-image-relocations) （访问于 2026-12-14）
