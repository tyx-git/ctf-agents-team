---
title: "CTF Misc - 无 dbghelp 的 LSASS 手工重建"
categories: ["misc"]
topics: ["lsass", "credential-dump", "virtualqueryex", "minidump", "memory-forensics", "ppl"]
signals: ["Sysmon 10 记录某 SourceImage 对 lsass.exe 的 GrantedAccess 为 0x1010/0x1410", "主机上没有 dbghelp.dll/dbgcore.dll 的加载记录，却出现对 lsass 的大段读取", "产物不是标准 MDMP 头，而是自定义容器或按区段切分的裸内存文件", "同一 lsass 句柄被反复打开，每次读 64KB–1MB，累计读量接近 LSASS 私有提交", "LSASS 以 PPL 运行（WinInit 事件 12 报 level 4），OpenProcess 返回 0x5", "内存镜像里存在 lsass.exe 的 PEB/LDR，但模块列表被抹或与磁盘版本不一致", "未签名的采集进程访问 lsass 后，Defender 的 ASR 事件与句柄审计同时出现"]
load_when: "加载本文的条件：题目给的是 LSASS 内存区段、残缺 dump 或只有原始内存镜像，要求在不依赖 dbghelp/MiniDumpWriteDump 的前提下重建可解析结构、定位凭据并解释句柄与读取节律的证据时。"
---

# CTF Misc - 无 dbghelp 的 LSASS 手工重建

> **适用版本**：Windows 10 1809–11 25H2 / Server 2019–2025 的 x64 进程（WOW64 交叉读取单列一节）；PPL 默认开启条件见 Win11 22H2+ 的自动启用规则。
> **最后更新**：2026-12-14
> **覆盖**：LSASS 区段枚举、分段读原语、手工拼装 MDMP 的三张流表、凭证结构定位与句柄侧检测面。
> **参考**：Microsoft Learn 的 LSA 保护与 VirtualQueryEx/MINIDUMP_HEADER 文档、Sysmon 事件定义、mimikatz 与 pypykatz 的开源实现。
> **边界**：与 `knowledge/misc-windows-edr-telemetry.md`、`knowledge/forensics-windows-memory.md` 分工：前者讲 Sysmon/ETW 如何记录句柄与进程访问，后者讲整机内存镜像的获取与时间线；本文只讲「只拿 LSASS 一个进程、不依赖 dbghelp」的重建路径。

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

1. **句柄形态**：Sysmon 10（ProcessAccess）里 `TargetImage=C:\Windows\System32\lsass.exe`，`GrantedAccess` 落在 `0x1010`（VM_READ+QUERY_LIMITED_INFORMATION）、`0x1410`、`0x143a`、`0x1fffff` 上；`SourceImage` 是一个不在系统目录的 PE。
2. **无 dbghelp 证据**：`Get-Process -Id <采集进程> | Select-Object -ExpandProperty Modules` 里没有 `dbghelp.dll`、`dbgcore.dll`；但在文件系统上出现了只按 64KB–1MB 切分的 `.bin/.dat` 片段。
3. **PPL 状态**：`Get-WinEvent -LogName System -ProviderName Microsoft-Windows-Wininit | Where-Object Id -eq 12` 的消息含 `LSASS.exe was started as a protected process with level: 4`，说明直读路径已被封死。
4. **注册表开关**：`HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` 为 `1` 表示带 UEFI 变量锁定，`2` 表示不带 UEFI 变量（只对 Win11 22H2+ 生效），缺省则看是否走自动启用。
5. **读节律**：采集进程对 lsass 的读取总量显著大于解析所需（常见 150MB+），且严格按页对齐、按 `VirtualQueryEx` 返回顺序推进，这是「先枚举后读」而不是「定点读」。
6. **产物结构**：文件头不是 `4D 44 4D 50`（`MDMP`），或是 MDMP 但流目录只有 3–4 个流、缺 `Memory64ListStream`，说明 dump 是手写的。
7. **模块表异常**：`lsassrv`/`lsasrv.dll` 的 BaseOfImage 与 `C:\Windows\System32\lsasrv.dll` 的 PE 头 `SizeOfImage` 不一致，或模块名是伪造字符串，多见于自建容器。
8. **审计事件**：开启「审核对象访问」并给 lsass 加 SACL 时，`4656`（请求句柄）与 `4663`（读）会成对出现，`ProcessName` 与 `AccessMask` 直接对应上面的掩码。
9. **Defender 侧**：`Microsoft-Windows-Windows Defender/Operational` 出现 ASR 规则 `Block credential stealing from the Windows local security authority subsystem (lsass.exe)` 的阻止/审核事件；规则 ID 以目标机 `Get-MpPreference` 输出为准。
10. **镜像内线索**：全内存镜像里 `lsass.exe` 的 `_EPROCESS` 存在、但 `InLoadOrderModuleList` 被摘链，或 PEB 指针被清零；这类题通常要求从 `lsasrv.dll` 的代码页反推基址。

## 核心知识点

### LSASS 里到底有什么：值得读的四类结构

- **登录会话链表**：`lsasrv.dll` 的全局 `LogonSessionList` 是一个 `_LIST_ENTRY` 双向链，节点是 `_MSV1_0_LIST_ENTRY`（x64 约 0x100–0x150 字节）。节点里存 LUID（`HighPart`/`LowPart`）、用户名与域名指针、以及指向 primary credential 的指针。
- **主凭证块**：NTLM hash、LM hash、SHA1（DPAPI 派生用）并不内联在节点里，而是各自 `LocalAlloc` 出来的独立小块，位于堆上。
- **Kerberos 票据**：`kerberos.dll` 维护全局票据表，票据以 `KRB_CRED` 形式驻留；票据缓存是 `klist` 的数据源，也是「拿到票据即可 PTT」的原因。
- **DPAPI 主密钥缓存**：LSASS 会缓存已解封的 master key（服务与用户会话），这是「读 LSASS 顺带拿到 DPAPI 旁路」的机制来源。
- 共同点：**全部在堆/私有提交页**，不在 `.text`。任何「只扫 image 段」的策略都会漏掉凭据；反之，只扫 `MEM_PRIVATE|PAGE_READWRITE` 就能覆盖绝大部分。
- 反面样本：WDigest 的明文缓存（`wdigest!l_LogSessList`）在 Win8.1/Server 2012 R2 之后默认不写入，只有把 `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` 置 1 才恢复；2023–2026 的实战与题目里默认按「空链」处理。

### 区段枚举：VirtualQueryEx 与 MEMORY_BASIC_INFORMATION

x64 下 `MEMORY_BASIC_INFORMATION` 的字段偏移（公开头文件布局，含 Win10 1803 起加入的 `PartitionId`）：

| 字段 | x64 偏移 | x86 偏移 | 取值关注点 |
| --- | --- | --- | --- |
| `BaseAddress` | 0x00 | 0x00 | 区段起点，按分配粒度对齐 |
| `AllocationBase` | 0x08 | 0x04 | 同一 `VirtualAlloc` 的基址，可用于合并区段 |
| `AllocationProtect` | 0x10 | 0x08 | 原始保护属性 |
| `PartitionId` | 0x14 | 无 | x64 独有，`WORD`，后面 2 字节填充 |
| `RegionSize` | 0x18 | 0x0C | 必须整段推进，不能按页猜 |
| `State` | 0x20 | 0x10 | `MEM_COMMIT=0x1000`、`MEM_RESERVE=0x2000`、`MEM_FREE=0x10000` |
| `Protect` | 0x24 | 0x14 | 见下 |
| `Type` | 0x28 | 0x18 | `MEM_PRIVATE=0x20000`、`MEM_MAPPED=0x40000`、`MEM_IMAGE=0x1000000` |

- 保护位：`PAGE_NOACCESS=0x01`、`PAGE_READONLY=0x02`、`PAGE_READWRITE=0x04`、`PAGE_WRITECOPY=0x08`、`PAGE_EXECUTE=0x10`、`PAGE_EXECUTE_READ=0x20`、`PAGE_EXECUTE_READWRITE=0x40`、`PAGE_EXECUTE_WRITECOPY=0x80`、`PAGE_GUARD=0x100`。
- 枚举循环：从 `0` 开始 `VirtualQueryEx(h, addr, &mbi, sizeof mbi)`，`addr += mbi.RegionSize`，直到返回 0 且 `GetLastError()==87`（`ERROR_INVALID_PARAMETER`，表示越过用户空间末尾）。
- 过滤：`State==MEM_COMMIT` 且 `(Protect & (PAGE_NOACCESS|PAGE_GUARD))==0`；`Type` 只用来做分类统计，不用来决定是否读——LSASS 的敏感数据在 `MEM_PRIVATE` 与 `MEM_MAPPED` 里都有。
- 一个常见误判：`PAGE_READONLY` 的 image 段（`.rdata`）里没有凭据，但 `PAGE_READONLY` 的私有页可能有（例如被 `VirtualProtect` 改过的堆页），不能一刀切跳过。

### 读原语：NtReadVirtualMemory、部分读与跨架构

- 调用链：`ReadProcessMemory` 在 kernelbase 里做参数校验后进 `ntdll!NtReadVirtualMemory`；两者都走 `MmCopyVirtualMemory`，差异只在错误表达。
- 返回值差异：`NtReadVirtualMemory` 返回 `NTSTATUS`，跨页失败时返回 `STATUS_PARTIAL_COPY (0x8000000D)` 并在 `NumberOfBytesRead` 里给出实际字节；`ReadProcessMemory` 把它翻译成 `FALSE` + `GetLastError()==299`（`ERROR_PARTIAL_COPY`）。按「整段失败」处理会丢掉后半段。
- 保护进程（PPL）：`OpenProcess(PROCESS_VM_READ)` 直接返回 `NULL`，`GetLastError()==5`；若只需要查询信息，`PROCESS_QUERY_LIMITED_INFORMATION (0x1000)` 仍可拿到，所以 `0x1010` 这个掩码在日志里很常见——它成功了打开、但读不了。
- 跨架构：32 位采集器读 64 位 lsass 时，`VirtualQueryEx` 只看得到 32 位地址空间（到 `0x7FFFFFFF`），必须换 64 位进程，或用 `NtWow64ReadVirtualMemory64`（参数是 64 位地址，返回 `NTSTATUS`）。
- 保护页：目标页带 `PAGE_GUARD` 时，读取会以 `STATUS_GUARD_PAGE_VIOLATION (0x80000001)` 失败；`ReadProcessMemory` 会先 `VirtualProtect` 再恢复，这也是它在 EDR 里更「吵」的原因之一。
- 读取粒度：单次 `NtReadVirtualMemory` 建议不超过一个区段，按 0x1000 对齐分块；一次要 64MB 会拉长内核态驻留时间，在 ETW-TI 与句柄审计里非常显眼。

### 手工重建 MDMP：流表、模块表与内存区间

标准 minidump 的结构足够简单，手写一个只含三张流的最小文件即可被 pypykatz 解析：

- 文件头 32 字节：`Signature='MDMP'`、`Version=0xA793`、`NumberOfStreams`、`StreamDirectoryRva`、`CheckSum`、`TimeDateStamp`、`Flags(8)`。
- 流目录：每条 12 字节，`StreamType`、`DataSize`、`Rva`。凭据解析最少需要 `SystemInfoStream(7)`、`ModuleListStream(4)`、`Memory64ListStream(9)`。
- `ModuleListStream`：开头 `ULONG32 NumberOfModules`，随后每项 `MINIDUMP_MODULE` 固定 108 字节——`BaseOfImage` 在 0x00（8 字节）、`SizeOfImage` 在 0x08、`ModuleNameRva` 在 0x14；模块名用 `MINIDUMP_STRING`（4 字节长度 = 字节数，后接 UTF-16LE）写在其 RVA 处。
- `Memory64ListStream`：`ULONG64 NumberOfMemoryRanges`、`ULONG64 BaseRva`，随后每项 16 字节（`StartOfMemoryRange`、`DataSize`）；所有区段数据从 `BaseRva` 起顺序排列。
- 模块表从哪来：活体进程可走 PEB，x64 下 `PEB.Ldr=+0x18`、`PEB_LDR_DATA.InLoadOrderModuleList=+0x10`，`LDR_DATA_TABLE_ENTRY` 里 `DllBase=+0x30`、`SizeOfImage=+0x40`、`FullDllName=+0x48`、`BaseDllName=+0x58`；裸镜像则靠扫描 PE 头与 `MZ`/`PE\0\0` 对齐推断。
- 为什么必须给对模块表：sekurlsa 系列解析要用 `lsasrv.dll`/`kerberos.dll`/`wdigest.dll` 的基址与大小做「模块内寻址」，模块表乱填会让所有偏移算错，表现是「结构找到了但字段全是垃圾」。

### 凭证结构定位：签名扫描而非固定偏移

- 不要用「Windows 版本 → 固定偏移」：`lsasrv.dll` 每次累积更新都会重排 `.data`，同一大版本不同补丁的偏移也可能不同。
- 可行做法是从模块基址出发，在 `.data` 可写段里定位链表头特征：`_LIST_ENTRY` 的 `Flink/Blink` 指向自身或相邻节点、相邻节点 `LUID.LowPart` 递增、字符串指针指向可读的 UTF-16 缓冲区。
- 拿到候选链表后逐节点校验：LUID 是否出现在 `Get-WinEvent` 的 4624/4634 里、用户名指针解引用是否为合法 `UNICODE_STRING`（`Length` 偶数、`MaximumLength <= 0x1000`）。
- 交叉验证是解题关键：解出的 NTLM hash 应能解开同机 DPAPI 的 master key，或与 `reg save` 出来的 SECURITY hive 中 LSA secret 派生结果一致；对不上说明结构版本选错。
- 对离线镜像：先 `windows.pslist`/`windows.memmap` 找到 lsass 的 DTB、再按 `EPROCESS->Peb` 找模块；模块被摘链时用 `windows.dlllist` 的物理扫描模式，或直接在镜像里搜 `MZ` + `lsasrv.dll` 的 UTF-16 字符串。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 版本/年份锚点与判据 |
| --- | --- | --- |
| 管理员+SeDebug 直读 LSASS | 已失效（新装机） | Win11 22H2+ 新装机、企业加入且支持 HVCI 时自动启用 LSA 保护（微软 LSA 保护文档，2025-03 更新）；WinInit 12 报 level 4 |
| 同上，但目标 `RunAsPPL=0` 或为旧装机 | 条件可用 | 2023–2026 的家庭版/旧镜像仍常见；先查注册表与 WinInit 12 再动手 |
| 内核驱动 / BYOVD 关 PPL 后读 | 条件可用 | 需要先解决驱动加载与 HVCI；2024 起 EDR 对「PPL 被改写」的检测已成熟，题目里常留驱动加载失败日志 |
| `PssCaptureSnapshot` 快照 | 窗口收窄 | 对 PPL 进程同样受保护；2024–2026 的 Sysmon 与 EDR 对快照调用链有专门规则 |
| 离线内存镜像 / 现成 dump | 仍然成立 | 2023–2026 CTF 主流路径：不需要绕过 PPL，只需要正确的结构解析 |
| `MiniDumpWriteDump` 直接调 | 已失效（PPL 下） | 依赖 dbghelp/dbgcore，且被 EDR 重点挂钩；PPL 下同样 `0x80070005` |
| WDigest 明文缓存 | 已失效 | Win8.1/Server 2012 R2 起默认关闭；仅 `UseLogonCredential=1` 的历史环境可见 |
| Credential Guard 隔离的凭据 | 已失效（对 LSASS 直读） | Win11 22H2+ 默认启用 VBS/CG（微软文档），LSAISO 中的秘密不在 LSASS 地址空间 |

判断顺序：先看 WinInit 12 与 `RunAsPPL`，再看是否有 PPL 绕过前提（驱动/漏洞），最后才决定是「活体读」还是「离线解析」。2024–2026 的新题几乎都落在最后一档。

### 检测面：句柄掩码、ASR 与读节律

- **句柄**：Sysmon 10 的 `GrantedAccess` 是最直接的证据；`0x1010` 通常是「打开成功但读不了」，`0x1410`/`0x143a` 才带 `VM_READ`，`0x1fffff` 是全权限。
- **调用栈**：Sysmon 10 的 `CallTrace` 字段能区分「RPM 直调」与「dbghelp 走 `MiniDumpWriteDump`」，前者栈上常见 `kernelbase!ReadProcessMemory`。
- **对象审计**：`4656`/`4663` 需要给 lsass 加 SACL 才会记，`AccessMask` 与上面的掩码一一对应，`ProcessName` 是采集器路径。
- **ASR**：`Block credential stealing from the Windows local security authority subsystem (lsass.exe)` 规则命中时会在 Defender 事件里留下阻止记录；审核模式只记不拦。
- **读节律**：把「读取总量 / LSASS 私有提交」与「打开句柄次数」做比值；正常诊断工具通常定点读几 MB，全量重建会接近 1.0。
- **产物侧**：无 dbghelp 的路径往往留下自建容器（缺 `MDMP` 头、缺模块表），这既是检测点也是出题点。
- **ETW-TI**：`Microsoft-Windows-Threat-Intelligence` 提供内核态的内存读事件，但消费者需 ELAM 签名；题目里若给了该 provider 的日志，说明出题人想考「谁在读」。

## 攻击链与解题流程

### Step 1：确认目标状态与可用路径

**目的**：先判断 LSASS 是否 PPL、采集进程是否 64 位、题目给的是活体还是镜像，避免在不可能的路上浪费时间。

**命令**：

```powershell
# 只读：PPL 状态与 LSASS 基本信息
Get-WinEvent -LogName System -ProviderName 'Microsoft-Windows-Wininit' -MaxEvents 20 -ErrorAction SilentlyContinue |
  Where-Object Id -eq 12 | Select-Object TimeCreated, Message
Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name RunAsPPL -ErrorAction SilentlyContinue
Get-Process lsass | Select-Object Id, StartTime, @{n='WS(MB)';e={[int]($_.WorkingSet64/1MB)}}
[Environment]::Is64BitProcess
```

**失败分支**：

- `RunAsPPL` 不存在但 WinInit 12 报 level 4 → 走的是 Win11 22H2+ 自动启用，注册表无值也不代表未保护，按 PPL 处理。
- `Get-Process lsass` 报 `Access is denied` → 当前账户连 `PROCESS_QUERY_LIMITED_INFORMATION` 都没有，先解决权限；题目里这通常意味着要转向离线镜像。
- `[Environment]::Is64BitProcess` 为 `False` → 立刻换 64 位宿主，否则 `VirtualQueryEx` 只能枚举到 0x7FFFFFFF，后面的读全会 `0x8000000D`。

### Step 2：枚举区段并落成索引

**目的**：得到一张「起始地址 / 大小 / 保护 / 类型」的表，作为后续读取与重建 MDMP 的唯一依据。

**命令**：

```powershell
# 只读：用 P/Invoke 枚举（脚本见「工具与脚本模板」，输出 CSV）
.\Get-LsassRegions.ps1 -ProcessId (Get-Process lsass).Id |
  Export-Csv .\lsass_regions.csv -NoTypeInformation -Encoding UTF8
Import-Csv .\lsass_regions.csv | Group-Object Type, Protect |
  Select-Object Name, Count, @{n='MB';e={[math]::Round((($_.Group | Measure-Object Size -Sum).Sum)/1MB,1)}}
```

**失败分支**：

- `VirtualQueryEx` 返回 0 且 `GetLastError()==87`：正常结束，不是错误。
- 中途返回 0 且错误是 `5`：句柄权限不足（只有 `0x1010`），改用 `PROCESS_QUERY_INFORMATION|PROCESS_VM_READ` 打开，或确认 PPL。
- 表里出现大量 `Size=0` 行：`RegionSize` 读错（x64 上取到 0x10 或 0x14），按上面的偏移表核对结构体定义。

### Step 3：按区段分段读取并计算证据哈希

**目的**：把 LSASS 的可读区段落盘，同时记录每段的 SHA-256，保证「读到的就是后来的」且可复现。

**命令**：

```powershell
# 只读：按索引逐段读，写入 raw 文件 + 清单（不修改目标进程）
$h = [LsassTools]::OpenForRead((Get-Process lsass).Id)
$i = 0
foreach ($r in (Import-Csv .\lsass_regions.csv)) {
  $buf = [LsassTools]::ReadRegion($h, [uint64]$r.BaseAddress, [int]$r.Size)
  if ($null -eq $buf) { continue }
  $p = Join-Path .\raw ("{0:x16}_{1}.bin" -f [uint64]$r.BaseAddress, $i++)
  [IO.File]::WriteAllBytes($p, $buf)
}
```

```powershell
# 只读：核对清单与总量
Get-ChildItem .\raw\*.bin | Measure-Object Length -Sum |
  Select-Object Count, @{n='TotalMB';e={[math]::Round($_.Sum/1MB,1)}}
Get-FileHash .\raw\*.bin -Algorithm SHA256 | Export-Csv .\raw\hashes.csv -NoTypeInformation
```

**失败分支**：

- 某些段 `0x8000000D`（`ERROR_PARTIAL_COPY` / 299）：按返回的实际字节截断并继续，不要整段丢弃；记录「请求大小 vs 实读」用于后面的节律分析。
- 单段返回 `0x80000001`：命中 `PAGE_GUARD`，跳过该段并在索引里标记，避免反复触发。
- 读到的全是 0：目标页被换出且 `MEM_COMMIT` 但无物理页，属正常；统计上表现为「大量零页」，不要当成解密失败。

### Step 4：拼装最小 MDMP 并验证结构

**目的**：把 raw 片段转成 pypykatz/mimikatz 能吃的 minidump，验证模块表与内存区间是否自洽。

**命令**：

```powershell
# 只读：校验生成的 dump 头与流目录（不解析凭据）
python .\check_mdmp.py .\lsass_rebuilt.dmp
```

```text
streams=3  SystemInfo(7)  ModuleList(4)  Memory64List(9)
modules=214  memory_ranges=1831  total_mem=612.4 MB
lsasrv.dll base=0x7ffb2c1a0000 size=0x1f6000
```

**失败分支**：

- `check_mdmp.py` 报 `not a minidump`：文件头签名写错或 `Version` 不是 0xA793；用 `Format-Hex -Count 32` 直接看前 32 字节。
- pypykatz 报 `Unable to find lsasrv.dll in module list`：模块表没写或 `ModuleNameRva` 指向错误；先用 `ModuleListStream` 校验器打印全部模块名。
- pypykatz 报 `Minidump has no memory`：`Memory64ListStream` 的 `BaseRva` 与实际数据起点不一致（常见是忘了把流头 16 字节算进去）。
- 解析出的字段全是乱码：模块 `SizeOfImage` 用了磁盘文件的大小而不是内存镜像大小，偏移计算整体错位。

### Step 5：定位凭据并做交叉验证

**目的**：从重建结果里取出可验证的凭据（NTLM hash、Kerberos 票据、DPAPI master key），并用第二条证据链确认结构没解错。

**命令**：

```powershell
# 只读：离线解析，输出到文件后人工比对（不在目标机执行任何写操作）
pypykatz lsa minidump .\lsass_rebuilt.dmp > .\lsa.txt
Select-String -Path .\lsa.txt -Pattern 'Username|NT:|SHA1|Kerberos' | Select-Object -First 40
```

```powershell
# 交叉验证：同机 DPAPI master key 能否被解出的口令/hash 打开（见 DPAPI 篇）
Get-ChildItem "$env:APPDATA\Microsoft\Protect" -Recurse -File |
  Select-Object FullName, Length, LastWriteTime
```

**失败分支**：

- `lsa.txt` 里只有 `Username` 没有 `NT:`：命中的是 WDigest 空链或结构版本不符，改用 `msv1_0` 链的 LUID 反查 4624 事件核对。
- hash 解出来但 DPAPI 打不开：说明取到的是 LM hash 或旧结构，检查 `_MSV1_0_LIST_ENTRY` 的凭据指针偏移。
- Kerberos 段为空但 `klist` 有票据：票据在 `kerberos.dll` 的另一个全局表里，换票据表而非登录会话表。
- 全流程在 PPL 主机上做活体读：`OpenProcess` 就失败（`0x5`），这不是解析问题，回到 Step 1 换离线路径。

## 常见变体与绕过

### 变体 1：只读私有可写页

跳过所有 `MEM_IMAGE`，只读 `MEM_PRIVATE|PAGE_READWRITE`。体积能降一个数量级，代价是拿不到模块表信息，需要另外从磁盘 PE 推 `SizeOfImage`。

### 变体 2：按 VAD 顺序而非地址顺序读

读顺序与内核 `VadRoot` 遍历一致，读节律更像合法诊断工具；缺点是实现复杂，且顺序本身也会成为指纹。

### 变体 3：分块大小随机化

每块 4KB–1MB 随机，规避「固定 64KB 步长」的规则；但累计读量与页对齐特征不变，规则一旦按总量判定仍然命中。

### 变体 4：不开新句柄，复用已有句柄

从父进程继承或从 `System Informer` 之类的工具进程复制句柄，减少 `OpenProcess` 次数；`4663` 仍会记录读操作，`SourceProcessId` 会指向持有句柄的进程。

### 变体 5：借 `PssCaptureSnapshot` 拿快照

快照进程自身仍受 PPL 保护，但快照句柄的访问掩码与 `OpenProcess` 不同；2024 后的检测规则会同时看 `PssCaptureSnapshot` 调用与后续 `PssQuerySnapshot`。

### 变体 6：离线镜像里的 lsass

题目只给 raw 镜像时，先用 Volatility 3 的 `windows.pslist`/`windows.memmap` 拿 DTB，再按 `EPROCESS->Peb` 取模块；被摘链则扫 `MZ` + UTF-16 模块名。

### 变体 7：崩溃转储改走 `WerFault`

用 `WerFault.exe` 生成 `lsass.exe.<pid>.dmp`（进程崩溃时的全内存转储），再离线解析；优点是不需要 dbghelp 在采集侧，缺点是必须先让进程崩，且 `WerFault` 目录会成为明显残留。

### 变体 8：把 MDMP 伪装成合法转储

把自建容器的 `TimeDateStamp`、`CheckSum` 和模块路径改成系统路径，规避「非标准 dump」的静态规则；破绽在流表顺序与缺失流（合法 full dump 通常还有 `ThreadList`、`UnloadedModuleList`）。

### 变体 9：只重建模块表不重建内存

用于回答「lsass 里加载了哪些非系统模块」这类题；此时不需要读堆，只需要 PEB/LDR，检测面也从「大段读」变成「`0x1010` 句柄 + 少量读」。

### 变体 10：先加密再落盘

分段读到的数据先 XOR/AES 落到临时文件，最后在别的机器上重组；检出点从「读 lsass」扩展到「临时文件熵值异常 + 无 dbghelp 的解析进程」。

## 工具与脚本模板

1. **System Informer（原 Process Hacker）**：查看 lsass 的 Protection 列（`PsProtectedSignerWinTcb-Light`）与句柄表，只读观察即可确认 PPL。
2. **WinDbg**：`!process 0 0 lsass.exe`、`dt _PEB`、`dt _LDR_DATA_TABLE_ENTRY`，用于核对结构偏移；参数以 `.hh` 为准。
3. **Volatility 3**：`windows.pslist`、`windows.memmap`、`windows.dlllist`、`windows.handles`，离线镜像的主力。
4. **pypykatz**：`lsa minidump`、`dpapi masterkey`，纯 Python，便于在 Linux CTF 主机上跑。
5. **mimikatz**：`sekurlsa::*` 模块用于对照结构定义与字段名；参数以模块内 `::` 帮助为准，不在目标机执行写操作。
6. **Sysmon**：事件 10（ProcessAccess）提供 `GrantedAccess`、`CallTrace`、`SourceImage`，是判断读原语的第一手材料。
7. **Process Monitor**：过滤 `Path contains lsass` 与 `Operation is Process Profiling`，观察采集器的文件落盘节奏。
8. **API Monitor**：挂钩 `NtReadVirtualMemory`/`VirtualQueryEx`，在实验机上记录调用序列与每次长度。
9. **dump_syms / llvm-pdbutil**：从 PDB 里取 `lsasrv.dll` 的结构布局与字段偏移，替代猜测。
10. **YARA**：对重建出的 dump 扫 `_MSV1_0_LIST_ENTRY` 特征与模块名字符串，快速判断结构版本。
11. **010 Editor / HxD**：手工核对 MDMP 头、流目录与模块表，适合题目只给几百字节片段时。
12. **只读核查脚本**（Python，解析 MDMP 流表与模块表，不碰凭据）：

```python
#!/usr/bin/env python3
"""check_mdmp.py：只读打印 minidump 的流目录与模块表，用于验证手工重建的结构。"""
import struct
import sys

STREAMS = {3: "ThreadList", 4: "ModuleList", 5: "MemoryList", 6: "Exception",
           7: "SystemInfo", 9: "Memory64List", 15: "MemoryInfoList",
           16: "ThreadInfoList", 17: "HandleData"}


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def read_string(buf, rva):
    size = u32(buf, rva)
    return buf[rva + 4: rva + 4 + size].decode("utf-16-le", "replace")


def main(path):
    data = open(path, "rb").read()
    if data[:4] != b"MDMP":
        sys.exit("not a minidump: %r" % data[:4])
    version, nstreams, dir_rva = u32(data, 4), u32(data, 8), u32(data, 12)
    print("version=0x%x streams=%d dir_rva=0x%x size=%d" % (version, nstreams, dir_rva, len(data)))
    streams = {}
    for i in range(nstreams):
        stype, dsize, srva = struct.unpack_from("<III", data, dir_rva + i * 12)
        streams[stype] = srva
        print("  stream=%-3d %-14s size=%-10d rva=0x%x" % (stype, STREAMS.get(stype, "?"), dsize, srva))
    if 4 in streams:
        rva, count = streams[4], u32(data, streams[4])
        print("modules=%d" % count)
        for j in range(min(count, 40)):
            base = rva + 4 + j * 108
            name = read_string(data, u32(data, base + 0x14))
            print("  %-28s base=0x%x size=0x%x" % (name, u64(data, base), u32(data, base + 8)))
    if 9 in streams:
        count, base_rva = u64(data, streams[9]), u64(data, streams[9] + 8)
        total = sum(u64(data, streams[9] + 16 + k * 16 + 8) for k in range(count))
        print("memory_ranges=%d data_rva=0x%x total=%.1f MB" % (count, base_rva, total / 1048576))


if __name__ == "__main__":
    main(sys.argv[1])
```

> 脚本只读文件并打印结构，不打开进程、不写盘、不解析凭据；用于在 CTF 里先证明「手工 dump 结构自洽」再谈解出 hash。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 32 位进程枚举 64 位 lsass | 区段表最大地址停在 `0x7FFFFFFF` | WOW64 地址空间隔离 | `[Environment]::Is64BitProcess`；改 64 位宿主或 `NtWow64ReadVirtualMemory64` |
| 结构体偏移用 x86 的 | `RegionSize` 取成小值、循环暴走 | x64 多出 `PartitionId` 与填充 | 按上表核对 0x18/0x20/0x24；打印一条已知区段验证 |
| 把 `0x8000000D` 当整段失败 | 每段只读到第一页 | 部分读语义：返回实际字节数 | 读 `NumberOfBytesRead`，按返回值切分续读 |
| 认为 `0x1010` 能读内存 | `OpenProcess` 成功但 `ReadProcessMemory` 返回 5 | 缺 `PROCESS_VM_READ` | 看 Sysmon 10 的 `GrantedAccess`；重开句柄 |
| 忽略 PPL | 管理员也拿不到 `VM_READ` | Win11 22H2+ 自动启用 LSA 保护 | WinInit 12 的 level 与 `RunAsPPL` |
| MDMP 漏写模块表 | pypykatz 找不到 `lsasrv.dll` | 只写了 Memory64List | `check_mdmp.py` 打印 modules 数 |
| `Memory64List` 偏移算错 | 解析出的页面全是零 | `BaseRva` 与实际数据起点差 16 字节流头 | 用 `check_mdmp.py` 的 `data_rva` 与文件长度对账 |
| 只扫 image 段 | 结构地址找到了、字段全空 | 凭据在堆/私有页 | 统计 `Type=MEM_PRIVATE` 的读取占比 |
| 版本偏移当常量 | 同版本换补丁后解析失败 | `lsasrv.dll` `.data` 重排 | 用签名扫描 + LUID 交叉校验 |
| 把 WDigest 空链当失败 | 只有用户名没有明文 | Win8.1+ 默认关闭 | 查 `UseLogonCredential`，改看 msv1_0 链 |

## 进阶方向

- **MDMP 完整性评分**：写一个工具对 dump 的流组合打分（是否有 `ThreadList`、`UnloadedModuleList`、`HandleData`），用它区分「合法 full dump」与「手工重建」。
- **跨版本结构指纹**：对 19041/22621/26100 的 `lsasrv.dll` 提取 `_MSV1_0_LIST_ENTRY` 的字段偏移表，做成查表而非硬编码。
- **ETW-TI 对照实验**：在实验机上开启 Threat-Intelligence provider，对比 RPM、`NtReadVirtualMemory`、`PssQuerySnapshot` 三种读法的事件差异。
- **PPL 绕过面收敛**：梳理 2023–2026 公开的 PPL 绕过路径与各自的驱动/漏洞前提，重点看「加载失败日志」而非利用代码。
- **内存镜像的 lsass 定位**：对比 `EPROCESS->Peb` 与物理扫描两种定位法在摘链样本上的成功率。
- **CTF 出题**：给一份缺模块表的自建 dump + 一段 Sysmon 10 日志，要求选手先证明结构、再解释 `GrantedAccess` 与读量的矛盾。

## 参考来源

1. [Microsoft Learn — Configure added LSA protection](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection)（访问于 2026-12-14）
2. [Microsoft Learn — VirtualQueryEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualqueryex)（访问于 2026-12-14）
3. [Microsoft Learn — MEMORY_BASIC_INFORMATION](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-memory_basic_information)（访问于 2026-12-14）
4. [Microsoft Learn — MiniDumpWriteDump](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/nf-minidumpapiset-minidumpwritedump)（访问于 2026-12-14）
5. [Microsoft Learn — OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess)（访问于 2026-12-14）
6. [Sysinternals — Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)（访问于 2026-12-14）
7. [MITRE ATT&CK — T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/)（访问于 2026-12-14）
8. [gentilkiwi/mimikatz](https://github.com/gentilkiwi/mimikatz)（访问于 2026-12-14）
9. [skelsec/pypykatz](https://github.com/skelsec/pypykatz)（访问于 2026-12-14）
