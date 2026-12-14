---
title: "CTF Forensics - ETW 用户态补丁致盲"
categories: ["forensics"]
topics:
  - "EtwEventWrite 系列到 NtTraceEvent 的收敛路径"
  - "本进程内 ntdll .text 补丁的作用域与 COW 私有页"
  - "内核 provider 与跨进程 provider 为何照常发事件"
  - "内存 vs 磁盘 ntdll 对比与私有页定位"
  - "日志缺失本身如何被证明的取证闭环"
signals:
  - "ntdll 镜像区间内出现 MEM_PRIVATE 且保护为 RWX 的页"
  - "同一进程在 Sysmon EID 1 中存在但 4104/AMSI/ETW-TI 事件为零"
  - "PowerShell 400/600 存在而同一会话 4104 全部缺失"
  - "EtwEventWrite 函数首字节与其磁盘副本不一致（ret 或 xor eax,eax）"
  - "ETW-TI 出现 NtProtectVirtualMemory 对 ntdll 映像页设 PAGE_EXECUTE_READWRITE"
  - "进程存在大量 Kernel-Process 事件但没有任何用户态 provider 事件"
  - "AMSI 提供程序事件缺失而脚本内容却出现在 PSReadLine 历史中"
  - "跨进程 provider（如 Defender 侧）对该进程仍有遥测输出"
load_when: "怀疑或需要制造“进程仍在跑但 ETW 遥测消失”的缺口时加载本文"
---

# CTF Forensics - ETW 用户态补丁致盲

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2 / Server 2025（x64 与 ARM64；WOW64 进程路径略有差异），以 ntdll 中 `EtwEventWrite` 导出仍存在为前提。
> **最后更新**：2026-12-14
> **覆盖**：EtwEventWrite 调用链、用户态补丁的作用域边界、COW 私有页与内存对比取证、日志缺失的证明方法。
> **参考**：Microsoft ETW API 文档、SpecterOps 关于 ETW 篡改的分析、MITRE T1562 相关条目（见文末参考来源）。
> **边界**：本文只讨论用户态、单进程内的致盲；内核侧摘链与 ETW-TI provider 本身被关掉写入 `knowledge/forensics-etwti-registration-dkom`，EDR 遥测体系全貌见 `knowledge/misc-windows-edr-telemetry`，AMSI 侧补丁见 `knowledge/misc-windows-amsi-bypass-current`。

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

ETW 用户态致盲的本质是**把“事件产生者”打哑**，而不是把“事件的消费者”打哑。所有取证判据都围绕这一点展开：只要能证明该进程在别的通道里留下了痕迹，就能反证它本该产生的用户态事件缺失。

| 现象 | 说明 | 优先核对 |
| --- | --- | --- |
| ntdll 映像区间出现 `MEM_PRIVATE` + `RWX` 页 | 写 `.text` 触发写时复制，产生不与磁盘映射共享的私有页 | VAD 中该页的 `Type`/`Protection` 与所属模块 |
| Sysmon EID 1 有该进程，但 4104/AMSI 事件为零 | 进程创建由内核侧捕获，用户态事件由补丁进程自己发 | 同时间段其他 PowerShell 会话是否有 4104 |
| `400`/`600` 存在而同一会话 `4104` 全缺 | 引擎启动事件由宿主发，脚本块事件经由 `EtwEventWrite` 路径 | 引擎事件与脚本执行时间的先后 |
| `EtwEventWrite` 首字节与磁盘副本不同 | 单字节 `ret` 或 `xor eax,eax; ret` 短桩 | 与磁盘 ntdll 的同 RVA 字节对比 |
| ETW-TI 出现对 ntdll 映像页的 `PAGE_EXECUTE_READWRITE` 变更 | 补丁前的 `NtProtectVirtualMemory` 调用 | TI 事件里的调用栈与目标地址 |
| 大量 Kernel-Process 事件但零用户态 provider 事件 | 内核 provider 不受用户态补丁影响，反而放大了“缺口” | 两类通道的时间对齐 |
| AMSI 事件缺失但脚本内容出现在 PSReadLine 历史 | 历史文件由宿主直接写，不经 ETW | `ConsoleHost_history.txt` 与 4104 的对应 |
| 跨进程 provider 仍有该进程遥测 | 事件由别的进程/驱动发出，与本进程补丁无关 | 事件 `Execution ProcessID` 是否为该进程 |

补充弱判据：进程加载的 ntdll 版本与系统目录不一致（侧加载/重打包）、进程 VAD 中出现第二份 ntdll 映射、`EtwEventWrite` 所在页的 `WorkingSet` 中该页为 modified。

## 核心知识点

### 收敛点：八个导出最后都走同一条内核路径

ntdll 暴露的写入接口不止一个，但它们在同一处汇合：

- `EtwEventWrite`：最常用入口，manifest provider 与 TraceLogging 都走它。
- `EtwEventWriteEx`：带 activity ID、related activity、flags，`EtwEventWrite` 内部会转发到它。
- `EtwEventWriteFull`：允许指定 provider handle、descriptor、event ID 等，是内部主实现。
- `EtwEventWriteString` / `EtwEventWriteTransfer` / `EtwEventWriteNoRegistration`：不同便利封装，最终同样进入 `EtwpEventWriteFull`。
- `NtTraceEvent`：真正的系统调用边界，参数是 `_ETW_WRITE_EVENT` 结构。

调用关系可以压缩成一句：**`EtwEventWrite*` → `EtwpEventWriteFull`（用户态组装/启用检查）→ `NtTraceEvent`（陷入内核）→ 内核按 provider 启用状态写入会话缓冲区**。

这条链有两个直接推论：

1. 补在越靠前的位置，覆盖的入口越少；补在 `EtwpEventWriteFull` 或 `NtTraceEvent` 覆盖全部入口，但更容易误伤非事件类调用（`NtTraceEvent` 还承载其他 trace 控制路径）。
2. `EtwEventEnabled` 之类的预检查发生在用户态，返回 false 时上层连组装都省了——这既是性能优化，也是攻击者最喜欢的“低成本致盲点”。

### 为什么单字节补丁有效，又为什么短命

**有效的原因**：很多 provider 的写入路径最终都会无条件进 `EtwEventWrite`，而调用方不检查返回值、也不重试。把一个函数改成“立即返回 0 的短桩”（单字节 `ret`，或 `xor eax,eax; ret` —— 具体字节不在此给出），调用方看到的是 `STATUS_SUCCESS`，行为上毫无异常，事件却再也没进内核。

**短命的三个原因**：

1. **作用域只有本进程**。补丁写在本进程的私有地址空间里，新起的进程重新映射磁盘上的干净 ntdll，补丁自动失效。所以这类手法必须“每个敏感进程各打一次”，或者靠注入/远程线程在目标进程里重复执行。
2. **写 `.text` 会触发写时复制**。ntdll 是映像节（`MEM_IMAGE`），写入会让内核为该页创建私有副本，页属性从 `R-X` 变成 `RWX` 或 `RW-`。这个变化在 VAD 里非常显眼，也是内存取证的第一判据。
3. **不改变磁盘文件，也不改变映像节本身**。`Get-FileHash` 查不到任何异常，但同样地，任何“磁盘 vs 内存”的对比都能一眼看出差异——攻防双方都清楚这一点。

### 影响面：哪些事件会消失，哪些不会

这是最容易写错的一节。判断标准只有一个：**事件是谁发的**。

| 事件来源 | 典型例子 | 用户态补丁是否影响 |
| --- | --- | --- |
| 被打补丁的进程自己 | .NET `4104` 脚本块、部分 AMSI 遥测、应用自定义 provider | 消失 |
| 内核 provider | `Kernel-Process`、`Kernel-File`、`Kernel-Network`、`Kernel-Registry` | 不受影响 |
| 内核驱动自己发的事件 | Sysmon 的 EID 1/3/7/8/11（由驱动侧产生） | 不受影响 |
| 其他进程的 provider | Defender 的 `MsMpEng.exe`、EDR 服务进程 | 不受影响 |
| 由宿主直接落盘 | PSReadLine 历史、Prefetch、Amcache、USN | 不受影响 |
| ETW-TI | 内核侧对可疑 API 的遥测 | 不受影响（但要另防摘链） |

因此“补丁致盲”在真实场景里永远是**局部缺口**：进程创建、文件落地、网络连接通常还在，消失的是**进程内部语义**——执行了什么脚本、调用了什么 API、provider 报告了什么。CTF 题目正是围绕“局部缺口 + 其他通道的残留”来设计。

### 检测侧：日志缺失本身如何被证明

“日志缺失”不是证据，“**本该有而没有**”才是证据。可操作的证明路径有四条：

1. **存在性反证**：用内核侧/宿主侧数据证明进程确实运行过。Sysmon EID 1、Security 4688、Prefetch、Amcache、USN 中的可执行文件落地时间，任一条即可锚定进程生命周期。
2. **同类基线反证**：同一台机器上其他 PowerShell 会话有 4104，而目标会话只有 400/600。缺口的形状（时间窗、进程、用户）比缺口本身更有价值。
3. **调用侧反证**：ETW-TI 中对该进程的 `NtProtectVirtualMemory`/`NtWriteVirtualMemory` 事件，说明有人在它内部改过内存；即使 TI 事件也被压制，VAD 私有页仍然存在。
4. **内容侧反证**：脚本内容出现在 PSReadLine 历史、转录日志（`Start-Transcript`）、命令行审计（4688 的 `CommandLine`）里，而 4104 没有对应条目——同一条脚本，两个来源，一个有一个没有。

四条的联合表述才是取证结论：“该进程在 T1–T2 存活（Sysmon 1），同机其他会话有 4104（基线），该进程内存中 ntdll 存在私有 RWX 页（VAD），且其 4104 为零（缺口）。”

### 内存完整性与自洽性校验

三种粒度的校验，从粗到细：

- **页级**：枚举 VAD，找 `Type=MEM_PRIVATE` 且落在某个 `MEM_IMAGE` 区域内部的页；正常映像节的所有页都应是 `MEM_IMAGE`。
- **区段级**：把内存中的 ntdll `.text` 与磁盘 ntdll 的同 RVA 区间逐字节对比，差异应聚成 1–16 字节的小簇（短桩）而不是散点。
- **函数级**：用导出表把差异 RVA 映射到最近的导出符号，通常正好落在 `EtwEventWrite`/`EtwpEventWriteFull`/`NtTraceEvent` 的序言内。

自洽性还要看“时间”：私有页的创建时间无法直接读，但可以通过 ETW-TI 的 `NtProtectVirtualMemory` 事件、或该进程首次出现“有内核事件、无用户态事件”的时刻来框定。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `EtwEventWrite` 自 Vista 起稳定导出 | 单点补丁长期可用 | 仍存在，但部分路径改走 `EtwEventWriteEx/Full` |
| Win8+ TraceLogging 普及 | 仅补 `EtwEventWrite` 会漏掉部分事件 | 需同时覆盖 Ex/Full 或直接补 `NtTraceEvent` |
| Win10 引入 CFG/CET 相关缓解 | 不影响对 `.text` 的数据写入 | 用户态数据页写入不受 CFG 约束 |
| HVCI（Win10 起，默认开启于新设备） | 只保护内核代码完整性 | **不覆盖用户态**，对本手法无抑制作用 |
| Win11 22H2+ 内核态 ETW-TI 强化 | TI 侧可观测到内存改写 | 补丁本身仍能绕过 TI 的“事件产生”，但动作会被 TI 记录 |
| Win11 24H2 / Server 2025 | 未见 `EtwEventWrite` 导出被移除 | 按 23H2 同构处理，实测为准 |
| 2024–2026 检测重心 | 从“查补丁字节”转向“查缺口 + 查私有页” | 单纯补丁的存活时间持续下降 |

## 攻击链与解题流程

### Step 1 固定现场：内存镜像、磁盘 ntdll 与进程清单

**目的**：取得“内存中的 ntdll”和“磁盘上的 ntdll”两份可比对样本，同时固定进程存活状态。

**命令**：

```powershell
# 全量内存（需管理员/相应权限）
winpmem_mini_x64.exe C:\case\mem.raw
# 单进程 minidump（更快，但只含该进程地址空间）
procdump64.exe -ma -o <PID> C:\case\proc.dmp
# 磁盘基准
Copy-Item C:\Windows\System32\ntdll.dll C:\case\ntdll.disk.dll
Get-FileHash C:\case\ntdll.disk.dll -Algorithm SHA256
Get-Process | Select-Object Id,ProcessName,StartTime | Export-Csv C:\case\procs.csv
```

**失败分支**：`procdump` 被保护进程拒绝（PPL/受保护进程）时改抓全量内存；两者都失败说明现场已不可信，退化为“日志侧证明缺口”的单腿结论，不能声称内存被改。

### Step 2 定位私有页：VAD 与 malfind

**目的**：证明 ntdll 映像区间里存在不属于映像的私有页。

**命令**：

```powershell
vol -f C:\case\mem.raw windows.vadinfo | findstr /i "ntdll"
vol -f C:\case\mem.raw windows.malfind --pid <PID>
vol -f C:\case\mem.raw windows.dlllist --pid <PID> | findstr /i ntdll
```

**失败分支**：`vadinfo` 在该 build 上符号不全导致 `Protection` 缺失，改用 `malfind` 的输出做交叉；两者都无输出时，用 dump 文件在 WinDbg 里 `!vad` 手工看。

### Step 3 字节级对比：内存 ntdll vs 磁盘 ntdll

**目的**：把“有私有页”升级为“哪个函数被改、改成了什么”。

**命令**：

```powershell
# 从 dump 中把 ntdll 映像导出为文件（Volatility 或 WinDbg .writemem）
vol -f C:\case\mem.raw windows.dumpfiles --pid <PID> --filter ntdll
python ntdll_diff.py C:\case\ntdll.disk.dll C:\case\ntdll.mem.dll
```

**失败分支**：dump 出的 ntdll 头部损坏（页未全部驻留），先用 `windows.memmap --dump` 补齐该模块区间；补齐后仍有缺页，只能做“该 RVA 处字节不可读”的结论，不要臆测内容。

### Step 4 日志侧证明缺口：三通道对齐

**目的**：用存在性反证 + 同类基线反证，把“缺失”变成可陈述的证据。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=400,600,4104} -MaxEvents 500 |
  Group-Object Id,@{e={$_.Properties[0].Value}} | Sort-Object Count -Descending
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} -MaxEvents 200 |
  Where-Object { $_.Message -match 'powershell' }
wevtutil qe Microsoft-Windows-Threat-Intelligence /q:"*[System[(EventID=*)]]" /c:20 /f:xml
```

**失败分支**：TI 通道未启用（默认通常未开）时会返回空，不能据此否定内存改写；改用 VAD 证据。`4104` 需要在脚本块日志策略开启的前提下才有基线，策略关闭时“零 4104”毫无意义。

### Step 5 合成时间线并交叉验证

**目的**：把内存证据、缺口、进程生命周期三者的时间对齐，形成可复述的结论。

**命令**：

```powershell
log2timeline.py --parsers winevtx,prefetch,usnjrnl C:\case\tl.plaso C:\case\artifacts
psort.py -o l2tcsv C:\case\tl.plaso "date > '2026-12-01' and date < '2026-12-02'" > C:\case\tl.csv
```

**失败分支**：时间线里出现“进程启动早于补丁时刻”但缺口从启动就已存在，说明补丁不是在运行期打的，而是**加载期**（侧加载/重打包 ntdll）——此时应转向模块签名与加载路径，不要继续在内存补丁上找证据。

## 常见变体与绕过

1. **补 `EtwEventWrite` 为短桩**：最常见，覆盖多数 manifest provider 与 TraceLogging；漏掉走 `EtwEventWriteEx/Full` 的调用方。
2. **补 `EtwpEventWriteFull`**：覆盖全部写入入口，但函数未导出，需要特征码定位，稳定性差、跨 build 易崩。
3. **补 `NtTraceEvent`**：覆盖面最大，但会波及非事件类 trace 调用，容易出现功能异常（反而暴露）。
4. **IAT/Hook 转发**：不写 ntdll，改调用方模块的导入表或做 trampoline，把调用导到自己的空实现。内存上表现为调用方模块的私有页被改，而不是 ntdll。
5. **临时恢复（hook + 原函数转发）**：默认转发到原函数，仅在特定条件（特定 provider/事件 ID）下丢弃，避免全局静默导致的行为差异。
6. **硬件断点法**：用调试寄存器在 `EtwEventWrite` 上下断点并改写返回，不改任何代码字节，`MEM_IMAGE` 页保持干净——检测只能靠线程的 `Dr` 寄存器状态与异常分发行为。
7. **禁用 provider 的启用位（用户态可行的部分）**：通过 `EtwEventSetInformation`/provider 回调让特定 provider 不进 enabled 状态；对已启用的会话无效。
8. **宿主级关闭**：改 PowerShell 的脚本块日志策略、改注册表让 provider 不注册，属于“配置致盲”，会留下注册表与策略变更痕迹，与内存补丁是两类证据。
9. **注入 + 远程补丁**：由 loader 进程对目标进程 `NtWriteVirtualMemory` 后 `NtProtectVirtualMemory`，目标进程本身没有可疑模块，但 TI 会记录跨进程写。
10. **进程镂空/替换 ntdll 映射**：把整个 ntdll 换成自备副本再打补丁，`MEM_IMAGE` 区域本身来自另一个文件——检测要对比模块路径与磁盘文件哈希。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `winpmem` / `DumpIt` | 全量内存采集 | 是 |
| `procdump` | 单进程 minidump（含私有页） | 是 |
| Volatility 3（`vadinfo`/`malfind`/`dlllist`/`memmap`） | 私有页与模块定位 | 是 |
| WinDbg（`!vad`/`.writemem`/`!dh`） | 精确导出模块区间与结构 | 是 |
| `dumpbin /exports` | 导出表与 RVA 参考 | 是 |
| `pefile` / `capstone` | 脚本化解析与反汇编差异簇 | 是 |
| Process Hacker / System Informer | 在线看 VAD 与线程 `Dr` 寄存器 | 是（只读视图） |
| `Get-InjectedThread` | 找可疑注入线程 | 是 |
| `hollows_hunter` | 批量扫描可疑进程内存 | 是 |
| Sysmon | 内核侧事件做存在性反证 | 是（读取） |
| `wevtutil` / `Get-WinEvent` | 4104/400/600/TI 查询 | 是（`qe`） |
| `log2timeline` / `psort` | 多源时间线归一 | 是 |

内置脚本（只读）：把“内存中的 ntdll”与“磁盘上的 ntdll”逐字节对比，用导出表把差异 RVA 映射到最近的导出函数名，输出差异簇与函数归属。纯标准库实现，可直接复制运行。

```python
#!/usr/bin/env python3
# ntdll_diff.py —— 只读对比两份 PE（磁盘 vs 内存），定位 .text 差异簇并映射到导出函数
# 用法: python ntdll_diff.py ntdll.disk.dll ntdll.mem.dll
import struct
import sys

def load(path):
    return bytearray(open(path, "rb").read())

def pe_info(d):
    if d[:2] != b"MZ":
        sys.exit("not a PE file")
    e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
    assert d[e_lfanew:e_lfanew + 4] == b"PE\x00\x00", "bad PE signature"
    coff = e_lfanew + 4
    nsec = struct.unpack_from("<H", d, coff + 2)[0]
    optsz = struct.unpack_from("<H", d, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", d, opt)[0]
    ddoff = opt + (0x70 if magic == 0x20B else 0x60)  # PE32+ / PE32
    exp_rva, exp_size = struct.unpack_from("<II", d, ddoff)
    secs = []
    s = opt + optsz
    for i in range(nsec):
        name = bytes(d[s + i * 40:s + i * 40 + 8]).rstrip(b"\x00").decode("latin1")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", d, s + i * 40 + 8)
        secs.append((name, vaddr, max(vsize, rsize), raddr))
    return magic, exp_rva, exp_size, secs

def rva2off(rva, secs):
    for name, vaddr, size, raddr in secs:
        if vaddr <= rva < vaddr + size:
            return raddr + (rva - vaddr), name
    return None, None

def exports(d, exp_rva, exp_size, secs):
    off, _ = rva2off(exp_rva, secs)
    if off is None or exp_rva == 0:
        return []
    nfun, nname, afun, aname, aord = struct.unpack_from("<IIIII", d, off + 20)
    out = []
    for i in range(nname):
        noff, _ = rva2off(struct.unpack_from("<I", d, aname + 4 * i)[0], secs)
        if noff is None:
            continue
        end = d.find(b"\x00", noff)
        fn = bytes(d[noff:end]).decode("latin1")
        foff, _ = rva2off(struct.unpack_from("<I", d, afun + 4 * i)[0], secs)
        out.append((struct.unpack_from("<I", d, afun + 4 * i)[0], fn))
    return sorted(out)

def main(a, b):
    da, db = load(a), load(b)
    magic, exp_rva, exp_size, secs = pe_info(da)
    exps = exports(da, exp_rva, exp_size, secs)
    print(f"image base info: magic={magic:#x} exports={len(exps)}")
    n = min(len(da), len(db))
    diffs = [i for i in range(n) if da[i] != db[i]]
    if not diffs:
        print("identical in common prefix")
        return
    # 聚簇：间隔 >8 字节视为不同簇（短桩通常 1-8 字节）
    clusters, start, prev = [], diffs[0], diffs[0]
    for i in diffs[1:]:
        if i - prev > 8:
            clusters.append((start, prev))
            start = i
        prev = i
    clusters.append((start, prev))
    print(f"diff bytes={len(diffs)} clusters={len(clusters)}")
    for s, e in clusters[:20]:
        rva = None
        for name, vaddr, size, raddr in secs:
            if raddr <= s < raddr + size:
                rva = vaddr + (s - raddr)
                secname = name
                break
        owner = "?"
        if rva is not None and exps:
            near = [x for x in exps if x[0] <= rva]
            owner = near[-1][1] if near else "?"
        print(f"  file[{s:#x}..{e:#x}] len={e-s+1} rva={rva and hex(rva)} sec={locals().get('secname')} near_export={owner}")

if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 认为补丁会停掉 Sysmon | Sysmon 由驱动侧产生事件 | 对比 Sysmon EID 1 与 4104 的有无 |
| 认为补丁影响全系统 | 作用域仅本进程 | 同时间其他进程的同 provider 事件是否正常 |
| 把 `MEM_IMAGE` 当“未被改” | 映像页也可被写，只是会 COW | 逐字节对比磁盘与内存 |
| 只补 `EtwEventWrite` 就断言全静默 | TraceLogging 走 Ex/Full | 检查 Ex/Full 或 `NtTraceEvent` 是否也被改 |
| 把 4104 缺失当结论 | 策略未开启时本来就没有 | 先确认脚本块日志策略与同类基线 |
| 忽略 TI 通道默认未启用 | 查到空就以为“没有内存操作” | 以 VAD 证据为主，TI 为辅 |
| 内存 dump 缺页导致误判 | 对比出现大量“空洞差异” | 只统计共同可读区间，缺页单独标注 |
| 用磁盘哈希证明未被改 | 补丁从不落盘 | 必须做内存侧对比 |

## 进阶方向

- **差异簇形状学**：短桩（1–3 字节）、trampoline（12+ 字节）、IAT 改写（指针级）在簇长度与位置上分布不同，可作为手法指纹（未验证跨 build 的稳定性）。
- **`Dr` 寄存器取证**：硬件断点法不留代码改动，但线程上下文中的 `Dr0–Dr7` 与异常处理链会留下痕迹。
- **加载期侧加载检测**：模块路径、签名链、`MEM_IMAGE` 背后文件与磁盘哈希三方对比。
- **缺口建模**：把“某 provider 在该进程上应有的事件类型集合”建成期望模型，实际事件集与期望集之差即为缺口量。
- **跨进程注入的 TI 关联**：把 `NtWriteVirtualMemory`/`NtProtectVirtualMemory` 的目标地址与后续私有页地址对齐，可还原“谁打的补丁”。
- **ARM64 与 WOW64 差异**：不同架构下 ntdll 导出与转发层不同，同一手法的落点与可见性不同（未验证在 ARM64 上的偏移规律）。

## 参考来源

- [Microsoft Learn：EtwEventWrite 函数](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-etweventwrite) （访问于 2026-12-14）
- [Microsoft Learn：About Event Tracing](https://learn.microsoft.com/en-us/windows/win32/etw/about-event-tracing) （访问于 2026-12-14）
- [SpecterOps：Tampering with Windows Event Tracing: Background, Offense, and Defense](https://posts.specterops.io/tampering-with-windows-event-tracing-background-offense-and-defense-4be7ac62ac63) （访问于 2026-12-14）
- [fluxsec：Full spectrum event tracing for Windows detection in the kernel](https://fluxsec.red/full-spectrum-event-tracing-for-windows-detection-in-the-kernel-against-rootkits) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.006：Indicator Blocking](https://attack.mitre.org/techniques/T1562/006/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001：Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [Sysinternals：Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
- [Volatility 3 文档](https://volatility3.readthedocs.io/) （访问于 2026-12-14）
- [hollows_hunter：可疑进程内存扫描](https://github.com/hasherezade/hollows_hunter) （访问于 2026-12-14）
