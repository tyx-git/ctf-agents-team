---
title: "CTF Forensics - ETW-TI 内核 registration handle 摘链"
categories: ["forensics"]
topics:
  - "ETW-TI provider 的启用条件与单会话约束"
  - "_ETW_GUID_ENTRY 与 _ETW_REG_ENTRY 的注册链结构"
  - "摘链与清启用位两种原语留下的不同证据"
  - "BYOVD 驱动加载、签名与服务痕迹的交叉取证"
  - "TI 静默如何被证明：从缺口到驱动侧闭环"
signals:
  - "logman query providers 显示 Threat-Intelligence 已启用但无任何 TI 事件"
  - "_ETW_GUID_ENTRY.RegListHead 为空而 ProviderEnableInfo.IsEnabled 为 1"
  - "同一 _ETW_REG_ENTRY 在链上出现两次或形成自环"
  - "Sysmon EID 6 出现已知易受攻击驱动（如 appid.sys 旧版本）加载"
  - "系统目录驱动文件版本低于厂商修复版本、签名有效但哈希在黑名单"
  - "内核池中存在与 ETW 结构特征匹配但无对应 GUID 的注册项"
  - "EDR 服务进程被挂起（句柄表/线程状态异常）而其 ETW 注册仍在"
  - "nt!EtwpActiveSystemLoggers 位图被清零导致 autologger 全线静默"
load_when: "TI 或 autologger 遥测整体静默、且怀疑存在内核侧摘链或 BYOVD 时加载本文"
---

# CTF Forensics - ETW-TI 内核 registration handle 摘链

> **适用版本**：Windows 10 1507 至 Windows 11 24H2 / Server 2025（ETW-TI 自 Win10 引入；结构偏移随 build 变化，本文以“结构关系”而非硬编码偏移描述）。
> **最后更新**：2026-12-14
> **覆盖**：ETW-TI 启用条件、注册链结构、摘链与清位的差异、BYOVD 侧证据、TI 静默的证明方法。
> **参考**：Avast 对 Lazarus FudModule 的分析、CVE-2024-21338 公告、SpecterOps 与 IBM X-Force 的 ETW 篡改分析（见文末参考来源）。
> **边界**：本文只写内核侧注册链操纵；用户态单进程补丁见 `knowledge/forensics-etw-userpatch`，BYOVD 通用面见 `knowledge/misc-windows-byovd`，EDR 遥测体系见 `knowledge/misc-windows-edr-telemetry`。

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

内核侧致盲与用户态致盲在表面上都是“事件没了”，但证据形态完全不同：**用户态留下私有页，内核侧留下驱动与内核池**。所以内核侧的 triage 要先把“驱动从哪来”这条线索立起来。

| 现象 | 说明 | 优先核对 |
| --- | --- | --- |
| `logman query providers` 显示 TI 已启用，但无任何 TI 事件 | 启用状态与事件流不一致，典型摘链 | GUID entry 的 `RegListHead` 是否为空 |
| `IsEnabled=1` 但 `RegListHead` 为空 | 注册项被摘掉，启用位没清 | 该 GUID 下的 `_ETW_REG_ENTRY` 计数 |
| 同一 `_ETW_REG_ENTRY` 在链上出现两次或自环 | 摘链时只改了单向指针 | 遍历时的访问计数与 `Flink/Blink` 一致性 |
| Sysmon EID 6 出现已知易受攻击驱动加载 | BYOVD 入口，需核对版本与哈希 | 驱动版本、签名者、黑名单命中 |
| 驱动签名有效但版本低于厂商修复版 | 利用的是“合法但未打补丁”的驱动 | 与 MSRC 公告的修复版本比对 |
| 内核池中有 ETW 结构特征但无对应 GUID | 伪造/残留注册项，或摘链后未释放 | 池块大小、引用计数、所属进程 |
| EDR 服务进程被挂起而注册仍在 | 消费端失效同样造成“静默” | 线程状态、句柄表项、服务状态 |
| `EtwpActiveSystemLoggers` 位图被清零 | autologger 全线受影响，范围远超单 provider | 位图值与该 build 的合法默认值对比 |

补充弱判据：驱动加载时间与“遥测开始缺失”的时间高度重合；同一驱动在多个不相关主机上出现；`DriverLoad` 事件里 `SignatureStatus` 为 valid 但 `ImageHash` 命中 LOLDrivers 库。

## 核心知识点

### ETW-TI 的启用条件与单会话约束

ETW-TI（Microsoft-Windows-Threat-Intelligence，GUID `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`）是内核向安全产品暴露“可疑系统调用”的通道：`NtProtectVirtualMemory`、`NtWriteVirtualMemory`、`NtQueueApcThread` 之类的操作在内核态被记录，供 EDR 判定。

它的启用有两道门：

1. **注册者需满足受保护进程要求**。ETW-TI 会话的启用者通常必须是受保护进程（PPL/ELAM 签名链），普通用户态进程即便拿到 GUID 也启不起来。
2. **同一时刻只允许一个 TI 会话启用**。这是“安全软件互斥”的设计，也意味着 TI 被关掉后，最多只有一个“合法消费者”受影响——取证时因此可以精确锁定“本该有 TI 的那个进程”。

这两点决定了攻击面的形状：普通用户态打不了 TI 的主意，**必须进内核**（或让内核里的东西替它动手）。

### 注册链的结构：从全局句柄到 RegListHead

内核为每个被启用的 provider 维护一条注册链，结构关系大致是：

```text
nt!EtwThreatIntProvRegHandle  (全局)
        │
        ▼
_ETW_GUID_ENTRY
  ├─ Guid
  ├─ ProviderEnableInfo { IsEnabled, ... }
  └─ RegListHead ──► _ETW_REG_ENTRY ──► _ETW_REG_ENTRY ──► ...
                        ├─ GuidEntry (回指)
                        ├─ EnableMask / GroupEnableMask / HostEnableMask / HostGroupEnableMask
                        ├─ Process / Group / ...
                        └─ Flink / Blink
```

要点：

- **能否写出事件由 `nt!EtwEventEnabled` 判定**，它看的是 `_ETW_GUID_ENTRY.ProviderEnableInfo.IsEnabled`（全局启用）与注册项上的各个 mask（按进程、组、host 的精细开关）的与关系。
- **全局句柄类型在不同资料里表述不一**：有资料把 `nt!EtwThreatIntProvRegHandle` 描述为指向 `_ETW_REG_ENTRY`，Avast 对 FudModule 的链路描述是 RegHandle → `_ETW_GUID_ENTRY` → `ProviderEnableInfo`。本文按后者写作，遇到具体 build 需以实测结构为准（未验证在全部 build 上一致）。
- provider 的 `_ETW_GUID_ENTRY` 通过哈希表 `EtwpGuidHashTable` 索引，哈希是 GUID 四个 32 位按位异或后与 0x3F 取模，落到 64 个 `_ETW_HASH_BUCKET` 之一，每个桶有三条链，其中 `EtwTraceGuidType` 那条是普通 trace provider。

理解这层结构才能理解两种原语的区别：**清 `IsEnabled` 是关总闸，摘链是剪掉分支**。

### 摘链与清位：两种原语，两套证据

| 维度 | 清 `IsEnabled`（FudModule 0x80 的做法） | 摘 `RegListHead`（本文的“摘链”） |
| --- | --- | --- |
| 生效原理 | `EtwEventEnabled` 恒返回 false，事件在内核入口即被丢弃 | 注册项不在链上，遍历/投递不再命中该消费者 |
| 查询侧可见性 | `logman query providers`、注册表里仍显示“已启用” | 同上，甚至更隐蔽：链空但状态仍 enabled |
| 结构痕迹 | 位从 1 变 0，与原值不同 | 链表指针被改写，`Flink/Blink` 可能只单向修改 |
| 崩溃风险 | 低（只是标志位） | 高：双向链表未成对修改会触发链表校验/蓝屏 |
| 影响范围 | 该 GUID 下所有注册项 | 仅被摘掉的那一项（同一 GUID 的其他消费者仍收事件） |
| 内存取证抓手 | 结构字段与合法默认值对比 | 链表完整性（重复项、自环、孤儿项）与计数不一致 |

摘链的“高级”之处在于它**不改启用状态**：任何只查 enabled 位的检测都会漏掉。反过来说，它的破绽也在这里——`IsEnabled=1` 却零事件，本身就是矛盾。

还要注意一个易混点：`_ETW_REG_ENTRY` 上的 `EnableMask`/`GroupEnableMask`（新 build 还有 `HostEnableMask`/`HostGroupEnableMask`）是**精细开关**，清它们等于“对某些进程关闭”，比摘链更隐蔽，但也更容易因为 mask 与进程归属不匹配而在结构校验中暴露。

### 驱动侧证据：BYOVD 的加载、签名与服务痕迹

既然必须进内核，取证的第一落点就不是 ETW 结构，而是**驱动**。四类痕迹：

1. **加载事件**：Sysmon EID 6（`DriverLoad`，含 `ImageLoaded`、`Hashes`、`Signature`、`Signed`）、Security 4697（服务安装）、System 7045（服务安装）、`Microsoft-Windows-CodeIntegrity` 的加载失败/审计事件。
2. **文件痕迹**：驱动文件落地路径（常见于 `System32\drivers`）、USN 记录、Prefetch（部分驱动无）、Amcache 中的 PE 元数据。
3. **签名与版本**：签名有效不代表安全；BYOVD 的典型形态是“合法签名 + 已知漏洞 + 版本低于修复版”。必须把版本号与厂商修复版本对齐，而不是只签个名。
4. **服务与注册表**：`HKLM\SYSTEM\CurrentControlSet\Services\<name>` 的 `ImagePath`、`Type=1`（内核驱动）、`Start` 值；服务被创建后即使驱动被卸载，键值常残留。

CVE-2024-21338 是这条链的教科书案例：`appid.sys`（AppLocker）的 IOCTL `0x22A018` 缺少调用者校验，可被用于执行任意内核回调；该缺陷自 Windows 10 1703（build 15063）引入，2024-02 修复（补丁增加 `ExGetPreviousMode` 检查，feature 编号 2959575357）。设备对象 `\Device\AppId` 需要写权限，`local service` 默认具备——这就是 Lazarus 用它加载 FudModule 的前提。

### 检测侧：TI 静默如何被证明

和用户态一样，“没有 TI 事件”不是证据。内核侧需要四类交叉：

1. **状态反证**：证明 TI 会话“应该在工作”。`logman query providers Microsoft-Windows-Threat-Intelligence` 显示 enabled、注册表里的 autologger 配置存在、EDR 服务在运行且其进程受保护。
2. **链结构反证**：证明注册链不完整。`IsEnabled=1` 而 `RegListHead` 为空/项数异常；同一项重复出现；`Blink` 指向的节点不回指自己。
3. **驱动反证**：证明内核被改过。驱动加载事件 + 版本/哈希比对 + 服务残留，任一条成立即可把“遥测静默”升级为“内核被操纵”。
4. **消费端反证**：证明消费者没死。EDR 服务进程存活、线程未被挂起、句柄表正常——排除“消费者自己挂了”这个无害解释。

四条的联合表述：“TI provider 处于 enabled 状态（查询），但其 GUID entry 的注册链为空（内存），同期存在 appid.sys 旧版本加载（驱动事件），EDR 服务进程正常存活（进程状态）。”

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| ETW-TI 自 Win10（1507）引入 | 内核侧 API 遥测成为 EDR 主干 | 仍有效，结构随 build 变化 |
| TI 单会话 + PPL 约束（长期存在） | 攻击者必须进内核，不能用户态关闭 | 未变 |
| FudModule 0x80 清 95 个 provider 启用位（2022–2024 分析） | 覆盖面大、稳定性较好 | 结构偏移随 build 变，需重定位 |
| CVE-2024-21338（appid.sys，2024-02 修复） | 曾是最省事的 admin→kernel 路径 | 已修复；旧版本驱动仍可能残留 |
| Microsoft 易受攻击驱动黑名单（Win11 2022 起，持续更新） | 抬高 BYOVD 门槛 | 持续更新，但“合法未修复”驱动仍有空间 |
| HVCI / 内核 CFG（新设备默认） | 阻止未签名代码执行 | 不阻止数据面写结构（未验证对全部技巧有效） |
| Win11 24H2 / Server 2025 | 未见公开的 ETW 注册结构重构 | 按“结构关系稳定、偏移必变”处理 |
| 2025 年家族动向 | 零日被烧后回退 BYOVD 与组合拳 | 公开的完整新分析有限，细节需标注未验证 |

## 攻击链与解题流程

### Step 1 固定现场：内存镜像、驱动清单与 TI 状态

**目的**：同时拿到“内核内存”“已加载驱动列表”“TI 声称的启用状态”三份材料。

**命令**：

```powershell
winpmem_mini_x64.exe C:\case\mem.raw
driverquery /v /fo csv > C:\case\drivers.csv
logman query providers Microsoft-Windows-Threat-Intelligence
Get-WinEvent -LogName System -FilterXPath "*[System[EventID=7045]]" -MaxEvents 50
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=6} -MaxEvents 50
```

**失败分支**：`logman` 报 provider 不存在（极老系统或通道被移除），说明该环境根本没有 TI 基线，后续不能以“TI 静默”立论；改用 autologger 与 Sysmon 侧证据。

### Step 2 解析注册链：GUID entry 与 RegListHead

**目的**：用内存镜像判断“enabled 但链空”这一核心矛盾。

**命令**：

```powershell
# WinDbg 内核调试或 Volatility 自定义插件均可；导出为 JSON 便于离线校验
vol -f C:\case\mem.raw windows.etw_regs --json > C:\case\etw_regs.json
# 或在 WinDbg 中：
#   dx ((nt!_ETW_GUID_ENTRY*)&nt!EtwThreatIntProvRegHandle)->ProviderEnableInfo
#   dx ((nt!_ETW_GUID_ENTRY*)&nt!EtwThreatIntProvRegHandle)->RegListHead
python etw_chain_check.py C:\case\etw_regs.json
```

**失败分支**：符号缺失导致结构解析失败时，先用 `windows.modules`/`lm` 确认 `ntoskrnl` 版本与 PDB 匹配；仍不行则退化为“扫描内核池中结构特征”，但这只能给出“疑似”，不能给出链完整性结论。

### Step 3 链完整性校验：重复项、自环与孤儿

**目的**：把“链空”细化成“被摘链”还是“本来就没注册”。

**命令**：

```powershell
python etw_chain_check.py C:\case\etw_regs.json --baseline C:\case\baseline_regs.json
# 重点输出：per-guid 项数、重复项、flink/blink 互相回指失败、孤儿项（有 GuidEntry 但不在任何链上）
```

**失败分支**：基线缺失（没有干净机器）时，用“同一 GUID 在多个进程的注册项数”做横向比较；若所有 GUID 都恰好只剩 1 项，更可能是采集/解析问题而非摘链，需先修工具。

### Step 4 驱动侧交叉：加载、版本与哈希

**目的**：把内核结构异常与“谁改的”连起来。

**命令**：

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=6} |
  Select-Object TimeCreated,@{n='img';e={$_.Properties[4].Value}},@{n='sig';e={$_.Properties[12].Value}} |
  Sort-Object TimeCreated
Get-FileHash C:\Windows\System32\drivers\appid.sys -Algorithm SHA256
(Get-Item C:\Windows\System32\drivers\appid.sys).VersionInfo | Format-List FileVersion,ProductVersion
```

**失败分支**：驱动已被卸载且文件被删，只剩服务键值残留——此时以 7045/4697 的服务安装时间与 `ImagePath` 为准；若连键值也被清，取证链断在“疑似”，需如实降级结论。

### Step 5 结论合成与反证

**目的**：把“TI 静默”表述成可检验的结论，并主动排除无害解释。

**命令**：

```powershell
Get-Service | Where-Object { $_.Name -match 'Sense|MsMpEng|CSFalcon|hmpalert|asdsvc' } |
  Select-Object Name,Status,StartType
logman query -ets
```

**失败分支**：若 EDR 服务本身停止/被挂起，优先按“消费端失效”解释，不要跳到“内核摘链”；只有当服务正常且链结构异常同时成立，才下内核侧结论。

## 常见变体与绕过

1. **清 95 个 provider 的 `ProviderEnableInfo.IsEnabled`**（FudModule 0x80 路线）：覆盖广、风险低，但需要精确定位结构偏移，跨 build 需重算。
2. **摘 `RegListHead` 链**：只影响单个消费者，状态查询依旧显示 enabled，隐蔽性最高，链表维护不当会蓝屏。
3. **清 `_ETW_REG_ENTRY` 的 EnableMask 族**：按进程/组/host 精细关闭，新旧 build 字段数不同（旧 build 只有前两个 mask）。
4. **清 `EtwpActiveSystemLoggers` 位图**（0x40 路线）：autologger 全线静默，影响面远超 TI，常导致其他日志一起断，反而好查。
5. **patch `nt!EtwEventEnabled` 直接返回 false**：一处改动全局生效，但 `.text` 补丁在内核有 PatchGuard/HVCI 约束，稳定性差。
6. **patch 内核 `EtwpEventWriteFull`**：绕过 enabled 检查，覆盖面最大，风险也最大。
7. **挂起消费者进程**（0x200 路线，改 `_HANDLE_TABLE_ENTRY.ObjectPointerBits`）：不清任何 ETW 结构，注册链完好，靠进程/句柄异常暴露。
8. **清 `_EPROCESS.Protection`**：让受保护进程失去 PPL 属性，为后续操作铺路，同时使“受保护”这一前提失效。
9. **清 `ObjectTable.Flags` 的 EnableHandleExceptions**：削弱句柄操纵的异常检测，属于配套规避。
10. **组合拳**：先用 BYOVD 进内核，再清位 + 挂起消费者 + 清镜像校验回调，多层叠加；每层都留不同痕迹，取证时必须逐层拆。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `winpmem` / `DumpIt` | 内核内存采集 | 是 |
| WinDbg（`dx`/`!drvobj`/`lm`） | 结构解析与驱动对象 | 是 |
| Volatility 3（`modules`/`driverscan`/自定义插件） | 离线内核分析 | 是 |
| `logman query providers/-ets` | TI 与 autologger 状态 | 是 |
| `driverquery /v` | 已加载驱动与版本 | 是 |
| `Get-WinEvent` / `wevtutil` | 7045/4697/Sysmon 6 | 是（读取） |
| `Get-FileHash` + `VersionInfo` | 驱动哈希与版本比对 | 是 |
| Sysinternals `sigcheck` | 签名链与版本核验 | 是 |
| `LOLDrivers` 清单 | 易受攻击驱动比对 | 是 |
| `Get-Service` / `Get-Process` | 消费端存活状态 | 是 |
| `etw_chain_check.py`（本文脚本） | 注册链完整性校验 | 是 |
| `psort` / `log2timeline` | 驱动加载与遥测缺口的时间对齐 | 是 |

内置脚本（只读）：读取一份 ETW 注册项导出（JSON，字段为 guid/reg_id/process/flink/blink/enabled/masks），校验链完整性并输出异常项，用于把“疑似摘链”变成可陈述的结构证据。

```python
#!/usr/bin/env python3
# etw_chain_check.py —— 只读校验 ETW 注册链导出的完整性
# 用法: python etw_chain_check.py regs.json [--baseline baseline.json]
# 输入 JSON: [{"guid": "...", "enabled": 1, "entries": [
#     {"reg_id": 1, "process": "MsMpEng.exe", "flink": 2, "blink": 0, "masks": [1,1,1,1]}, ...]}]
import json
import sys
from collections import Counter

def load(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def check(doc):
    issues = []
    for prov in doc:
        guid = prov.get("guid", "?")
        ents = prov.get("entries", [])
        enabled = int(prov.get("enabled", 0))
        ids = [e.get("reg_id") for e in ents]
        dup = [k for k, v in Counter(ids).items() if v > 1]
        if dup:
            issues.append(f"{guid}: duplicate reg_id {dup} (list loop or double insert)")
        if enabled == 1 and not ents:
            issues.append(f"{guid}: IsEnabled=1 but RegListHead empty (unlinked or never registered)")
        if enabled == 0 and ents:
            issues.append(f"{guid}: IsEnabled=0 but {len(ents)} registration(s) present (stale/unlinked)")
        # flink/blink 必须互相回指；首项 blink 应为 0（链头哨兵）
        by_id = {e.get("reg_id"): e for e in ents}
        for e in ents:
            fl, bl = e.get("flink", 0), e.get("blink", 0)
            if fl and fl not in by_id:
                issues.append(f"{guid}: reg {e.get('reg_id')} flink->{fl} dangling")
            elif fl and by_id[fl].get("blink") != e.get("reg_id"):
                issues.append(f"{guid}: reg {e.get('reg_id')} <-> {fl} back-pointer mismatch")
            if bl and bl not in by_id:
                issues.append(f"{guid}: reg {e.get('reg_id')} blink->{bl} dangling")
        # mask 全零意味着该注册项对所有进程都关；对 TI 这类 provider 极不寻常
        for e in ents:
            masks = e.get("masks") or []
            if masks and all(int(m) == 0 for m in masks):
                issues.append(f"{guid}: reg {e.get('reg_id')} all enable-masks are zero")
    return issues

def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__ or "usage: etw_chain_check.py regs.json [--baseline b.json]")
    doc = load(argv[1])
    issues = check(doc)
    if "--baseline" in argv:
        base = load(argv[argv.index("--baseline") + 1])
        bcount = {p.get("guid"): len(p.get("entries", [])) for p in base}
        for p in doc:
            g = p.get("guid")
            now, was = len(p.get("entries", [])), bcount.get(g)
            if was is not None and now < was:
                issues.append(f"{g}: entries dropped {was}->{now} vs baseline")
    if not issues:
        print("no structural anomaly found")
        return
    print(f"{len(issues)} anomaly(ies):")
    for i in issues:
        print("  -", i)

if __name__ == "__main__":
    main(sys.argv)
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把“零 TI 事件”当结论 | TI 默认往往未启用 | 先用 `logman`/autologger 证明应有基线 |
| 认为清位和摘链等价 | 状态查询能区分两者 | 看 `IsEnabled` 与链长度是否矛盾 |
| 忽略 TI 单会话约束 | 多份安全产品竞争同一会话时不一定是攻击 | 核对消费者进程与 PPL 状态 |
| 结构偏移直接套用他 build | 解析失败或读出垃圾 | 以 PDB/符号对齐，锚定结构关系而非偏移 |
| 只看驱动签名不看版本 | 合法签名 + 未修复版本是常态 | 版本号与 MSRC 修复版本比对 |
| 服务键值残留当驱动仍在加载 | 卸载后注册表常残留 | 用已加载模块列表交叉 |
| 把 EDR 服务停止解释为摘链 | 消费端失效同样静默 | 先查服务/线程状态再下内核结论 |
| 池扫描出结构就当证据 | 池中常有释放后的残块 | 需引用计数、GUID 回指、链归属三重确认 |

## 进阶方向

- **结构关系的版本化建模**：把 `_ETW_GUID_ENTRY`/`_ETW_REG_ENTRY` 的字段关系写成不依赖偏移的约束集，跨 build 复用（未验证在 24H2 之后的稳定性）。
- **内核池时间线**：用池块分配/释放顺序推断“何时被改、改了几次”。
- **PatchGuard 与 HVCI 的取证含义**：被绕过还是被触发，会留下不同的崩溃转储与事件。
- **多 provider 联动**：清位通常成批出现（FudModule 硬编码 95 个 GUID），用“受影响的 provider 集合”做指纹。
- **消费者侧完整性**：把 EDR 进程的线程、句柄、注册项三者做成不变量，任一破坏即告警。
- **2025–2026 家族演进**：零日路径被烧后，BYOVD + 组合拳成为主流，公开细节有限，需按“未验证”标注，不要补写想象的结构（未验证）。

## 参考来源

- [Avast/GEN：Lazarus and the FudModule Rootkit: Beyond BYOVD with an Admin-to-Kernel Zero-Day](https://www.gendigital.com/blog/insights/research/lazarus-and-the-fudmodule-rootkit-beyond-byovd-with-an-admin-to-kernel-zero-day) （访问于 2026-12-14）
- [Microsoft MSRC：CVE-2024-21338 安全更新指南](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2024-21338) （访问于 2026-12-14）
- [Avast IOC：FudModule 相关指标](https://github.com/avast/ioc/tree/master/FudModule) （访问于 2026-12-14）
- [IBM X-Force：Direct Kernel Object Manipulation attacks on ETW providers](https://www.ibm.com/think/x-force/direct-kernel-object-manipulation-attacks-etw-providers) （访问于 2026-12-14）
- [fluxsec：Full spectrum event tracing for Windows detection in the kernel](https://fluxsec.red/full-spectrum-event-tracing-for-windows-detection-in-the-kernel-against-rootkits) （访问于 2026-12-14）
- [Silencing ETW Threat Intelligence via BYOVD](https://medium.com/@s12deff/silencing-etw-threat-intelligence-via-byovd-c2ba9e3bb072) （访问于 2026-12-14）
- [Windows Internals：Exploiting a simple vulnerability in 35 easy steps or less](https://windows-internals.com/exploiting-a-simple-vulnerability-in-35-easy-steps-or-less/) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.001：Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) （访问于 2026-12-14）
- [Microsoft Learn：logman 命令参考](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/logman) （访问于 2026-12-14）
