---
title: "CTF Misc - PE 静态免杀：头、节区与导入表"
categories: ["misc"]
topics:
  - "e_lfanew 与 NT 头解析"
  - "节区熵与 IMAGE_SCN_MEM_EXECUTE"
  - "导入表最小化与延迟加载"
  - "调试目录 RSDS 与 PDB 泄漏"
  - "链接器开关 /GUARD:CF 与 /GS"
  - "Rich 头与编译器指纹"
  - "Authenticode 与 OriginalFileName 矛盾"
signals:
  - "CheckSum 为 0 但 DllCharacteristics 已设 /NXCOMPAT 与 /DYNAMICBASE 位"
  - "名为 .text 的节区 Characteristics 不含 0x20000000 可执行位"
  - "某节区香农熵大于 7.2 且 VirtualSize 与 SizeOfRawData 差距悬殊"
  - "导入表只解析出 LoadLibraryA 与 GetProcAddress 两个函数"
  - "调试目录存在且 PDB 路径含构建机用户名或盘符"
  - "版本资源 CompanyName 与 Authenticode 签名主体不一致"
  - "文件尾部 overlay 长度超过最后一个节区原始大小的两倍"
  - "COFF Machine 为 0x8664 而 OptionalHeader.Magic 为 0x10b"
load_when: "需要只靠文件就判断 PE 是否被人为改过头部、节区或导入表，或反推静态引擎与签名策略为何放行或拦截时加载；适合样本初筛与免杀效果评估"
---

# CTF Misc - PE 静态免杀：头、节区与导入表

> **适用版本**：Windows PE/COFF 规范（PE32 与 PE32+ 全版本）；`/GUARD:CF` 需 VS2015 Update 2+ 与 Win10 1607+ 运行；Authenticode 与 AMSI 覆盖 Win10 1809–24H2
> **最后更新**：2026-12-13
> **覆盖**：DOS/NT 头字段、节区对齐与熵、导入表与延迟加载、资源与签名主体矛盾、调试目录与 PDB、链接器开关痕迹、静态引擎判定规则
> **参考**：Microsoft PE/COFF 规范、pefile、LIEF、MSVC 链接器选项、CodeIntegrity 事件定义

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

静态免杀的战场是"文件本身"，与运行期的内存特征无关。判定一个 PE 是否被人工处理过，最有效的方法是找**结构上的自相矛盾**：正常的编译器输出不会让节区名与权限冲突、不会让 Machine 与 Magic 冲突、不会让 PDB 路径指向一个不存在的用户名。静态引擎打的也是这些点，所以 Triage 的顺序应该和引擎一致：先头部，再节区，再表。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `e_lfanew` 越界或指向非 `PE\0\0` | DOS 头被覆写，常见于自制加载器 | 按偏移手工解析，看是否有第二套头 |
| `SizeOfImage` 未按 `SectionAlignment` 对齐 | 头部被手改，链接器不会产出这种值 | 用 `dumpbin /headers` 对照重算 |
| 节区名 `.text` 但权限是 `0xC0000040` | 节区名与 Characteristics 矛盾，典型改名 | 看该节区实际内容（代码还是数据） |
| 节区数异常（>12 或 =1） | 加壳、合并节区、或畸形样本 | 逐节区算熵与入口点归属 |
| 入口点不在任何可执行节区内 | 典型壳或头部伪造 | 用 `AddressOfEntryPoint` 反查所属节区 |
| 导入表 Size 为 0 但代码里有 `call [IAT]` | 导入表被裁剪或运行时重建 | 搜 `FF 15` 指令与 `LoadLibrary` 字符串 |
| 调试目录 Type=2 且路径含 `C:\Users\<名>\` | 构建机信息泄漏 | 提取 GUID/age，判断是否可复现构建 |
| 签名存在但 `CheckSum` 与文件实算值不符 | 签名后又被改过字节 | `signtool verify /pa /all` 复核 |

一个反直觉的点：**签名被破坏比没有签名更可疑**。没有签名是常态（自研工具、CTF 附件），而"签名主体是微软、但文件哈希与签名时不一致"意味着有人动过字节却没重签，这在静态查杀里权重极高。

## 核心知识点

### DOS 头与 NT 头：先校验再解析

PE 的入口是 `IMAGE_DOS_HEADER` 的 `e_lfanew`（偏移 `0x3C`，4 字节），它给出 `IMAGE_NT_HEADERS` 的位置。所有解析器都从这里开始，所以它也是最常被改写的地方：

| 字段 | 偏移 | 说明 |
| --- | --- | --- |
| `e_magic` | `0x00` | 固定 `MZ`（`0x5A4D`） |
| `e_lfanew` | `0x3C` | NT 头文件偏移，必须小于文件长度 |
| `Signature` | `e_lfanew` | 固定 `PE\0\0` |
| `Machine` | `e_lfanew+4` | `0x014C` i386、`0x8664` AMD64、`0xAA64` ARM64 |
| `NumberOfSections` | `e_lfanew+6` | 节区数，正常 3–8 |
| `TimeDateStamp` | `e_lfanew+8` | 构建时间；`/Brepro` 会写成哈希或 `0xFFFFFFFF` |
| `SizeOfOptionalHeader` | `e_lfanew+20` | PE32 常为 `0xE0`，PE32+ 常为 `0xF0` |

`OptionalHeader.Magic` 决定后续字段布局：`0x10B` 是 PE32（32 位），`0x20B` 是 PE32+（64 位）。Machine 与 Magic 必须匹配——`0x8664` 配 `0x10B` 是严重矛盾，说明有人把一个 32 位头塞进了 64 位文件，或者反过来。这类矛盾在手工构造的加载器里很常见，因为作者只改了 Machine 忘了改 Magic，反之亦然。

几个高价值字段的固定偏移（相对 OptionalHeader 起点，两种格式到 `CheckSum` 之前一致）：

| 字段 | 偏移 | 判读 |
| --- | --- | --- |
| `AddressOfEntryPoint` | `0x10` | 必须是 RVA，且落在可执行节区内 |
| `ImageBase` | `0x1C`（PE32）/ `0x18`（PE32+） | 默认 `0x400000` / `0x140000000` |
| `SectionAlignment` | `0x20` / `0x20` | 通常 `0x1000` |
| `FileAlignment` | `0x24` / `0x24` | 通常 `0x200` |
| `SizeOfImage` | `0x38` | 必须按 `SectionAlignment` 向上取整 |
| `SizeOfHeaders` | `0x3C` | 必须按 `FileAlignment` 对齐 |
| `CheckSum` | `0x40` | 链接器算的映像校验和，驱动必须非 0 |
| `Subsystem` | `0x44` | `2` GUI、`3` CUI |
| `DllCharacteristics` | `0x46` | 见下 |

`DllCharacteristics` 的位是可查的硬指标：`0x0040` DYNAMICBASE（ASLR）、`0x0100` NX_COMPAT（DEP）、`0x0400` NO_SEH、`0x4000` GUARD_CF（控制流保护）、`0x8000` TERMINAL_SERVER_AWARE。PE32+ 还可有 `0x0020` HIGH_ENTROPY_VA。**默认 MSVC 生成的 x64 Release 二进制一定同时具备 `0x0040` 与 `0x0100`**；只有一个而没有另一个，通常意味着头部被手工拼过。

### 节区：对齐、权限与熵

节区表紧跟在 OptionalHeader 之后，每项 40 字节，关键字段是 `VirtualSize`、`VirtualAddress`、`SizeOfRawData`、`PointerToRawData`、`Characteristics`。三个可算的硬约束：

1. `PointerToRawData` 必须按 `FileAlignment` 对齐，`VirtualAddress` 必须按 `SectionAlignment` 对齐。
2. `SizeOfRawData` 必须按 `FileAlignment` 向上取整；`VirtualSize` 可以比它小，但通常不小于实际代码长度。
3. 相邻节区的 `VirtualAddress + align(VirtualSize)` 不得重叠，否则加载器会拒绝映射。

`Characteristics` 的常见组合：`.text` 为 `0x60000020`（CNT_CODE | EXECUTE | READ）、`.rdata` 为 `0x40000040`（INITIALIZED_DATA | READ）、`.data` 为 `0xC0000040`（INITIALIZED_DATA | READ | WRITE）、`.reloc` 为 `0x42000040`。看到名为 `.text` 的节区却是 `0xC0000040`，或名为 `.data` 的节区带 `0x20000000`，就该怀疑节区被改名或内容被替换——这是最便宜的静态特征之一。

熵是最常用的"是否加密/压缩"代理指标。对节区原始字节算香农熵：

```python
import math, collections
def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())
```

判读经验值：正常代码节 5.8–6.5，含大量常量的 `.rdata` 可到 6.8，**大于 7.2 基本可判为压缩或加密**（随机数据的理论极限是 8.0）。整文件熵高不一定是壳——Go 与 Rust 的静态二进制本身就偏高（6.9–7.1），要先看编译器指纹再下结论。真正的强信号是"某个节区熵 7.5+ 而其余节区熵正常"，这几乎只能是该节区被单独加密。

### 导入表最小化与延迟加载

导入表（数据目录索引 1）由 `IMAGE_IMPORT_DESCRIPTOR` 数组构成，每项 20 字节：`OriginalFirstThunk`（ILT）、`TimeDateStamp`、`ForwarderChain`、`Name`（DLL 名 RVA）、`FirstThunk`（IAT）。以全 0 项结束。`TimeDateStamp` 非 0 表示绑定导入（bound import），可被用来校验 DLL 版本，也常被用来做"签名时间戳"式的伪特征。

静态免杀的第一招就是**把导入表压到最小**：只留 `kernel32.dll!LoadLibraryA` 与 `kernel32.dll!GetProcAddress`，其余 API 运行时按名字或哈希解析。这带来两个可观测后果：

- 导入函数计数极少（Release 下 2–8 个），但字符串里可能出现 `VirtualAlloc`、`CreateThread` 等明文——引擎会做"导入少 + 字符串多"的交叉判定。
- 解析逻辑本身留下常量：ROR13 哈希（`0x00000000` 起步、循环右移 13 位累加）、djb2（`5381` 种子）、CRC32 表（256 项 4 字节），这些都是可搜的特征。

延迟加载（数据目录索引 13）是另一种"藏导入"的方式：被延迟加载的函数不出现在标准导入表里，而是记录在 `ImgDelayDescr` 中，首次调用时才 `LoadLibrary`。静态解析器若不处理索引 13，就会漏掉这些 API；但现代引擎与 pefile 都已支持，所以它现在更多是"降低导入表规模"而不是"隐藏"。

还有一类更隐蔽的：**手工重建 IAT**。文件里导入表 size 为 0，运行时按 RVA 把函数指针写回 `FirstThunk` 指向的内存。静态侧的特征是"代码中出现大量 `FF 15`（call qword ptr [rip+disp]）却解析不到对应导入项"，以及 `.idata` 节区存在但目录为空。

### 资源、版本信息与签名主体

资源节（数据目录索引 2）里的 `RT_VERSION`（类型 16）保存 `VS_VERSIONINFO`，对应资源管理器"详细信息"页：`CompanyName`、`FileDescription`、`OriginalFilename`、`ProductName`、`FileVersion`。这些字段与三个东西必须自洽：

1. **文件路径与名称**：Sysmon 1 的 `OriginalFileName` 若为 `svchost.exe` 而 `Image` 是 `C:\Users\Public\a.exe`，属于典型 masquerading。
2. **签名主体**：`Get-AuthenticodeSignature` 的 `SignerCertificate.Subject` 应能解释 `CompanyName`。自称 Microsoft 却由无签名或第三方证书签署，权重很高。
3. **资源与代码**：`.rsrc` 大小正常（几十 KB）而节区里出现第二个 PE 头（`MZ` 在非零偏移重复出现），说明是"资源释放型"加载器。

Authenticode 签名位于数据目录索引 4（SECURITY），本质是 overlay 里的 `WIN_CERTIFICATE` 结构，包含 PKCS#7 blob。三个可验证点：签名覆盖范围（是否包含 CheckSum 之外的头部）、证书链是否到受信根、以及**签名后文件是否被改动**（`signtool verify` 会因哈希不符直接失败）。时间戳（RFC3161）决定签名在证书过期后是否仍有效，篡改时间戳会让验证从"过期但仍有效"退化为"无效"。

### 调试目录与 PDB：构建机指纹

调试目录（索引 6）指向 `IMAGE_DEBUG_DIRECTORY` 数组，每项 28 字节，`Type=2` 表示 CodeView。数据以 `RSDS` 开头：16 字节 GUID + 4 字节 age + 以 NUL 结尾的 PDB 路径。这个路径是**构建机的绝对路径**，直接泄漏用户名与目录结构：

```text
RSDS 3F2A... (GUID) age=1  C:\Users\alice\source\repos\proj\x64\Release\proj.pdb
```

`/DEBUG:FASTLINK` 更糟：它留下的是指向 `.obj` 与 `.pdb` 的引用表，路径更多。防御性构建用 `/PDBALTPATH:%_PDB%` 只保留文件名，或 `/DEBUG:NONE` 完全去掉。`/Brepro` 则把 `TimeDateStamp` 换成内容哈希，让构建可复现——反过来，**同一个样本出现非零 `TimeDateStamp` 且 PDB 路径为空**，说明作者做了清理，清理本身就是"有意规避溯源"的信号。

GUID + age 还能做样本聚类：同一项目不同版本的 GUID 不同但 PDB 目录相同，可以据此把一批样本归到同一构建机。CTF 里这常是"这批附件出自同一作者"的最快证据。

### 链接器开关留下的痕迹

编译选项不是抽象概念，它们会在文件里留下可查的位：

| 开关 | 痕迹 | 判读 |
| --- | --- | --- |
| `/DYNAMICBASE` | `DllCharacteristics & 0x0040` | 缺失说明用了 `/DYNAMICBASE:NO` 或非 MSVC 链接器 |
| `/NXCOMPAT` | `DllCharacteristics & 0x0100` | 缺失是 DEP 关闭，现代工具链默认开启 |
| `/HIGHENTROPYVA` | `DllCharacteristics & 0x0020`（仅 x64） | 缺失常见于旧工具链 |
| `/GUARD:CF` | Load Config（索引 10）存在且 `GuardFlags` 含 `0x100` | 有 Load Config 但无 CF 位，说明是部分开启 |
| `/GS` | Load Config 的 `SecurityCookie` 非 0 | 无 Load Config 意味着栈保护被整体关掉 |
| `/SAFESEH` | Load Config 的 `SEHandlerTable`（x86） | x64 无此机制 |
| `/CETCOMPAT` | Load Config 的 `GuardEHContinuationTable` | 与硬件 CET 配合，Win10 20H1+ 才有意义 |
| `/Brepro` | `TimeDateStamp` 为哈希或 `0xFFFFFFFF` | 可复现构建，反而降低可疑度 |

`/GUARD:CF` 需要链接器在每个间接调用点前插入检查，并把合法目标位图写进 Load Config。它对静态免杀的意义是：**开了 CFG 的进程，运行时跳转到未登记地址会直接终止**，所以打补丁式 hook 会失败。反过来，攻击者常主动去掉 CFG 以便做 inline hook；一个"看起来是 Release 构建但没有 Load Config"的二进制，在引擎眼里就是高风险。

`Rich` 头是另一类指纹：它位于 DOS stub 与 NT 头之间，以 `Rich` 标记结束，前面是 XOR 后的编译器产品 ID 与构建号（用 `Rich` 后 4 字节作密钥）。它能反推 VS 版本与工具链组合，用于"这个样本是用什么编的"以及"和已知家族是否同源"。用 `richprint` 或 `pefile` 的 `RICH_HEADER` 可解析；`Rich` 头被整体抹掉也是常见处理，抹掉后 DOS stub 会短于常规长度。

### 加壳、混淆与静态引擎的真实规则

把上面所有信号汇总，现代静态引擎（Defender 的 `!ml` 启发式、YARA 规则集、厂商云查）大致按三层打分：

1. **结构合法性**：头部/节区/目录是否自洽。不自洽直接进沙箱，不进沙箱也至少标"可疑"。
2. **熵与节区画像**：整文件熵、单节区熵、节区名与权限冲突、overlay 大小。加壳样本在这里得分最高。
3. **语义特征**：导入表组合（`VirtualAlloc` + `CreateThread` + `WriteProcessMemory` 三件套）、字符串、PDB 路径、签名主体。

对应的三条对策与它们的失效原因：

- **改头不改代码**（改 `TimeDateStamp`、加 `Rich`、伪造版本信息）：能骗过基于哈希的查杀与部分人工分析，但结构矛盾（Machine/Magic 不符、对齐错误）反而让引擎加分。2020 年之后主流引擎都做一致性校验。
- **加壳/加密节区**：直接把熵推到 7.9，是"我在隐藏东西"的强宣告。Defender 对高熵 PE 的默认动作是上报云端，云端有沙箱会跑行为，静态绕过在云端失效。
- **导入表最小化 + API 哈希**：能降低静态规则命中率，但"导入极少 + 字符串含敏感 API 名"是引擎的显式规则；而且哈希常量（ROR13 的 `13`、djb2 的 `5381`）本身就是特征。

真正有效的静态处理是**让文件看起来像它声称的东西**：签名主体、版本信息、PDB、节区画像、导入组合五者互相自洽，且与目标环境的常见软件分布一致。这也是为什么"白加黑"（合法签名程序 + 侧载恶意 DLL）长期有效——被侧载的 DLL 往往继承宿主程序的合法外观，静态侧只剩"DLL 无签名"这一个破绽。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 规范/算法层（PE/COFF 头与节区对齐规则、Authenticode 哈希覆盖范围、`RSDS` 调试记录格式）｜L2 实现/库层（MSVC 链接器开关、pefile/LIEF/dumpbin 的解析行为、`signtool` 的验证策略）｜L3 工具/环境层（Defender 云查与 ASR、HVCI/CET、CodeIntegrity 事件）｜L4 题型/出题层（"改文件骗引擎"的题在 2023 年后是否还被出）。
- **L1｜PE/COFF 结构自洽性**：仍然成立。`e_lfanew`、Machine 与 `OptionalHeader.Magic` 的匹配、`SizeOfImage` 按 `SectionAlignment` 取整、节区 `VirtualAddress + align(VirtualSize)` 不重叠这些约束由加载器定义，PE32/PE32+ 规范在 2023–2026 未改；任何"手工拼头"的样本仍会在这几条上露馅，`dumpbin /headers` 就能查。
- **L1｜节区熵作为加密/压缩代理**：条件可用。判读区间（代码节 5.8–6.5、`.rdata` 到 6.8、大于 7.2 判压缩或加密）不变，但 Go/Rust 静态二进制的整文件熵已到 6.9–7.1，单看整文件熵会误判；有效判据改成"单节区 7.5+ 而其余正常"，用 pefile 逐节区算仍是最快路径。
- **L2｜Authenticode 与 RFC3161 时间戳**：仍然成立。签名仍在数据目录索引 4、以 overlay 里的 `WIN_CERTIFICATE` 加 PKCS#7 承载，`signtool verify /pa /all /v` 的判定逻辑未变；2023 年后主流签发已全面 SHA-256，改字节不重签必然 `HashMismatch`，而"追加 overlay 不影响签名有效性"仍成立，仍是"保留签名外观 + 追加载荷"的基础。
- **L2｜`/GUARD:CF` 与 HVCI/CET**：条件可用。`DllCharacteristics & 0x4000` 与 Load Config 的 `GuardFlags & 0x100` 仍是 CFG 的可查痕迹（VS2015 Update 2+ 链接、Win10 1607+ 运行）；Win11 24H2 默认开 HVCI 的机器更多，往开了 CFG 的进程里打 inline hook 会直接终止，"去掉 CFG 再 hook"这条路在受管终端上窗口明显收窄。
- **L2｜Rich 头与 PDB 溯源**：仍然成立。`Rich` 头（XOR 密钥为 `Rich` 后 4 字节）与 `RSDS` 的 GUID+age 仍是反推工具链、聚合同一构建机的最快手段，`/PDBALTPATH:%_PDB%` 与 `/Brepro` 只是把痕迹缩小；"PDB 为空且 `TimeDateStamp` 非零"依然是"作者做过清理"的反向信号，2023 年后的样本里这种组合更常见。
- **L3｜Defender 云查与沙箱**：已失效（作为静态免杀的对抗面）。高熵 PE 的默认动作是上报云端跑行为，`MpCmdRun -Scan -ScanType 3` 本地不报不等于线上不拦；改头、加壳、导入最小化在云端沙箱面前收益接近零，这条 2023 年后只会更严，验证要同时看 `Get-MpThreatDetection` 与 Defender 的 1116/1117。
- **L3｜导入表最小化与 API 哈希**：窗口收窄。只留 `LoadLibraryA`/`GetProcAddress` 再运行时解析，静态规则命中率确实下降，但"导入极少 + 字符串含 `VirtualAlloc`/`CreateThread`"是引擎的显式交叉判据，ROR13 的 13、djb2 的 `5381` 这些常量本身就是特征；延迟加载（数据目录 13）也早被 pefile/LIEF 正常解析，藏不住。
- **L3｜CodeIntegrity 与 App Control**：条件可用。签名结论只在启用 WDAC/App Control 的环境成立，`Microsoft-Windows-CodeIntegrity/Operational` 的 3033 才是"被策略拦下"的实证；普通机器上 `Win32_DeviceGuard` 查不到 `SecurityServicesRunning` 时，本文关于"无签名会被拦"的推论不适用，别把策略结论当成引擎结论。
- **L4｜题型迁移**：条件可用。2023 年后 CTF 的 PE 静态题多是"判断这个文件被改过哪里、为什么引擎放行"，而不是现场做免杀；正文 Step 1–Step 3（基线、头与节区、导入与调试目录）仍是主线，"白加黑侧载"在题面里通常退化成"DLL 无签名但宿主合法"的单点判断。
- **验证**：`dumpbin /headers <pe>` 与 `python pe_inspect.py <pe> --tables` 对同一文件各跑一次，比对 Machine/Magic、`SizeOfImage` 与逐节区熵；再 `signtool verify /pa /all /v <pe>` 看签名是否因改动失效，三者结论一致才说明结构判断无误。

## 攻击链与解题流程

### Step 1 建立文件基线

**目的**：先拿到哈希、签名状态与版本信息，形成"它声称自己是谁"的判断，再决定要不要深入结构。

**命令**：

```powershell
$f = "C:\samples\target.exe"
Get-FileHash $f -Algorithm SHA256
Get-AuthenticodeSignature $f | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
(Get-Item $f).VersionInfo | Format-List CompanyName, FileDescription, FileVersion, OriginalFilename, ProductName
```

**失败分支**：`Status` 为 `NotSigned` 说明无签名，后续只能靠结构判断；`HashMismatch`（部分 AV 产品才有）或 `StatusMessage` 含"哈希值不一致"说明签名后被改过，直接记为强可疑；`VersionInfo` 全部为空说明资源节被裁掉，回到 Step 2 看 `.rsrc` 是否存在。

### Step 2 解析头部与节区

**目的**：验证 `e_lfanew`、Machine/Magic、对齐关系与节区画像是自洽还是被拼过。

**命令**：

```powershell
python pe_inspect.py C:\samples\target.exe
# 无 Python 时用 VS 自带工具交叉验证
& "${env:VSINSTALLDIR}VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe" /headers C:\samples\target.exe |
  Select-String "machine|magic|entry point|section alignment|file alignment|size of image|checksum|DLL characteristics"
```

**失败分支**：脚本报 `no PE sig` 说明 `e_lfanew` 指向错误，手工从 `0x3C` 读 DWORD 看是否越界；`dumpbin` 报 `not a valid Win32 application` 说明目录表已损坏，改用十六进制视图逐个字段核对；两者结论不一致时以手工计算为准，工具会做容错从而掩盖异常。

### Step 3 分析导入表、资源与调试目录

**目的**：确认 API 组合、是否存在第二份 PE、是否有 PDB 泄漏。

**命令**：

```powershell
python pe_inspect.py C:\samples\target.exe --tables
# 手工搜第二个 MZ 与 CodeView 记录
$b = [IO.File]::ReadAllBytes("C:\samples\target.exe")
$mz = @(); for ($i = 1; $i -lt $b.Length - 1; $i++) { if ($b[$i] -eq 0x4D -and $b[$i+1] -eq 0x5A) { $mz += $i } }
"embedded MZ offsets: $($mz[0..([Math]::Min(9,$mz.Count-1))] -join ',')"
[Text.Encoding]::ASCII.GetString($b) -split "`0" | Select-String "RSDS|\.pdb|UPX|\.themida"
```

**失败分支**：搜到大量 `MZ` 命中多来自数据巧合，需确认该偏移后 4 字节能解析出合法 `e_lfanew`；`RSDS` 未命中说明调试目录被清理，可转看 `TimeDateStamp` 是否为 `0xFFFFFFFF`（`/Brepro`）或异常值；`--tables` 解析导入表崩溃说明目录 RVA 越界，改用节区手工映射。

### Step 4 静态引擎与签名策略验证

**目的**：用系统自带手段复核结论，避免"结构看起来可疑但引擎不报"的误判。

**命令**：

```powershell
& "$env:ProgramFiles\Windows Defender\MpCmdRun.exe" -Scan -ScanType 3 -File C:\samples\target.exe -DisableRemediation
signtool verify /pa /all /v C:\samples\target.exe
# 模拟 App Control 判定：无签名策略下会被拦
Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard |
  Select-Object -ExpandProperty SecurityServicesRunning
```

**失败分支**：`MpCmdRun` 退出码 `0`/`2` 分别表示未命中与已处理，其余 HRESULT 说明扫描本身出错（缺签名库或权限），不是"免杀成功"；`signtool` 报 `0x800B0109` 是根证书不受信，需区分"签名有效但链不受信"与"签名无效"；`Win32_DeviceGuard` 查不到说明系统未启用 HVCI/App Control，签名策略结论不适用于目标机。

### Step 5 落地验证与检测侧核对

**目的**：确认改过的文件在真实遥测里留下什么，判断这条静态处理路线是否值得继续。

**命令**：

```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 300 |
  Where-Object { $_.Id -in 1, 7 } |
  Where-Object { $_.Message -match "target.exe" } |
  Select-Object TimeCreated, Id, Message | Format-List
Get-WinEvent -FilterHashtable @{LogName="Microsoft-Windows-CodeIntegrity/Operational"; Id=3033} -MaxEvents 20 |
  Select-Object TimeCreated, Message
Get-MpThreatDetection | Select-Object -First 5 InitialDetectionTime, Resources
```

**失败分支**：Sysmon 无记录说明未安装或未配 `ImageLoad`（事件 7 需显式开启）；CodeIntegrity 日志不存在说明该策略未启用，签名结论只在大规模部署环境成立；`Get-MpThreatDetection` 为空而文件已被删除，说明是被实时防护静默处理，改查 `Microsoft-Windows-Windows Defender/Operational` 的 1116/1117。

## 常见变体与绕过

1. **仅改 `TimeDateStamp` 与版本资源** → 适用条件：目标只做哈希查杀；差异是不触碰代码，但结构一致性校验仍能发现 `CheckSum` 不符。
2. **节区改名与权限伪造** → 适用条件：引擎按节区名做白名单；差异是熵与内容分布不变，改名反而制造矛盾。
3. **导入表最小化 + 运行时解析** → 适用条件：需要降低静态 API 组合命中；差异是字符串与哈希常量成为新特征。
4. **延迟加载藏 API** → 适用条件：解析器不处理数据目录 13；差异是主流工具已支持，收益随时间递减。
5. **加壳（UPX/自研）** → 适用条件：只面对文件扫描；差异是熵飙升，云端沙箱会跑行为，静态收益被运行期抵消。
6. **资源内嵌第二份 PE** → 适用条件：需要把载荷与加载器分离；差异是文件里出现第二个 `MZ`，易被 YARA 直接命中。
7. **签名后追加 overlay** → 适用条件：需要保留合法签名外观；差异是 Authenticode 覆盖范围外的追加不改签名有效性，但文件大小与节区表不符会被记录。
8. **白加黑侧载** → 适用条件：有合法签名的宿主程序；差异是恶意代码在 DLL 里，静态侧只剩"DLL 无签名"一个点。
9. **PDB 路径清理 + `/Brepro`** → 适用条件：需要抹掉构建机指纹；差异是过干净的二进制本身与"Release 构建"预期不符，属于反向异常。

## 工具与脚本模板

| 工具 | 用途 | 关键参数或用法 |
| --- | --- | --- |
| `dumpbin` | 官方头/节区/导入导出视图 | `/headers`、`/imports`、`/dependents` |
| pefile | Python 解析 PE 全结构 | `pe.sections`、`pe.DIRECTORY_ENTRY_IMPORT` |
| LIEF | 解析与重建 PE | `lief.parse()`、`binary.sections` |
| `signtool` | 验证/重签 | `verify /pa /all /v`、`sign /fd sha256` |
| `Get-AuthenticodeSignature` | 快速看签名状态 | `Status`、`SignerCertificate.Subject` |
| CFF Explorer | 图形化改头与节区 | 节区表编辑、目录编辑 |
| PE-bear | 结构对比与差异高亮 | 双文件对比模式 |
| `richprint` | 解析 Rich 头产物 ID | `richprint.py <file>` |
| YARA | 自写静态规则 | `yara -s rule.yar target.exe` |
| `MpCmdRun.exe` | 本地 Defender 扫描 | `-Scan -ScanType 3 -File <path>` |
| Sysmon | 记录映像加载与进程创建 | 事件 1（含 `OriginalFileName`）、7（`Signed`） |
| `Get-FileHash` | 基线哈希 | `-Algorithm SHA256` |

下面脚本零依赖，解析头部、逐节区熵、overlay、PDB 与导入计数。输入：PE 路径；输出：每节区一行加汇总行，异常字段带 `!` 前缀。

```python
#!/usr/bin/env python3
# pe_inspect.py <pe> [--tables]  -> 头/节区/overlay/PDB/导入计数
import sys, struct, math, collections

def ent(b):
    if not b: return 0.0
    c = collections.Counter(b); n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())

def main(path, tables):
    d = open(path, 'rb').read()
    if d[:2] != b'MZ': return print('! not MZ')
    e = struct.unpack_from('<I', d, 0x3c)[0]
    if e + 24 > len(d) or d[e:e+4] != b'PE\0\0': return print('! no PE sig at', hex(e))
    mach, nsec, tds = struct.unpack_from('<HHI', d, e+4)
    optsz = struct.unpack_from('<H', d, e+20)[0]
    opt = e + 24
    magic = struct.unpack_from('<H', d, opt)[0]
    pe32p = magic == 0x20b
    if (mach == 0x8664) != pe32p: print('! machine/magic mismatch')
    ddoff = opt + (112 if pe32p else 96)
    secs, so = [], opt + optsz
    for i in range(nsec):
        o = so + i * 40
        nm = d[o:o+8].rstrip(b'\0').decode('latin1', 'replace')
        vs, va, rs, pr = struct.unpack_from('<IIII', d, o+8)
        ch = struct.unpack_from('<I', d, o+36)[0]
        body = d[pr:pr+rs]
        secs.append((va, vs, pr, rs))
        print(f'{nm:8s} va=0x{va:08x} vs=0x{vs:08x} raw={rs:6d} ent={ent(body):.2f} ch=0x{ch:08x}')
    end = max((p + r) for _, _, p, r in secs)
    print(f'overlay={len(d)-end} timedate=0x{tds:08x} checksum=0x{struct.unpack_from("<I", d, opt+64)[0]:08x}')
    i = d.find(b'RSDS')
    if i > 0:
        age = struct.unpack_from('<I', d, i+20)[0]
        pdb = d[i+24:d.find(b'\0', i+24)].decode('latin1', 'replace')
        print(f'pdb(age={age})={pdb}')
    if tables:
        irva, isz = struct.unpack_from('<II', d, ddoff + 8)
        off = lambda rva: next((rva - va + pr for va, vs, pr, rs in secs if va <= rva < va + max(vs, rs)), None)
        o, cnt = off(irva), 0
        while o and o + 20 <= len(d):
            name, ft = struct.unpack_from('<II', d, o + 12)[0], struct.unpack_from('<I', d, o + 16)[0]
            if not name and not ft: break
            o += 20; cnt += 1
        print(f'import.descriptors={cnt} dir_size={isz}')

if __name__ == '__main__':
    main(sys.argv[1], '--tables' in sys.argv)
```

输出解读：`ent > 7.2` 记一笔；`raw` 远小于 `vs` 且熵高说明该节区被压缩；`overlay` 上千字节要单独 dump 看是否含第二个 PE 或证书；`pdb` 非空即源码路径泄漏。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 直接用 `pefile` 的 `get_overlay()` 判壳 | 签名文件被算成巨大 overlay | overlay 先排除 `WIN_CERTIFICATE`（`Security` 目录 Size） |
| 把高熵当成加壳 | Go/Rust 正常程序被判可疑 | 看导入表与 `Rich`/`.gopclntab` 等指纹再下结论 |
| 忽略 PE32+ 的目录偏移 | 导入/调试目录读成垃圾 | PE32 目录起点 `opt+96`，PE32+ 为 `opt+112` |
| 用文件偏移当 RVA 访问 | 节区映射错位 | 先按节区 `VirtualAddress` 把 RVA 转文件偏移 |
| 认为改 `CheckSum` 能骗签名校验 | `signtool verify` 仍失败 | 签名只覆盖 Authenticode 哈希范围，改头部不修复签名 |
| `dumpbin` 能打开就认为文件合法 | 加载器仍拒绝映射 | 检查节区 `VirtualAddress + align(VirtualSize)` 是否重叠 |
| 只看整文件熵 | 单节区加密被平均掉 | 逐节区算熵，比较分布是否均匀 |
| 认为 PDB 被删就无法溯源 | 仍可从 GUID 聚类 | 用 `RSDS` GUID+age 做同一构建机的样本关联 |

## 进阶方向

1. **PE 加载器行为**：读 Windows 加载器对节区重叠、对齐、目录越界的校验路径，理解"结构合法"到底由谁定义，这决定了畸形样本能被映射到哪一步。
2. **CFG 与 CET 的运行时校验**：研究 `/GUARD:CF` 的位图与 CET 影子栈在间接跳转上的检查点，判断哪些 hook 方式在开启这些缓解后必然崩溃。
3. **可复现构建与归因**：用 `/Brepro` 与 PDB GUID 做样本聚类，配合时间戳与 Rich 头还原工具链，这是溯源分析的标准动作。
4. **Authenticode 覆盖范围**：搞清签名哈希覆盖哪些字节（排除 CheckSum 与证书表自身），理解为什么"追加 overlay"不影响签名有效性。
5. **引擎打分模型**：用公开的 YARA 规则集与 Defender 遥测反推静态特征权重，把"改哪里最划算"从经验变成可量化问题。

## 参考来源

- [PE Format（Microsoft PE/COFF 规范）](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) （访问于 2026-12-13）
- [pefile 文档](https://pefile.readthedocs.io/en/latest/) （访问于 2026-12-13）
- [LIEF 文档](https://lief.re/doc/latest/index.html) （访问于 2026-12-13）
- [/GUARD:CF（控制流保护）](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard) （访问于 2026-12-13）
- [/GS（缓冲区安全检查）](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check) （访问于 2026-12-13）
- [/DYNAMICBASE](https://learn.microsoft.com/en-us/cpp/build/reference/dynamicbase-use-address-space-layout-randomization) （访问于 2026-12-13）
- [Authenticode 签名与验证](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signed-code) （访问于 2026-12-13）
- [Sysmon（事件 1/7 字段）](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-13）
- [CodeIntegrity 事件 3033](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/operations/event-id-3033) （访问于 2026-12-13）
