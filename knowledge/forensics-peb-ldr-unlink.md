---
title: CTF Forensics - PEB/Ldr 模块链表断链
categories: ["forensics"]
topics:
  - PEB.Ldr
  - LDR_DATA_TABLE_ENTRY
  - 模块链表
  - 映像 VAD
  - Wow64
  - PE 头扫描
signals:
  - windows.ldrmodules 某模块 InLoad=False 而 InMem=True
  - dlllist 的模块数少于 modscan 扫到的 PE 映像数
  - PEB 偏移 0x18 处的 Ldr 为 NULL 或非页对齐
  - InLoadOrderLinks 自环或邻居不回指
  - _LDR_DATA_TABLE_ENTRY.Flags 的 InLegacyLists(0x40)/InIndexes(0x80) 已清但链表仍在
  - 32 位 PEB 与 64 位 PEB 的模块数量不一致
  - 映像 VAD 的文件名在 PEB 模块表里找不到
  - 线程栈返回地址落在无模块背书的区间
load_when: 遇到内存镜像中 dlllist 与内存扫描出的 PE 映像数量不一致、ldrmodules 三列不同时为 True，或需要判断模块是被正常卸载、反射加载还是从 Ldr 链表摘除时加载。
---

# CTF Forensics - PEB/Ldr 模块链表断链

> **适用版本**：Windows 7–Windows 11 26H2 的 x64 进程；偏移以 Windows 11 25H2（26200，Germanium R2）为基准，`windows.info` 的 build 不同必须换符号重取。
> **最后更新**：2026-12-14
> **覆盖**：PEB 与三条模块链表的布局、`_LDR_DATA_TABLE_ENTRY` 的三个 `LIST_ENTRY` 与两棵索引树、断链的四种粒度、断链后仍可扫的 PE 结构、映像 VAD 与 ControlArea 的交叉、Wow64 双 PEB 的活口。
> **参考**：Vergilius Project 25H2 `_PEB`/`_LDR_DATA_TABLE_ENTRY`/`_EPROCESS`、Volatility 3 2.28.2 插件索引、Microsoft Windows 11 release information。
> **边界**：本文只写用户态模块链表断链与模块表伪装；进程断链见 `forensics-dkom-process-unlink`，VAD 隐藏见 `forensics-vad-private-rx-hiding`，注入手法的现代演进见 `misc-windows-process-injection-modern`，镜像与符号基础见 `forensics-windows-memory` 与 `misc-volatility3`。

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

模块断链的判据分两层：**链表层**（三条链是否一致）和**内存层**（PE 映像是否还在）。只做第一层会被「三链全摘」绕过，只做第二层会被「反射加载」混淆。

| # | 判据 | 取法 | 说明 |
|---|------|------|------|
| 1 | 三列不一致 | `windows.ldrmodules` 的 InLoad/InMem/InInit | 任一列为 False 且另两列为 True，先怀疑单链摘除 |
| 2 | 模块数偏少 | `dlllist` 条数 vs PEB 之外扫到的 PE 数 | 三链全摘时这里才露 |
| 3 | `Ldr` 本身异常 | 读 `PEB+0x18` | 为 NULL、非 8 字节对齐、指向未映射页 |
| 4 | 链表自环 | `InLoadOrderLinks` 的 Flink/Blink | 摘链脚本只改自身的残留 |
| 5 | 邻居不互指 | `A.Flink->Blink != A` | 比自环更隐蔽，遍历到邻居才炸 |
| 6 | Flags 与链表矛盾 | `Flags`(`0x68`) 的 `InLegacyLists`/`InIndexes` | 手工清位但没摘链，或反之 |
| 7 | 映像 VAD 无主人 | 映像 VAD 的文件名不在 `dlllist` 里 | 不经过 PEB 的独立视角 |
| 8 | 双 PEB 数量不符 | 32 位与 64 位 `PEB->Ldr` 对比 | 只摘一边的典型破绽 |
| 9 | 异常加载痕迹 | Sysmon EID 7 有记录、PEB 无条目 | 时间线侧补洞 |

快速路径：

1. `windows.dlllist --pid` 与 `windows.ldrmodules --pid` 一起跑，先看三列矩阵。
2. `windows.modscan` 全镜像扫 PE 头，和 dlllist 的基址集合求差。
3. 差集里的基址回到 `windows.vadinfo` 看是否有映像 VAD、文件名是什么。
4. 最后用 `windows.malfind` 判「反射加载」：私有 VAD + MZ 头 + 可执行。

## 核心知识点

### PEB/Ldr 的布局：三条链表与三套索引

`_PEB` 在 25H2 里 `sizeof` 是 `0x7d0`，关键字段只有几个：

| 偏移 | 字段 | 说明 |
|------|------|------|
| `0x10` | `ImageBaseAddress` | 主映像基址 |
| `0x18` | `Ldr` | 指向 `_PEB_LDR_DATA`，模块枚举的总入口 |
| `0x20` | `ProcessParameters` | 命令行、映像路径，断链后仍然可读 |
| `0x30` | `ProcessHeap` | 默认堆 |
| `0xbc` | `NtGlobalFlag` | 调试/堆标志，与模块无关但常被一起改 |
| `0x120` | `OSBuildNumber` | 用于确认镜像真实 build |

`_PEB_LDR_DATA` 的前三项在 Win10/11 x64 上布局稳定：`Length 0x0`、`Initialized 0x4`、`SsHandle 0x8`，随后是三个 `LIST_ENTRY`：`InLoadOrderModuleList 0x10`、`InMemoryOrderModuleList 0x20`、`InInitializationOrderModuleList 0x30`。Win11 末尾追加了关闭流程相关字段，不影响前三项偏移（以目标符号为准）。

关键点：**三个链表指向的是同一批 `_LDR_DATA_TABLE_ENTRY`，只是挂在不同的 `LIST_ENTRY` 成员上**：

```c
struct _LDR_DATA_TABLE_ENTRY {   // sizeof 0x138
    LIST_ENTRY InLoadOrderLinks;              // 0x00
    LIST_ENTRY InMemoryOrderLinks;            // 0x10
    LIST_ENTRY InInitializationOrderLinks;    // 0x20
    PVOID      DllBase;                       // 0x30
    PVOID      EntryPoint;                    // 0x38
    ULONG      SizeOfImage;                   // 0x40
    UNICODE_STRING FullDllName;               // 0x48
    UNICODE_STRING BaseDllName;               // 0x58
    ULONG      Flags;                         // 0x68
    ...
    LIST_ENTRY HashLinks;                     // 0x70
    ...
    RTL_BALANCED_NODE BaseAddressIndexNode;   // 0xc8
    RTL_BALANCED_NODE MappingInfoIndexNode;   // 0xe0
    ULONGLONG  OriginalBase;                  // 0xf8
    LARGE_INTEGER LoadTime;                   // 0x100
};
```

所以在 `InLoadOrderModuleList` 上摘一个节点，`InMemoryOrderModuleList` 里的同一个 entry 丝毫未动——它的 `Flink/Blink` 仍然完好。这就是「三列交叉」能一击命中的原因。

除了三条链表，Win8 之后 entry 里还有**两棵索引树**的节点（`BaseAddressIndexNode`、`MappingInfoIndexNode`），以及 `HashLinks` 参与的哈希表。它们由 ntdll 私有维护，用于 `LdrpFindLoadedDllByAddress` 之类的按地址查找。含义很直接：**断三链不等于查不到**——按基址查询的 API 仍可能命中，除非把索引树也删干净（这需要拿到装载器锁，代价大得多）。

### 断链原语：LIST_ENTRY 与四种粒度

标准写法还是四次写：

```c
Fl = E->InLoadOrderLinks.Flink;
Bl = E->InLoadOrderLinks.Blink;
Fl->Blink = Bl;
Bl->Flink = Fl;
E->InLoadOrderLinks.Flink = E;   // 或保留原指针，决定残留形态
E->InLoadOrderLinks.Blink = E;
```

按影响面分四种粒度：

1. **只摘一条链**：`InLoadOrderModuleList` 最常见（`dlllist` 走它），其余两条完好，`ldrmodules` 一列 False 两列 True。
2. **摘三条链**：需要写 6 对邻居指针，任一处写错就让某个遍历路径崩；代价最高，收益是 `ldrmodules` 三列全 False。
3. **清 `Ldr` 指针**：`PEB+0x18` 直接置 NULL。枚举类插件会「无模块」而不是「报错」，但 `GetModuleHandle`、`LoadLibrary` 的重入检查全都失灵，进程通常活不久。
4. **改 `Flags` 伪装成已卸载**：清 `InLegacyLists`(bit 6, `0x40`) 与 `InIndexes`(bit 7, `0x80`)，链表不动。看起来像「条目还在但已不在传统链表」，与真实状态矛盾——因为真正的卸载会把 entry 从链上摘掉再释放。

前置条件：

- 用户态写权限即可（同进程内 `WriteProcessMemory` 或自带读写原语），门槛远低于内核 DKOM。
- 必须知道 entry 的虚拟地址：可从 `PEB->Ldr` 逐条走，或从 `DllBase` 反查 `BaseAddressIndexNode`。
- 目标模块的代码不能正在被解析：断链后 `GetProcAddress` 走「已加载模块」快路径会失败，延迟加载的导入会触发重加载，把 entry 重新挂回来（这是「断链自己失效」的最常见原因）。
- 摘链不能释放 entry 所在堆块，否则后续 `LdrUnloadDll` 路径会二次释放。

### 断链之后 PE 头与节表为什么还能扫

模块断链只动了「装载器的记账」，没有动映像本身。一个已映射的 PE 在内存里仍然保留：

- **DOS 头**：`MZ`（`0x5A4D`）在基址 `0x0`，`e_lfanew` 在 `0x3c`。
- **NT 头**：`e_lfanew` 处是 `PE\0\0`，紧接着 `Machine`（`0x8664` / `0x14c`）、`NumberOfSections`、`SizeOfImage`（可选头 `+0x38`）、`SizeOfHeaders`。
- **节表**：`SizeOfHeaders` 之后是 `IMAGE_SECTION_HEADER` 数组，每项 40 字节，`VirtualAddress`/`VirtualSize`/`Characteristics` 都在。
- **导出表**：`IMAGE_DIRECTORY_ENTRY_EXPORT` 指向的 `IMAGE_EXPORT_DIRECTORY` 里有名字表，能直接确认它是哪个 DLL。
- **版本资源与调试目录**：`IMAGE_DIRECTORY_ENTRY_RESOURCE` 里的 `VS_VERSION_INFO` 常带原始文件名。

因此「内存扫描 + 结构校验」是与装载器完全解耦的第二条路。代价是误报：内存里任何一段带 `MZ`+合法 `PE` 头的字节都会命中，包括被缓存、被解压、被当作数据的 PE 文件。必须叠加 `SizeOfImage` 页对齐、节表自洽、导出表可解析三重校验才能当证据。

### 映像 VAD 与 ControlArea：不经过 PEB 的第三条路

每个已映射的映像在 VAD 树里都有一个 `VadImageMap` 类型的节点，其 `Subsection` 指向 `_SUBSECTION`，再经 `_CONTROL_AREA` 拿到 `FilePointer`（`_FILE_OBJECT`），`FileName` 就是完整路径。

这条路的价值：

- 它不读 PEB，断链不影响它。
- 它给出**文件归属**，而 PE 头扫描只给出「这里有一个 PE」。
- 与 `filescan` 交叉可以判断这个文件是否真的存在于磁盘缓存中（映像可能来自网络或内存中构造）。

局限：反射加载/手工映射的模块通常**没有**映像 VAD（用的是私有 VAD），所以这条路对「从未入链」的模块无效——那要靠 `malfind` 与 PE 扫描。两种手法对应两条完全不同的判据，混用会得出错误结论。

### Wow64 双 PEB：只摘一边就是活口

32 位进程在 64 位系统上有两个 PEB：64 位的原生 PEB 和 32 位的 Wow64 PEB，二者各自有 `Ldr` 与三条链表，模块集合不同（32 位进程只有 32 位模块，64 位 PEB 里通常是空的或仅含少数系统模块）。

只摘 32 位那套，64 位侧仍有记录；只摘 64 位侧，`wow64` 相关插件仍能从 32 位结构枚举。CTF 里若题目特意给了 WoW64 进程，八成是在考这个交叉。`_EPROCESS` 里有指向 Wow64 进程结构的指针，具体偏移按 build 取（25H2 未逐字段核验），拿到后再取其中的 `Peb` 字段。

### 检测侧补洞：把四条独立路径拼起来

| 视角 | 依赖 | 断三链后 | 反射加载后 |
|------|------|----------|------------|
| `dlllist` | `PEB->Ldr` 三条链 | 消失 | 本来就没有 |
| `ldrmodules` | 三条链 + 映像信息 | 三列全 False | 无条目 |
| `modscan` / PE 扫描 | 内存中的 PE 结构 | 命中 | 命中 |
| 映像 VAD + ControlArea | VAD 树 | 命中 | 无（用的是私有 VAD） |
| `malfind` | 私有 VAD + 可执行 | 无 | 命中 |
| Sysmon EID 7 | 事件日志 | 有记录 | 可能有（取决于加载方式） |

四条路径两两组合就能把手法区分开：

- **链表无、PE 有、映像 VAD 有** → 断链。
- **链表无、PE 有、映像 VAD 无、malfind 有** → 反射加载/手工映射，不是断链。
- **链表有、PE 有、条目名字与 PE 导出表不符** → 改名伪装。
- **链表有、但 Flags 说已卸载** → 改标志伪装。

事件侧：Sysmon EID 7（ImageLoad）在模块加载时记录路径与签名状态，ETW 的映像加载事件也类似。**有 EID 7 记录、PEB 里却没有该模块**，是断链最干净的时间线证据；反过来，PEB 有条目但没有任何加载记录，说明条目是事后伪造的。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
|-------------|------|-------------|
| Windows 7 / 2008 R2 | `PEB.Ldr` 同在 `0x18`，三链结构与现在一致，无索引树节点 | 老镜像仍可用，缺索引树反而少一条检测面 |
| Windows 8 / 8.1 | `_LDR_DATA_TABLE_ENTRY` 引入 `BaseAddressIndexNode`/`MappingInfoIndexNode` | 断三链但索引树仍在 → 按地址查询仍可能命中 |
| Windows 10 1607–22H2 | 结构微调，前三链表偏移不变；`ldrmodules` 稳定可用 | CTF 主力镜像 |
| Windows 11 24H2（26100） | `_PEB`/`_LDR_DATA_TABLE_ENTRY` 尺寸与 25H2 可能不同 | 需按 24H2 符号取偏移 |
| Windows 11 25H2（26200） | 本文基准：`PEB 0x7d0`、`Ldr 0x18`、`entry 0x138`、`Flags 0x68`、`DllBase 0x30` | GA 2025-09-30，2026 主流 |
| Windows 11 26H2（26300） | 新分支，结构可能再变 | GA 2026-09-29；偏移未验证，禁止套用 |
| 反射加载 / 手工映射 | 从不入链，`ldrmodules` 无对比对象 | 2026 年仍是主流注入路径之一，判据转向 `malfind` + PE 扫描 |
| Sysmon EID 7 / ETW 映像事件 | 记录加载路径与签名 | 默认配置下可用，是断链的时间线补洞 |
| Volatility 3 2.28.2 | `dlllist`/`ldrmodules`/`modscan`/`malfind`/`vadinfo` 均在 | 2026-09-17 发布，Python ≥3.8 |

结论：**断链在 2026 年依旧可用，但收益已经被压得很低**——三条链表只是六个视图里的三个，PE 结构、映像 VAD、索引树、事件日志任意一条都能把它拉出来。真正难查的是「从未入链」的反射加载，那属于另一张知识卡的问题域。

## 攻击链与解题流程

### Step 1 建立模块基线

**目的**：拿到 PEB 三条链的完整清单与基址集合。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.info
python vol.py -f win11_25h2.raw windows.dlllist --pid 4321 > dlllist.txt
python vol.py -f win11_25h2.raw windows.ldrmodules --pid 4321 > ldr.txt
awk 'NR>2 {print $3}' ldr.txt | sort > bases_ldr.txt
```

**失败分支**：`dlllist` 输出为空但进程确实存在，说明 `Ldr` 被清空或 PEB 被改；转而从 `windows.vadinfo` 找映像 VAD，再回推模块。符号缺失导致 `dlllist` 报错时，先修符号表。

### Step 2 三列矩阵筛单链摘除

**目的**：定位只摘了一条链的模块。

**命令**：

```bash
# InLoad/InInit/InMem 三列不全为 True 的行
awk 'NR>2 && ($4!="True" || $5!="True" || $6!="True")' ldr.txt
```

**失败分支**：大量合法模块 `InInit=False`，这是正常现象（初始化顺序链表在加载完成后本就不完整），不要当异常；只有 `InLoad=False` 或 `InMem=False` 才值得追。

### Step 3 全镜像 PE 扫描补差集

**目的**：绕开装载器，直接找内存里的 PE 映像。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.modscan > modscan.txt
python pe_scan.py win11_25h2.raw | sort > bases_scan.txt
comm -13 bases_ldr.txt bases_scan.txt
```

**失败分支**：差集巨大且地址分散，说明扫描把数据段里的 PE 文件缓存也算进来了，需要叠加节表自洽与导出表校验；差集为空但 `malfind` 有命中，说明目标是私有 VAD 里的手工映射，转 Step 4 的第二条路径。

### Step 4 映像 VAD 与私有 VAD 分流

**目的**：区分「断链的合法映像」和「反射加载的私有映像」。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.vadinfo --pid 4321 --dump | grep -i -A2 "image"
python vol.py -f win11_25h2.raw windows.malfind --pid 4321
python vol.py -f win11_25h2.raw windows.pedump --pid 4321 --base 0x7ffb00000000
```

**失败分支**：`vadinfo` 不打印 `File` 字段（版本差异），改从 `_CONTROL_AREA.FilePointer` 自行解析；`pedump` 因节表损坏失败时，用 `dumpfiles` 按物理页抓取。

### Step 5 双 PEB 与结论

**目的**：排除「只摘一边」的遗漏，并把证据写成可复核的链条。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.dlllist --pid 4321 --filter Wow64
python vol.py -f win11_25h2.raw windows.getsids -p 4321
# 事件侧（若另给 evtx）
python vol.py -f win11_25h2.raw windows.evtx --evtx Sysmon.evtx 2>/dev/null | grep -i "Image loaded"
```

**失败分支**：32 位 PEB 无法定位时，明确写「未验证 WoW64 侧」，不要假定一致；事件日志缺失时只用内存证据，注明时间维度不足。

## 常见变体与绕过

1. **只摘 `InLoadOrderModuleList`**：`dlllist` 少一个，`ldrmodules` 的 InLoad 列 False，最容易被抓。
2. **三链全摘、保留 entry**：`ldrmodules` 三列全 False，但 entry 仍在堆里，PE 扫描与索引树仍可命中。
3. **三链全摘 + 删索引树节点**：需要持有装载器锁并正确再平衡两棵红黑树，难度陡增；破绽转移到「PE 映像存在但无任何结构承认」。
4. **清 `Ldr` 指针**：枚举直接归零，最省事也最容易被「PE 扫描 vs dlllist」差集抓住，且进程自身 API 大面积失效。
5. **清 `Flags` 伪装已卸载**：链表还在，只是标志位说「不在传统链表」。检查方式是 `Flags` 与三条链的实际挂载状态对不上。
6. **改名伪装**：改 `BaseDllName`/`FullDllName` 成系统 DLL 的名字，`DllBase` 指向恶意映像。破绽是 PE 导出表、版本资源、签名与名字不符。
7. **张冠李戴覆盖 entry**：复制一个合法 entry 到目标位置，让链上出现两个同名模块。`ldrmodules` 会显示重复基址或重复名字。
8. **反射加载**：从未入链，`ldrmodules` 没有对比基线，只能靠 `malfind` 的私有 RX + MZ 头 + 节表自洽。
9. **只摘 64 位 PEB**：WoW64 进程的 32 位链表仍是活口。

## 工具与脚本模板

| 工具 / 插件 | 用途 | 备注 |
|-------------|------|------|
| `windows.dlllist` | 走 `PEB->Ldr` 枚举模块 | 断链后直接少条目 |
| `windows.ldrmodules` | 三条链表交叉 | 核心判据，注意 InInit 列的正常缺失 |
| `windows.modscan` | 池扫描找模块对象 | 与 PE 扫描互补 |
| `windows.malfind` | 私有可执行区 + MZ 头 | 反射加载的主判据 |
| `windows.vadinfo` | 映像 VAD 与文件名 | 不经过 PEB 的独立视角 |
| `windows.pedump` | 按基址 dump PE | 校验节表与导出表 |
| `windows.dumpfiles` | 按虚拟地址抓页 | pedump 失败时兜底 |
| `windows.filescan` | 文件对象扫描 | 验证映像文件是否真实存在 |
| `windows.strings` | 全镜像字符串 | 找模块路径、导出名 |
| `windows.modules` | 内核模块枚举 | 区分用户态与内核态 |
| WinDbg `!peb` / `dt nt!_PEB` | 结构级核对 | 与插件结果互证 |

下面脚本只读，在原始内存镜像里扫 PE 映像头，做四重校验后打印候选基址。它的输出与 `dlllist` 的基址集合求差，就是「不在链表上的映像」候选。

```python
#!/usr/bin/env python3
# 只读脚本：在原始内存镜像中按 PE 头特征找已映射映像
# 用法: python pe_scan.py <image>
# 校验：MZ + e_lfanew 合理 + PE\0\0 + Machine 合法 + SizeOfImage 页对齐
import sys, struct

CHUNK = 1 << 24
TAIL = 0x1000
MACHINES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64"}

def u16(b, o):
    return struct.unpack_from("<H", b, o)[0]

def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]

def parse_pe(buf, o):
    """o 指向 MZ；返回 (machine, size_of_image, nsections) 或 None"""
    if buf[o:o + 2] != b"MZ":
        return None
    e_lfanew = u32(buf, o + 0x3C)
    if e_lfanew < 0x40 or e_lfanew > 0x1000:
        return None
    p = o + e_lfanew
    if p + 0x58 > len(buf) or buf[p:p + 4] != b"PE\x00\x00":
        return None
    machine = u16(buf, p + 4)
    if machine not in MACHINES:
        return None
    nsections = u16(buf, p + 6)
    if not (1 <= nsections <= 96):
        return None
    # 可选头从 p+0x18 开始，SizeOfImage 在可选头 +0x38（PE32/PE32+ 相同）
    size_of_image = u32(buf, p + 0x18 + 0x38)
    if size_of_image < 0x1000 or size_of_image > 0x40000000:
        return None
    if size_of_image & 0xFFF:
        return None
    return MACHINES[machine], size_of_image, nsections

def main():
    path = sys.argv[1]
    base, tail, hits = 0, b"", set()
    with open(path, "rb") as f:                    # 只读打开
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = tail + chunk
            i = 0
            while True:
                i = buf.find(b"MZ", i)
                if i < 0:
                    break
                r = parse_pe(buf, i)
                if r and i not in hits:
                    hits.add(i)
                    print("0x%016x %-5s size=0x%-8x sections=%d"
                          % (base - len(tail) + i, r[0], r[1], r[2]))
                i += 1
            base += len(chunk)
            tail = buf[-TAIL:]

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|--------|------|----------|
| 把 `InInit=False` 当异常 | 几十个合法模块被标红 | 初始化顺序链表本就不完整，只看 InLoad/InMem |
| 只看 `dlllist` 就判无异常 | 漏掉三链全摘 | 必跑 `modscan`/PE 扫描做差集 |
| 把反射加载当断链 | 结论写成「摘链」但其实是手工映射 | 看有没有映像 VAD：无映像 VAD = 反射加载 |
| 忽略 WoW64 | 32 位进程只查了一半 | 对比两个 PEB 的模块集合 |
| 把 MZ 字符串当 PE 头 | 差集里一堆无效地址 | 必须校验 `e_lfanew`、`PE\0\0`、`SizeOfImage` 页对齐 |
| 把卸载后残留的 entry 当在链 | 模块「存在」但 API 找不到 | 看 `ReferenceCount`(`0x114`) 与 `Flags` 的 `InLegacyLists` |
| 用文件偏移当虚拟地址 | 差集对不上 | 一律用基址（虚拟地址），文件偏移只在 dump 时换算 |

## 进阶方向

- **索引树重放**：把 `BaseAddressIndexNode`(`0xc8`) 与 `MappingInfoIndexNode`(`0xe0`) 当作红黑树节点还原出按基址/按映射信息的索引，与三条链表做三方对比，可以抓到「只删链表、留着索引」的半吊子断链（树根位置需按 build 定位，未验证）。
- **反向函数表**：x64 的异常分发依赖 ntdll 维护的反向函数表与动态函数表，模块摘链不会自动注销这些登记，`RtlLookupFunctionEntry` 仍可能命中——理论上可作为第六条检测路径（结构名与偏移未在本轮核验）。
- **`HashLinks` 与装载器哈希表**：`HashLinks`(`0x70`) 参与 ntdll 的私有哈希表，断链不影响它，遍历哈希桶可以找到被摘掉的 entry。
- **延迟加载重挂竞态**：断链后触发一次导入解析，观察 entry 是否被重新挂回，可用于判断断链发生在进程生命周期的哪个阶段。

## 参考来源

- [Vergilius Project — _PEB (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_PEB) （访问于 2026-12-14）
- [Vergilius Project — _LDR_DATA_TABLE_ENTRY (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_LDR_DATA_TABLE_ENTRY) （访问于 2026-12-14）
- [Vergilius Project — _EPROCESS (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS) （访问于 2026-12-14）
- [Volatility 3 — 插件索引（含 dlllist / ldrmodules / modscan / malfind / vadinfo）](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.html) （访问于 2026-12-14）
- [PyPI — volatility3 版本历史](https://pypi.org/project/volatility3/) （访问于 2026-12-14）
- [Microsoft Learn — Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) （访问于 2026-12-14）
