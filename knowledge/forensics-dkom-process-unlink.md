---
title: CTF Forensics - DKOM 进程断链与三表交叉
categories: ["forensics"]
topics:
  - DKOM
  - EPROCESS.ActiveProcessLinks
  - PsActiveProcessHead
  - PspCidTable
  - 池标签扫描
  - psxview 交叉视图
signals:
  - windows.pslist 与 windows.psscan 的进程数量对不上
  - psxview 某行 pslist=False 而 psscan=True
  - EPROCESS 偏移 0x1d8 处 Flink/Blink 自环或指向非法地址
  - 同一 UniqueProcessId 出现在两个 EPROCESS 对象里
  - 池标签 Proc 的 BlockSize 小于对象 sizeof
  - Sysmon EID 1 有进程创建记录但缺 EID 5 终止记录
  - 进程 CreateTime 早于 4688 审计事件时间
load_when: 遇到内存镜像里 pslist 与 psscan 进程数不一致、线程仍在跑但进程消失、或需要用 CidTable 与池扫描互证是否存在 DKOM 断链时加载。
---

# CTF Forensics - DKOM 进程断链与三表交叉

> **适用版本**：Windows 10 1809–22H2、Windows 11 21H2–26H2；偏移以 Windows 11 25H2（26200，Germanium R2）为基准，`windows.info` 输出的 build 不同则必须换符号重取偏移。
> **最后更新**：2026-12-14
> **覆盖**：DKOM 摘除 `EPROCESS.ActiveProcessLinks` 的原语与四个前置条件、PspCidTable 与池对象为何摘不干净、`pslist`/`psscan`/`psxview` 三视图对不上的判据、Win11 24H2 之后池头与对象头校验的变化。
> **参考**：Vergilius Project 25H2 结构体、Volatility 3 2.28.2 插件索引、Microsoft Windows 11 release information。
> **边界**：本文只写「进程断链」这一种反取证原语与它的补洞方法；内存镜像获取、hiberfil/pagefile 转换见 `forensics-windows-memory` 与 `forensics-windows-hiberfil`，Volatility 3 的安装、符号表与插件参数见 `misc-volatility3`。模块链断链见 `forensics-peb-ldr-unlink`，线程断链见 `forensics-ethread-unlink`。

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

拿到镜像先做**三视图并行**，不要单看 `pslist`。下表每一条都能独立指向「链表被动过」，命中两条以上再进入深挖。

| # | 判据 | 取法 | 说明 |
|---|------|------|------|
| 1 | 进程数不一致 | `windows.pslist` vs `windows.psscan` | psscan 多出的对象要么是已退出未回收，要么是被摘链 |
| 2 | 交叉视图缺列 | `windows.psxview` | 某行 pslist=False、psscan=True 是最强单点信号 |
| 3 | 链表自环 | 读 `EPROCESS+0x1d8` 的 Flink/Blink | 摘链脚本只改自身、没改邻居的典型残留 |
| 4 | 邻居指针悬空 | Flink/Blink 落在未映射区或非 8 字节对齐 | 对象已释放但链表还指着它 |
| 5 | PID 重复 | 统计 psscan 结果里 `UniqueProcessId` 出现次数 | CidTable 项被清 → PID 被复用 → 两个对象同 PID |
| 6 | PID 序列空洞 | 排序后看 4 的倍数是否连续 | 弱信号，PID 由句柄表分配，正常情况下回收很快 |
| 7 | 线程比进程多 | `windows.threads` 里线程的 `Process` 指向不在 pslist 的对象 | 线程还在跑，EPROCESS 却「不存在」 |
| 8 | 池头尺寸不符 | `_POOL_HEADER.BlockSize*0x10` 小于 0x840 | 手工构造/复用池块时容易写错 |
| 9 | 时间线缺尾 | Sysmon EID 1/5、Security 4688/4689 配对 | 有创建无终止，且镜像里也找不到该进程 |
| 10 | 父进程悬空 | `windows.pstree` 出现 ppid 不在进程表的孤儿 | 父进程被摘链，子进程的 `InheritedFromUniqueProcessId` 还指着它 |

快速判定顺序：

1. 先 `windows.info` 确认 build 与 KDBG 是否解析成功，符号错了后面全是噪声。
2. `pslist`、`psscan`、`psxview` 三个结果落盘对比，别在终端里肉眼看。
3. 差异 PID 逐个 `windows.threads -p`、`windows.handles -p`、`windows.getsids -p` 验证对象是否「活着」。
4. 只有「对象活着 + 不在链表 + 有线程/句柄/池块」三条同时成立，才写「DKOM 隐藏」。

## 核心知识点

### 三张表与两条旁路锚点

「进程断链」这四个字容易让人以为只有一条链表。实际上一份内存镜像里至少有五个地方能指向同一个 `_EPROCESS`：

- **PsActiveProcessHead**：ntoskrnl 的全局 `LIST_ENTRY`，所有 `EPROCESS.ActiveProcessLinks`（25H2 偏移 `0x1d8`）串成双向环。`PsGetNextProcess`、`NtQuerySystemInformation(SystemProcessInformation)`、任务管理器全走它。
- **SessionProcessLinks**（`0x230`）：挂在 `_PSP_SESSION_SPACE.ProcessList`，按会话分组。断链时最容易漏掉这一条。
- **PspCidTable**：`_HANDLE_TABLE*`，PID 就是句柄值 `>>2`，所以 PID 恒为 4 的倍数。`PsLookupProcessByProcessId` 走它，**不走链表**。
- **线程回指**：每个 `_KTHREAD.Process`（`0x220`）指回 `_EPROCESS`；调度器、线程池、IRP 完成例程都持有这个裸指针。
- **MmProcessLinks**（`0x540`）：挂在内存管理的工作集链表 `MmProcessList`，`MiAgeWorkingSet` 之类的路径会遍历。

所以「摘链」只切断了第一条，剩下四条照样能反查。这正是 CTF 里出题人留的矛盾点，也是取证方补洞的入口。

### 摘链原语与四个前置条件

标准摘链是 `LIST_ENTRY` 的四次写：把自身前后两个邻居互相接上，再把自身的 Flink/Blink 处理掉。

```c
// 攻击者视角：内核任意写前提下的最小原语
Fl = Entry->Flink;          // EPROCESS+0x1d8
Bl = Entry->Blink;          // EPROCESS+0x1e0
Fl->Blink = Bl;             // 写 1
Bl->Flink = Fl;             // 写 2
Entry->Flink = Entry;       // 写 3（可选，但决定残留形态）
Entry->Blink = Entry;       // 写 4（同上）
```

四个前置条件缺一不可：

1. **必须有内核任意写**：驱动、BYOVD 或有符号扩展的漏洞。Win11 上驱动签名强制 + HVCI 让「加载一个自签驱动」这条最省事的路基本堵死，实际路径是签名的易受攻击驱动，而这类加载会被 `Microsoft-Windows-CodeIntegrity` 的 3033/3077 记录下来。
2. **目标 EPROCESS 不能被释放**：摘链不改引用计数。一旦有别的路径把对象 free 掉，链表里就留悬空节点，下一次 `PsGetNextProcess` 直接蓝屏——这是「能藏住但藏不久」的根因。
3. **只改邻居，不要只改自己**：只把自身置空、不回写邻居，会让遍历在下一跳访问非法地址；这是新手脚本最常见的崩法，也是镜像里最好认的残留。
4. **必须处理线程与新对象**：目标进程只要还能创建线程，`PsCreateSystemThread` 之类路径就会拿 EPROCESS 指针把它重新挂回某些结构；同时 CidTable 项不清，PID 一直被占用，清得不干净又会触发 PID 复用矛盾。

### PspCidTable 为什么不是「第二张进程表」

`PspCidTable` 是句柄表，不是链表，结构上分三层：

- `_HANDLE_TABLE.TableCode`（`0x8`）低两位是层数标记，指向一级/二级/三级表。
- 每个 `_HANDLE_TABLE_ENTRY` 占 `0x10` 字节；Win8.1 之后对象指针不再是完整 64 位，而是 `ObjectPointerBits:44` 位域，其余位是 Lock/待决标志。
- 句柄值 `h` 到项地址的换算大致是 `TableBase + ((h >> 2) * 0x10)`，PID 就是 `h >> 2`。

这带来两个反取证上的后果：

- **清零一项不等于对象消失**。把 entry 低 4 bit 清掉，`PsLookupProcessByProcessId` 立刻查不到，但 `_OBJECT_HEADER.PointerCount` 没减，对象既不释放也无法被正常回收，池扫描照样能扫出来。
- **先解引用再清项会释放对象**，链表节点的悬空风险直线上升。所以「干净」的做法反而是留着 CidTable，只摘链表——但这又让 `psxview` 的 pspcid 列暴露它。

对取证方来说，CidTable 的价值在于它是**唯一不依赖链表**的 PID→对象映射。麻烦在于 Volatility 3 的 `windows.handles` 给的是进程自己的句柄表，不是 CidTable；要重建 CidTable 得自己按 `_HANDLE_TABLE` 三层结构解码，或者退一步用「psscan 里 PID 重复」这个副作用来间接证明项被动过。

### 池对象与对象头校验

`_EPROCESS` 是带标签的池分配，池标签 `Proc`，`_POOL_HEADER` 紧贴在对象前 `0x10` 字节：

| 偏移 | 字段 | 说明 |
|------|------|------|
| `0x0` | `Ulong1` 位域 | `PreviousSize:8 / PoolIndex:8 / BlockSize:8 / PoolType:8` |
| `0x4` | `PoolTag` | `Proc`，内存里就是 ASCII `50 72 6F 63` |
| `0x8` | `ProcessBilled` | 记账进程；与 `AllocatorBackTraceIndex`/`PoolTagHash` 共用 |

24H2 与 25H2 的池头经核对完全一致（都是 `0x10` 字节、字段布局相同），所以「24H2 池头变了」这个说法不成立；真正变的是 **EPROCESS 自身布局**：25H2 的 `sizeof(_EPROCESS)` 是 `0x840`，24H2 是另一个值，脚本里硬编码偏移一定会翻车。

对象头校验是第二个坑。`_OBJECT_HEADER.TypeIndex` 不是固定值，它与 `ObHeaderCookie` 和一个由对象地址高位参与的值异或，公式形如 `Index = TypeIndex ^ Cookie ^ (UCHAR)(Object >> 8)`，`Index` 再去 `ObTypeIndexTable` 里取 `_OBJECT_TYPE`。所以「TypeIndex 必须等于 3 才是进程」这类硬编码校验在 Win10 RS 之后基本失效，写脚本时要么读目标机的 cookie，要么干脆放弃类型校验、改用「PID 是 4 的倍数 + ImageFileName 可打印 + 链表指针落在内核空间」三重弱判据。

### 三表交叉判据矩阵

| 结构 | 摘链后是否仍可见 | 现成插件 | 典型误判 |
|------|------------------|----------|----------|
| `ActiveProcessLinks` | 否（这就是被摘的） | `windows.pslist` | 只信 pslist，直接把隐藏进程判成「不存在」 |
| `PspCidTable` | 是（除非同时清项） | `windows.psxview` 的 pspcid 列 | 把 CidTable 当链表，误以为清项就彻底干净 |
| 池块 `Proc` | 是 | `windows.psscan`、`windows.poolscanner` | 把已退出未回收的僵尸对象全当隐藏进程 |
| `ThreadListHead` | 是（若线程未退） | `windows.threads`、`windows.thrdscan` | 忘了 `threads` 只走链表，也要配 thrdscan |
| `SessionProcessLinks` | 是 | `windows.psxview` 的 session 列 | 跨会话（服务 vs 用户）时容易看漏 |
| `MmProcessLinks` | 是 | 无现成插件 | 需要自己按 `0x540` 遍历，且该链表节点位置随版本变 |
| `InheritedFromUniqueProcessId` | 是（子进程侧） | `windows.pstree` | 孤儿进程可能只是父进程正常退出 |

### 检测侧补洞：缺口如何被时间线抓住

镜像内的矛盾点是「空间维度」的证据，事件日志是「时间维度」的证据，两者拼起来才闭环：

- **创建/终止不配对**：Sysmon EID 1 有记录、EID 5 没有，且镜像里找不到该进程的 `ActiveProcessLinks`，说明进程对象被人工处理过而不是正常退出。Security 4688/4689 同理（4688 默认不含命令行，需开审核策略）。
- **时间早于审计**：`_EPROCESS.CreateTime`（`0x1f8`，FILETIME）换算后早于 4688 的记录时间，说明创建事件被丢过或日志被清过（1102/104）。
- **驱动加载痕迹**：能改内核链表的代码必然以驱动形态进来过，查 Sysmon EID 6 与服务安装 7045/4697；没有这些记录而链表确实被改，本身就是「日志被清理」的强证据。
- **句柄与线程仍在**：`windows.handles` 里出现指向该 EPROCESS 的进程句柄、`windows.threads` 里线程的 `Process` 回指它，说明对象活着——活着的对象不在链表里，只能是人为摘除。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
|-------------|------|-------------|
| Windows 10 1809–22H2 | EPROCESS 偏移随 build 漂移，`pslist`/`psscan` 差异仍是主判据 | CTF 镜像主流之一，方法完全可用 |
| Windows 11 24H2（26100） | `sizeof(_EPROCESS)` 与 25H2 不同，`0x1d8` 一类偏移需按 24H2 符号重取 | GA 2024-10-01；Home/Pro 已停止更新，Enterprise 支持到 2027-10-12 |
| Windows 11 25H2（26200） | 本文偏移基准：`ActiveProcessLinks 0x1d8`、`ThreadListHead 0x370`、`VadRoot 0x558`、`sizeof 0x840` | GA 2025-09-30，2026 年主流，方法可用 |
| Windows 11 26H1（28000） | 仅随新设备出货、不支持就地升级，符号覆盖滞后 | GA 2026-02-10；Volatility 2.28.2 是否带 28000 符号未验证，先跑 `windows.info` |
| Windows 11 26H2（26300） | 新分支，EPROCESS 可能再次扩容 | GA 2026-09-29；偏移未验证，禁止套用 25H2 数字 |
| HVCI + 驱动签名强制 | 「自签驱动改链表」路径基本失效，需要签名的易受攻击驱动 | 默认开启的比例持续上升，前置条件成本变高 |
| PatchGuard | 不监控 `ActiveProcessLinks` 本身，摘链不触发 | 所以 DKOM 仍「可用」，但必须在别处留矛盾 |
| Volatility 3 2.28.2 | 缺符号会联网下载或本地生成并缓存；`windows.zip` 来自 volatility3-test-data | 2026-09-17 发布，Python ≥3.8 |

一句话结论：**摘链这个动作在 2026 年依然能做，但它从来不是「让进程消失」，只是「让默认枚举路径看不见」**。检测面没有被削弱，反而因为 CidTable、池扫描、线程回指三条旁路同时可用而更容易被交叉命中。

## 攻击链与解题流程

以下流程站在**复盘方**：把攻击者做过的每一步还原成可验证的动作。CTF 里题目通常只给一个内存镜像，要求指出被隐藏的进程与手法。

### Step 1 建立符号与基线

**目的**：确认 build、KDBG、符号三者匹配，拿到可信的进程基线。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.info
python vol.py -f win11_25h2.raw windows.pslist > pslist.txt
python vol.py -f win11_25h2.raw windows.psscan > psscan.txt
wc -l pslist.txt psscan.txt
```

**失败分支**：`windows.info` 报找不到 KDBG，说明镜像不是完整物理内存（可能是 hiberfil、pagefile 或做了裁剪），转 `forensics-windows-hiberfil` 的处理流程；如果 info 正常但所有插件输出为空，是符号包版本对不上，用 `--symbols` 指到本地 `windows.zip` 解包目录。

### Step 2 三视图并行

**目的**：用三条独立路径枚举进程，让差异自己浮出来。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.psxview > psxview.txt
python vol.py -f win11_25h2.raw windows.pstree   > pstree.txt
python vol.py -f win11_25h2.raw windows.poolscanner --tag Proc > procpool.txt
```

**失败分支**：`psxview` 依赖多个子视图，某个子视图失败会整行报 `False`，先看它的 `-v` 输出确认是「真的不在」还是「插件没跑成」；`poolscanner` 在 24H2 上无输出通常是池头表版本不匹配，换 `windows.psscan` 并接受它内部的同类扫描。

### Step 3 差异定位到对象

**目的**：把「数量差」收敛成「具体哪个 PID、哪个物理地址」。

**命令**：

```bash
# 两个文本结果按 PID 排序后取差集（列位以实际输出为准）
awk '{print $1}' pslist.txt | sort -n > a.txt
awk '{print $1}' psscan.txt | sort -n > b.txt
comm -13 a.txt b.txt
```

**失败分支**：差集里全是 0/4 这类系统进程，说明差的是解析噪声而不是隐藏进程，回去核对两个插件是否用了同一套符号；差集为空但仍怀疑有断链，转 Step 4 直接扫池，不要死磕文本 diff。

### Step 4 用旁路结构补齐

**目的**：绕开链表，从池块、线程回指、句柄三个方向证明对象存在。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.poolscanner --tag Proc --physaddr 0x1a2b0000
python vol.py -f win11_25h2.raw windows.threads | grep -i "<可疑镜像名>"
python vol.py -f win11_25h2.raw windows.handles -p <pid>
python vol.py -f win11_25h2.raw windows.getsids -p <pid>
```

**失败分支**：`threads` 也是走链表的，如果线程一起被摘了就看不到——这时用 `windows.thrdscan`（池扫描）补；`handles` 需要能定位到 `ObjectTable`，EPROCESS 被改坏时会报错，改用自写脚本按 `0x300` 读表指针。

### Step 5 把矛盾点写成结论

**目的**：输出「手法 + 证据 + 时间线」三段式，而不是只报一个 PID。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.strings --string-file strings.txt
grep -i "Sysmon" strings.txt | head
# 事件日志侧（若题目另给 .evtx）
python vol.py -f win11_25h2.raw windows.evtx --evtx Security.evtx 2>/dev/null || true
```

**失败分支**：题目只给内存镜像、不给 evtx，时间线就只能靠 `CreateTime` 与文件系统时间（`windows.mftscan`）互证；两者都缺时，明确写「时间维度证据不足」，不要编造事件 ID。

## 常见变体与绕过

1. **只改自身不自环**：`Flink`/`Blink` 仍指向原邻居，但邻居已不指向它。遍历到邻居时下一步跳到已摘对象，`pslist` 可能直接崩或漏一整段——镜像里表现为「进程表从某 PID 之后全空」。
2. **自环式摘链**：`Flink = Blink = 自身`，这是最「干净」的形态，`pslist` 完全看不见，但 `psxview` 的 psscan 列和线程回指照样命中。
3. **双摘**：同时处理 `ActiveProcessLinks` 与 `SessionProcessLinks`，跨会话对比失效；代价是要多写两次邻居回写，崩的概率翻倍。
4. **保留 CidTable、只摘链表**：PID 仍被占用，`PsLookupProcessByProcessId` 能查到对象但枚举看不到——这是最容易被 `psxview` 抓的形态。
5. **摘链 + 清 CidTable 项**：PID 立刻可被复用，出现「两个 EPROCESS 同 PID」；同时也让对象泄漏，池扫描里长期存在。
6. **改 UniqueProcessId 伪装成系统进程**：把 PID 改成 4 或某个 svchost 的 PID，`pslist` 里看起来正常。破绽是 `ImageFileName`、`InheritedFromUniqueProcessId` 与 CidTable 三者对不上。
7. **卸掉监控回调再动手**：先摘 `PsSetCreateProcessNotifyRoutine` 注册的回调，让后续创建不留痕。检测面转向 `windows.callbacks` 与回调数组的完整性。
8. **偏移漂移导致脚本半失效**：拿 25H2 的 `0x1d8` 去改 24H2 镜像，写到了别的字段——常见后果是进程还在但 `CreateTime` 或 `VadRoot` 被破坏，表现为「枚举正常但一 dump 就崩」。
9. **摘链后立刻退出驱动**：驱动卸载会带走自己的池块，但 `PsActiveProcessHead` 的邻居指针已经被改，镜像里留下的是「链表断裂 + 无驱动痕迹」的组合，反而更好认。

## 工具与脚本模板

| 工具 / 插件 | 用途 | 备注 |
|-------------|------|------|
| `windows.pslist` | 走 `ActiveProcessLinks` 枚举 | 被摘链的进程在这里必然缺席 |
| `windows.psscan` | 池扫描按 `Proc` 标签找对象 | 会带出僵尸对象，需二次过滤 |
| `windows.psxview` | 多视图交叉 | 核心判据来源，注意子视图失败会误报 False |
| `windows.pstree` | 父子关系 | 找孤儿进程、父进程被摘的情形 |
| `windows.poolscanner` | 任意池标签扫描 | `--tag Proc`，可加 `--physaddr` 定位 |
| `windows.threads` | 走 `ThreadListHead` 枚举线程 | 线程的 `Process` 回指是旁路证据 |
| `windows.thrdscan` | 池扫描线程对象 | 线程也被摘时用它补 |
| `windows.handles` | 进程句柄表 | 反查谁还引用着这个 EPROCESS |
| `windows.getsids` | 进程令牌 SID | 判断伪装成系统进程的破绽 |
| `windows.memmap` | 按页表 dump 进程地址空间 | 与 VAD 交叉时用 |
| `windows.dumpfiles` | 抓缓存文件对象 | 补文件落地证据 |
| `windows.strings` | 全镜像字符串 | 找驱动名、服务名、路径 |
| WinDbg `!process 0 0` | 内核调试器枚举 | 与 Volatility 结果互证 |
| MemProcFS | 挂载式浏览内存 | 交互式翻页表与 VAD |

下面脚本只读、无第三方依赖，按池标签 `Proc` 扫候选 EPROCESS，用弱判据过滤后打印。偏移按 25H2 写死，换 build 必须改常量。

```python
#!/usr/bin/env python3
# 只读脚本：在原始物理内存镜像中按池标签 Proc 找 EPROCESS 候选
# 用法: python scan_proc_tag.py <image> [起始偏移(hex)]
# 判据刻意做弱：PID 是 4 的倍数 + 映像名可打印 + 链表指针在内核空间
import sys, struct, datetime

POOL_TAG_OFF = 0x0C          # 池标签在池头+0x4，池头在对象前 0x10
TAG = b"Proc"                # 池标签在内存里就是 ASCII
CHUNK = 1 << 24
TAIL = 0x1000                # 跨块保留，避免标签被切断
EPOCH = 11644473600          # FILETIME 到 Unix 的秒差

def u64(b, o):
    return struct.unpack_from("<Q", b, o)[0]

def check(buf, o):
    """在 buf 的对象起点 o 处做四项检查，返回 (pid, name, ctime) 或 None"""
    pid = u64(buf, o + 0x1d0)                       # UniqueProcessId
    if pid == 0 or pid % 4 or pid > 0x200000:
        return None
    fl = u64(buf, o + 0x1d8)                        # ActiveProcessLinks.Flink
    bl = u64(buf, o + 0x1e0)
    # 内核地址高半区、8 字节对齐；自环也视为合法残留形态
    for p in (fl, bl):
        if p and (p < 0xFFFF800000000000 or p & 7):
            return None
    raw = buf[o + 0x338:o + 0x338 + 15]             # ImageFileName
    name = raw.split(b"\x00", 1)[0]
    if not name or any(c < 0x20 or c > 0x7E for c in name):
        return None
    ft = u64(buf, o + 0x1f8)                        # CreateTime
    try:
        ctime = datetime.datetime.utcfromtimestamp(ft / 10**7 - EPOCH)
        if not (2000 <= ctime.year <= 2035):
            return None
    except (ValueError, OSError, OverflowError):
        return None
    return pid, name.decode("ascii", "replace"), ctime

def main():
    path = sys.argv[1]
    start = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0
    base, tail, seen = 0, b"", set()
    with open(path, "rb") as f:                     # 只读打开，绝不写回
        f.seek(start)
        while True:
            chunk = f.read(CHUNK)
            if not chunk:
                break
            buf = tail + chunk
            i = 0
            while True:
                i = buf.find(TAG, i)
                if i < 0:
                    break
                i += 1
                o = i - POOL_TAG_OFF - 1
                if o < 0 or o + 0x360 > len(buf):
                    continue
                r = check(buf, o)
                if r and (r[0], o) not in seen:
                    seen.add((r[0], o))
                    print("pid=%-6d name=%-15s create=%s off=0x%x"
                          % (r[0], r[1], r[2].isoformat(), base + o))
            base += len(chunk)
            tail = buf[-TAIL:]

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|--------|------|----------|
| 只跑 `pslist` 就下「无异常」结论 | 报告里没有任何隐藏进程 | 必须配 `psscan` + `psxview`，三者数量先对齐 |
| 把 psscan 全部结果当隐藏进程 | 多出几十个已退出对象 | 用 `CreateTime` 与线程/句柄存活状态过滤，只留「对象活着」的 |
| 24H2 镜像套 25H2 偏移 | 脚本不报错但结果全乱 | `windows.info` 的 build 与符号目录必须一致；先 `dt nt!_EPROCESS` 核 `0x1d8` |
| 把 PID 4 当异常 | 报「PID 复用」误判 | 4 是 System 进程，属于正常系统进程，排除后看真正的重复 |
| `psxview` 某列全 False | 误判为大规模断链 | 看插件 stderr，多半是子视图缺符号或缺 KDBG |
| CidTable 解码按 64 位整指针 | 拿到的对象地址全是垃圾 | Win8.1+ 用 `ObjectPointerBits:44`，还要 `ExHandleToPointer` 的 `>>2` 换算 |
| 时间线时区混用 | 事件时间与 `CreateTime` 差 8 小时 | FILETIME 统一转 UTC 再比较，不要直接读本地时间 |
| 摘链对象已被释放 | 遍历时越界读到垃圾 | 检查 Flink/Blink 是否落在已释放池块（`PoolType` 空闲标记） |

## 进阶方向

- **重建 PspCidTable 遍历器**：按 `_HANDLE_TABLE` 三层表逐项解码 `ObjectPointerBits`，与 psscan 结果做集合运算，比对「CidTable 有、链表无」的差集（未验证：24H2 之后 `TableCode` 的低位语义是否仍为层数标记，需在目标镜像上用 `dt` 复核）。
- **`MmProcessLinks` 旁路**：`0x540` 这条链表不在任何现成插件覆盖范围内，写一个遍历器可以补上第六个视图；难点是该节点位置随版本漂移，必须动态取符号。
- **HVCI 下的可写面**：研究在 HVCI 开启时哪些内核结构仍可被数据写（而非代码补丁）修改，决定 DKOM 的成本上限。
- **与 ETW-TI 的对抗**：`Microsoft-Windows-Threat-Intelligence` 提供的内核态进程事件是否覆盖「对象存在但未枚举」的情形，目前公开资料不足（未验证）。
- **池块时间戳推断**：`_POOL_HEADER` 不含时间，但相邻对象的 `CreateTime` 与池块地址连续性可用于估计摘链发生的大致时间窗。

## 参考来源

- [Vergilius Project — _EPROCESS (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS) （访问于 2026-12-14）
- [Vergilius Project — _POOL_HEADER (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_POOL_HEADER) （访问于 2026-12-14）
- [Vergilius Project — _POOL_HEADER (Windows 11 24H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/24h2/_POOL_HEADER) （访问于 2026-12-14）
- [Vergilius Project — _ETHREAD (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_ETHREAD) （访问于 2026-12-14）
- [Volatility 3 — windows.poolscanner 插件文档](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.poolscanner.html) （访问于 2026-12-14）
- [Volatility 3 — 插件索引（含 pslist / psscan / psxview / threads）](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.html) （访问于 2026-12-14）
- [PyPI — volatility3 版本历史](https://pypi.org/project/volatility3/) （访问于 2026-12-14）
- [Microsoft Learn — Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) （访问于 2026-12-14）
