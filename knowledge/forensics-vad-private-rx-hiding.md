---
title: CTF Forensics - VAD 树摘除与私有 RX 隐藏
categories: ["forensics"]
topics:
  - VAD 树
  - _MMVAD_SHORT
  - VadRoot
  - 私有可执行内存
  - 页表漫游
  - PFN 数据库
signals:
  - vadinfo 枚举的区间数少于 memmap 里已映射的页数
  - PTE 存在但 VadRoot 树中找不到覆盖该 Vpn 的节点
  - EPROCESS 偏移 0x568 的 VadCount 与遍历节点数不一致
  - CommitCharge 非零而私有 VAD 的 CommitCharge 之和为零
  - _MMVAD_SHORT.VadNode 的 ParentValue 低位颜色位异常
  - malfind 无输出但 memmap 中存在可执行私有页
  - 线程 Win32StartAddress 落在任何 VAD 都不覆盖的区间
  - VadHint 指向的节点不在树上
load_when: 遇到内存镜像里存在可执行私有页但 vadinfo 查不到对应区间、vadinfo 与 memmap 结果对不上，或需要判断 VAD 节点是被摘除还是仅改了保护标志时加载。
---

# CTF Forensics - VAD 树摘除与私有 RX 隐藏

> **适用版本**：Windows 10 1607–22H2、Windows 11 21H2–26H2；偏移以 Windows 11 25H2（26200，Germanium R2）为基准，`windows.info` 的 build 不同必须换符号重取。
> **最后更新**：2026-12-14
> **覆盖**：`EPROCESS.VadRoot` 红黑树的形态与摘节点前置条件、页表与 VAD 的双向不一致、PFN 数据库反查、private RX 在各扫描器里的可见性差异、检测侧的会计恒等式补洞。
> **参考**：Vergilius Project 25H2 `_MMVAD_SHORT`/`_EPROCESS`、Volatility 3 2.28.2 插件索引、Microsoft Windows 11 release information。
> **边界**：本文只写用户态 VAD 树的摘除与可执行私有页隐藏；镜像获取、换页文件与休眠文件里的残影见 `forensics-windows-memory` 与 `forensics-windows-hiberfil`，Volatility 3 的符号与插件参数见 `misc-volatility3`。进程级断链见 `forensics-dkom-process-unlink`。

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

VAD 树被动手脚后，**默认插件会集体失明**，所以判据必须来自「不依赖 VAD 的第二个视角」。先做下表 1、2、5、7 这四条，任意两条命中就值得深挖。

| # | 判据 | 取法 | 说明 |
|---|------|------|------|
| 1 | 区间数对不上 | `windows.vadinfo` vs `windows.memmap` | VAD 少、页多，是第一嫌疑 |
| 2 | 页有 VAD 无 | PTE present 的 VA 不被任何 `[StartingVpn, EndingVpn]` 覆盖 | 摘节点的直接指纹 |
| 3 | VAD 有页无 | 反向差集 | 多数是正常换页，不能单独定罪 |
| 4 | 计数矛盾 | `VadCount`(`0x568`) / `VadPhysicalPages`(`0x570`) vs 实际遍历值 | 摘树不会自动改计数 |
| 5 | 提交量矛盾 | `CommitCharge`(`0x3d8`) 远大于私有 VAD 提交量之和 | 隐藏的私有区间仍在记账 |
| 6 | 节点自洽性 | `VadNode.ParentValue` 低位颜色位、左右子树 Vpn 序 | 手改树常破坏红黑性质 |
| 7 | 线程起点悬空 | `_ETHREAD.Win32StartAddress`(`0x560`) 无 VAD 覆盖 | 不依赖 VAD 的旁路证据 |
| 8 | 扫描器不一致 | `malfind` 空、`yarascan` 命中 | malfind 只看 VAD，yarascan 看物理内存 |
| 9 | VadHint 悬空 | `VadHint`(`0x560`) 指向的节点不在树上 | 摘节点忘了清缓存的典型残留 |
| 10 | 保护位与 PTE 不符 | VAD 说 RW，PTE 的 NX/可写位说可执行 | 「改标志伪装」而非「摘树」的判据 |

操作顺序：

1. `windows.info` 确认 build，`windows.vadinfo --pid <pid>` 与 `windows.memmap --pid <pid>` 各跑一遍。
2. 从 `vadinfo` 抽区间、从 `memmap` 抽已映射页，落成两份文本再求差集（见工具节的脚本）。
3. 差异区间用 `windows.dumpfiles`、`windows.strings` 做内容定性：是 shellcode、JIT 代码，还是普通堆。
4. 用 `windows.threads` 看有没有线程从这个区间起步，这一步能把「残留页」升级成「正在执行的隐藏代码」。

## 核心知识点

### VadRoot 的形态：8 字节指针 + 红黑节点

Win10 之后 `_EPROCESS.VadRoot`（25H2 偏移 `0x558`）只占 **8 字节**，是一个指向根 `_MMVAD_SHORT` 的指针——这一点从紧邻字段的间距就能反推：`VadHint` 在 `0x560`，两者相差正好 8。旧资料按 `_RTL_AVL_TREE` 的 0x18 字节结构去读，会直接把 `VadHint` 当成树的一部分。

节点的前 `0x18` 字节是 `_RTL_BALANCED_NODE`：

| 偏移 | 字段 | 说明 |
|------|------|------|
| `0x0` | `Left` | 左子树，按 `StartingVpn` 排序 |
| `0x8` | `Right` | 右子树 |
| `0x10` | `ParentValue` | 父指针，**低位不是地址的一部分**，用来存颜色位 |
| `0x18` | `StartingVpn` | 起始页号（`VA >> 12`，低 32 位） |
| `0x1c` | `EndingVpn` | 结束页号（闭区间） |
| `0x20` | `StartingVpnHigh` | 高 32 位，超过 4GB 的区间才非零 |
| `0x21` | `EndingVpnHigh` | 同上 |
| `0x24` | `ReferenceCount` | 节点引用计数，摘树后不清会泄漏 |
| `0x28` | `PushLock` | 保护树结构的锁 |
| `0x30` | `u.LongFlags` | 含 `PrivateMemory`、`Protection` 等位域 |
| `0x34` | `CommitCharge` | 该区间的提交页数 |
| `0x38` | `u5.EventList` | 与删除/引用相关的链表 |

`_MMVAD_SHORT` 的 `sizeof` 是 `0x40`；带 `Subsection`、`FirstPrototypePte` 的完整 `_MMVAD` 更大，字段随版本变化，写脚本时不要按固定偏移读后半段。

关键认知：**类型名叫 `_RTL_AVL_TREE`，实现早就不是 AVL 了**。Win8 起改用带父指针和颜色位的 `_RTL_BALANCED_NODE`，Win10 之后按红黑规则平衡。所以「AVL 平衡因子」那套推断在 2026 年的镜像上不成立；`ParentValue` 的低位是颜色，任何直接把它当指针解引用的脚本都会在奇地址上崩。具体插入路径走 `RtlRbInsertNodeEx` 还是兼容封装，不同 build 需要以符号为准（未逐 build 核验）。

### 摘掉一个 VAD 节点要动多少东西

攻击者视角，摘一个私有可执行区间的节点，最少要处理五件事，缺一件就留一处矛盾：

1. **在树里做一次合法的红黑删除**。只把父节点的 `Left`/`Right` 置空会破坏黑高，此后任何一次 `VirtualAlloc`、线程栈创建、映像加载都会触发再平衡，运气差当场蓝屏。这是「藏得住但活不久」的主因。
2. **处理 `ReferenceCount`**（`0x24`）。节点被工作集、原型 PTE 或延迟删除路径引用时不能直接释放。
3. **不要释放池块**。节点是池分配，释放了会留下可被复用的空洞；不释放则池扫描能找到「结构完好但不在树上」的节点——两种都留证据，但后者更常见。
4. **会计字段不会自动更新**：`VadCount`、`VadPhysicalPages`、`CommitCharge`、`NumberOfPrivatePages`(`0x288`)、`VirtualSize`(`0x228`) 全是独立计数。摘树之后这些数只增不减，形成一组只要交叉就露馅的恒等式。
5. **页表和 PTE 原封不动**。这是摘树方案的根本缺陷：内存还在、页还在、代码还能跑，只是没有任何数据结构承认它属于这个进程。

四个前置条件：

- 有内核写，且能按 Vpn 定位到目标节点（`StartingVpn = VA >> 12`，4KB 粒度）。
- 目标区间的页必须已驻留（否则摘完树再也无法通过 VAD 路径取回，代码自己就崩）。
- 摘除期间进程不能调用会遍历 VAD 的 API（`VirtualFree`、`NtProtectVirtualMemory`、`FlushInstructionCache` 的部分路径），否则返回 `STATUS_INVALID_PARAMETER` 或直接异常。
- 摘除后不能再让工作集管理器修剪该区间，否则页被换出后 PTE 只剩 pagefile 索引，证据从内存转移到换页文件。

### 页表与 VAD 为什么必然不一致

`windows.memmap` 走的是 `_KPROCESS.DirectoryTableBase`（`0x28`，25H2 以符号为准），逐级遍历 PML4→PDPT→PD→PT，**只受 PTE 的 present 位影响，与 VAD 没有任何关系**。这决定了两个方向的差集含义完全不同：

- **PTE 有、VAD 无**：不正常。一个正常的 Windows 进程不可能有「没有 VAD 背书」的私有页，唯一解释是树被动过。
- **VAD 有、PTE 无**：正常。页被换到 pagefile，`_MMPTE` 里是 `PageFileLow/PageFileHigh`，present 位为 0。
- **原型 PTE**：映射文件/映像的区间，PTE 指向 `_MMPTE_SUBSECTION`，再由 `SubsectionAddress` 指向 `_SUBSECTION`。摘 VAD 不影响这些 PTE，但会让 `MiUnmapViewOfSection` 找不到节点。

页表侧还有一个隐蔽的坑：**大页**。2MB 大页用一个 PD 项覆盖 512 个 4KB 页，按 4KB 逐页计数会把「1 个 PTE」算成「512 个页」，差集里凭空多出一大片。判断方法是看 PDE 的 PS 位（bit 7），命中就按 2MB 粒度展开。

### PFN 数据库与句柄反查

`_MMPFN` 是物理页的账本，每个物理页一项。对 active 页，`u4.PteFrame` 记录「哪个页表页映射了它」，`u3.e2.ReferenceCount` 是引用数。它给出的能力是**反向索引**：从物理页出发找回所有指向它的 PTE，即使 VAD 树上没有任何节点承认这段内存。

这条路径的价值在于绕开 VAD：

- 先在物理内存里用 `windows.strings` 或 `yarascan` 命中可疑字节，拿到物理地址。
- 再按 PFN 反查哪些 PTE 映射了它，得到虚拟地址与所属进程（通过 `DirectoryTableBase` 反查 `_EPROCESS`）。
- 最后才回头看这个 VA 有没有 VAD 覆盖——没有就是隐藏区间。

注意 `_MMPFN` 的布局在 Win10 1803 之后调整过（字段合并、位域重排），**不同 build 偏移不同**，脚本里写死偏移是最常见的翻车点。另外 `PteFrame` 对原型 PTE 的含义与私有页不同，混用会得到错误归属。

### private RX 在扫描器眼里的三种形态

同一段可执行私有内存，在不同工具下命运完全不同：

| 形态 | `malfind` | `vadyarascan` | `yarascan`（物理） | `memmap` |
|------|-----------|---------------|--------------------|----------|
| 正常 `VirtualAlloc` 的 RWX | 命中 | 命中 | 命中 | 命中 |
| 摘了 VAD 节点 | **不命中** | **不命中** | 命中 | 命中 |
| 只改保护位伪装成 RW/RX 映射 | 可能不命中 | 命中（按区间扫） | 命中 | 命中 |

`malfind` 的判据是「VAD 保护位含执行 + 私有内存标志 + 非常规保护组合」，**完全依赖 VAD 树**。所以「malfind 干净」从来不等于「没有注入」，它只能证明「VAD 树里没有可疑节点」。

反过来，`yarascan` 扫的是物理层，不看任何进程结构，代价是输出只有物理地址、需要二次归因。CTF 里最省事的组合是：`yarascan` 定位字节 → 按 PTE 归因到进程 → 用 `vadinfo` 验证该区间是否存在，不存在即定案。

私有 RX 的常见合法来源也要排除：.NET/Java 的 JIT 代码堆、浏览器 JS 引擎、加密壳的自解压段、部分反作弊模块。判据是「区间是否有模块映像或已知 JIT 分配器背书」，而不是「是否可执行」。

### 检测侧补洞：三条会计恒等式

摘树的人可以改树、改计数，但很难同时把三组独立记账改得自洽：

1. **节点计数**：遍历 `VadRoot` 得到的节点数应当等于 `VadCount`(`0x568`)。摘一个节点不改计数，差 1 就是信号；但要注意 `VadCount` 在某些 build 上语义是「含已删除待回收节点的计数」，差 1~2 属于噪声范围。
2. **提交量**：`EPROCESS.CommitCharge`(`0x3d8`) 是本进程所有提交页的总账，私有 VAD 的 `CommitCharge` 之和应当与它同量级。隐藏一个 64KB 的私有区间，总账不减，差额正好 16 页——这个差值比节点计数更难伪造。
3. **物理页**：`VadPhysicalPages`(`0x570`) 与「VAD 覆盖区间内 present 页数」应当接近。摘树后前者不变、后者变小，方向明确。

再加两条不看 VAD 的旁证：

- `_MMSUPPORT_FULL`（`_EPROCESS+0x400`）里的工作集大小是独立统计，页还在工作集里但 VAD 没了，工作集与 VAD 覆盖量对不上。
- `_ETHREAD.Win32StartAddress`(`0x560`) 在线程池 worker、`CreateThread` 创建的线程上都有值；若它落在无 VAD 区间，说明有一段可执行内存不被任何结构承认，而线程正在里面跑。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
|-------------|------|-------------|
| Windows 7 / 2008 R2 | `VadRoot` 是真正的 `_RTL_AVL_TABLE`，节点带平衡因子，旧脚本按 AVL 写 | 老 CTF 镜像偶见，方法要换一套 |
| Windows 8 / 8.1 | 改用 `_RTL_BALANCED_NODE`，父指针进节点 | 过渡版本，插件覆盖一般 |
| Windows 10 1607–22H2 | `VadRoot` 收敛为 8 字节指针；节点颜色位在 `ParentValue` 低位 | CTF 主力镜像，`vadinfo`/`malfind` 均可用 |
| Windows 11 24H2（26100） | `sizeof(_EPROCESS)` 与 25H2 不同，`0x558` 一类偏移需按 24H2 符号取 | GA 2024-10-01；Home/Pro 已停止更新，Enterprise 到 2027-10-12 |
| Windows 11 25H2（26200） | 本文基准：`VadRoot 0x558`、`VadHint 0x560`、`VadCount 0x568`、`VadPhysicalPages 0x570` | GA 2025-09-30，2026 主流，方法可用 |
| Windows 11 26H2（26300） | 新分支，结构可能再变 | GA 2026-09-29；偏移未验证，禁止套用 25H2 数字 |
| HVCI / VBS | 保护内核代码页与页表，不阻止对 VAD 的数据写 | 不改变本手法可行性，只抬高驱动进入门槛 |
| 5 级分页 | `StartingVpnHigh`/`EndingVpnHigh` 参与寻址 | 大内存镜像上必须处理，否则高地址区间错位 |
| Volatility 3 2.28.2 | `vadinfo`/`vadwalk`/`malfind`/`memmap` 全部基于 VAD 或页表 | 2026-09-17 发布；`memmap` 是与 VAD 解耦的关键插件 |

结论：**摘 VAD 节点这个动作在 2026 年依然有效，而且比进程断链更隐蔽——因为默认的三个扫描器都绑在 VAD 上**。但页表、PFN、工作集、线程起点四组数据都不看 VAD，任何一组交叉都能把它拉出来。

## 攻击链与解题流程

以下流程是复盘视角：从镜像证明「有一段可执行内存不被 VAD 承认」。

### Step 1 锁定进程与 VAD 基线

**目的**：拿到可信的 VAD 区间清单与节点计数。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.info
python vol.py -f win11_25h2.raw windows.vadinfo --pid 4321 > vad_4321.txt
python vol.py -f win11_25h2.raw windows.vadwalk --pid 4321 > vadwalk_4321.txt
grep -c "VAD node" vad_4321.txt
```

**失败分支**：`vadwalk` 报树遍历异常（同一节点被访问两次、或左右子树 Vpn 逆序），说明树已经被改坏——这本身就是证据，改用 `vadinfo` 的单节点枚举并记录异常位置；`vadinfo` 完全无输出时先确认 PID 是否存在（转 `forensics-dkom-process-unlink`）。

### Step 2 页表侧独立枚举

**目的**：不经过 VAD，直接按 CR3 走页表拿到已映射页集合。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.memmap --pid 4321 --dump > memmap_4321.txt
python vol.py -f win11_25h2.raw windows.memmap --pid 4321 --address 0x7ff6a0000000
```

**失败分支**：`memmap` 报无法定位 `DirectoryTableBase`，通常是 EPROCESS 被改坏或进程已退出（CR3 已释放）；此时改用 `--physical` 从物理层扫，或从 hiberfil 里取残影（见 `forensics-windows-hiberfil`）。

### Step 3 求差集并定位隐藏区间

**目的**：把「页有 VAD 无」的区间收敛成具体地址段。

**命令**：

```bash
# 两份文本每行 "start end"（十六进制），交给工具节脚本
python vad_gap.py vads.txt pages.txt | head -40
```

**失败分支**：差集覆盖了整片栈或堆，说明 `memmap` 的输出里混入了非 present 页或大页未展开，先按 PDE 的 PS 位过滤再重跑；差集为空但 `malfind` 有命中，说明问题在保护位伪装而不是摘树，转 Step 5 的第二条路径。

### Step 4 内容定性与线程关联

**目的**：确认隐藏区间里是可执行代码，并且确实在被执行。

**命令**：

```bash
python vol.py -f win11_25h2.raw windows.dumpfiles --pid 4321 --virtaddr 0x7ff6a0000000
python vol.py -f win11_25h2.raw windows.threads | grep -i "0x7ff6a0"
python vol.py -f win11_25h2.raw windows.vadyarascan --pid 4321 --yara-rules rule.yar
```

**失败分支**：`threads` 走的是 `ThreadListHead` 链表，线程若同时被摘链就看不到——换 `windows.thrdscan` 池扫描；`vadyarascan` 只扫 VAD 覆盖区间，对隐藏区间必然无输出，这一条「无输出」本身要写进结论而不是当成否证。

### Step 5 判定手法并写成结论

**目的**：区分「摘节点」「改保护位」「正常 JIT」三种情况，给出可复核的证据链。

**命令**：

```bash
# 看保护位与 PTE 是否一致：VAD 说 RW 但 PTE 可执行 = 改标志伪装
python vol.py -f win11_25h2.raw windows.vadinfo --pid 4321 --dump | grep -A3 "Protect"
# 看 VadHint 是否悬空
python vol.py -f win11_25h2.raw windows.vadinfo --pid 4321 | grep -i "hint"
```

**失败分支**：`VadHint` 与树都正常、只有页表差集异常，说明页表项是伪造的（例如手工构造 PTE 指向他人物理页），此时要靠 PFN 反查确认物理页归属；两者都无法解释时，明确写「证据不足，疑似采集时进程已退出」。

## 常见变体与绕过

1. **只摘树、不动 PTE**：最直接也最好认，页表差集与线程起点双命中。
2. **摘树 + 清 PTE present 位**：页被「假装换出」，但物理页仍在池里，`CommitCharge` 不减；内容可能还在 pagefile 或 hiberfil 里。
3. **改保护位代替摘树**：把 `PAGE_EXECUTE_READWRITE` 改成 `PAGE_READWRITE`，`malfind` 的 RWX 判据失效，但 PTE 的 NX 位没改，两者对不上。
4. **伪造成映像 VAD**：给节点挂一个 `_CONTROL_AREA`/`_SUBSECTION`，让区间看起来像映射文件。破绽是 `_CONTROL_AREA.FilePointer` 指向的文件在 `filescan` 里不存在，或 `SizeOfImage` 与节表不符。
5. **Vpn 范围重叠覆盖**：复制一个合法节点、把 `StartingVpn/EndingVpn` 改成目标范围，原节点留在树上。遍历时出现两个区间重叠是硬错误，`vadwalk` 直接报异常。
6. **摘节点但留 `VadHint`**：后续查找命中悬空缓存，轻则返回错误区间，重则崩；镜像里表现为 `VadHint` 非空且不在树上。
7. **整棵树替换**：新建一棵「干净」的树，旧节点全部留在池里。`VadCount` 与遍历数对不上，池扫描能找到孤立节点。
8. **正常卸载后覆写**：先用 `NtUnmapViewOfSection` 合法释放，再往同地址写新内容，树与页表都「正常」，只能靠 hiberfil/pagefile 残影与时间线，转 `forensics-windows-hiberfil`。
9. **2MB 大页区间**：一个 PDE 覆盖 512 页，按 4KB 计数会多算，攻击者也可能利用这一点让差集看起来「本来就有很多页」。
10. **只摘 RWX 不摘 RX**：保留一个 `PAGE_EXECUTE_READ` 的小区间承载 shellcode，`malfind` 默认更关注 RWX，RX 私有区容易被放过。

## 工具与脚本模板

| 工具 / 插件 | 用途 | 备注 |
|-------------|------|------|
| `windows.vadinfo` | 枚举 VAD 节点、保护位、提交量 | 与 VAD 强绑定，树被摘就少 |
| `windows.vadwalk` | 按树结构遍历并打印层级 | 能直接暴露红黑性质被破坏 |
| `windows.vadyarascan` | 在 VAD 区间内跑 YARA | 只覆盖树上区间 |
| `windows.vadregexscan` | 在 VAD 区间内跑正则 | 同上 |
| `windows.malfind` | 找可疑的可执行私有区 | 判据依赖 VAD，摘树即失明 |
| `windows.memmap` | 按 CR3 走页表 dump | 与 VAD 完全解耦，核心补洞工具 |
| `windows.poolscanner` | 池扫描找孤立 VAD 节点 | 池标签随版本变化（未验证具体值） |
| `windows.threads` | 走 `ThreadListHead` 枚举线程 | 看 `Win32StartAddress` 是否悬空 |
| `windows.thrdscan` | 池扫描线程对象 | 线程被摘链时补位 |
| `windows.handles` | 句柄表反查 | 找谁还引用该进程/区间 |
| `windows.strings` | 全镜像字符串 | 定位 shellcode 特征 |
| `windows.dumpfiles` | 按虚拟地址 dump 内容 | 定性隐藏区间内容 |
| WinDbg `!vad` / `dt nt!_MMVAD` | 结构级核对 | 与插件结果互证 |
| MemProcFS | 挂载式浏览页表与 VAD | 交互式验证差集 |

下面的脚本只读，输入是两份规整过的文本（每行 `start end`，十六进制闭区间），输出「被页表映射但不被任何 VAD 覆盖」的区间。它不依赖任何 Windows 结构，因此可以先用小样本自测。

```python
#!/usr/bin/env python3
# 只读脚本：求「已映射页」减去「VAD 覆盖区间」的差集
# 输入（每行两个十六进制数，闭区间，页对齐）：
#   vads.txt  : 从 windows.vadinfo 导出并规整的 [start, end]
#   pages.txt : 从 windows.memmap 导出并规整的已映射页（start==end 也可）
# 输出：未被覆盖的页区间，按地址升序合并打印
import sys

def load_ranges(path):
    out = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.replace(",", " ").split()
            if len(parts) != 2:
                print("跳过第 %d 行（字段数不是 2）: %s" % (lineno, line), file=sys.stderr)
                continue
            try:
                s, e = int(parts[0], 16), int(parts[1], 16)
            except ValueError:
                print("跳过第 %d 行（不是十六进制）: %s" % (lineno, line), file=sys.stderr)
                continue
            if e < s:
                s, e = e, s
            out.append((s, e))
    return out

def merge(rngs):
    rngs.sort()
    merged = []
    for s, e in rngs:
        if merged and s <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged

def covered(merged, addr):
    lo, hi = 0, len(merged) - 1
    while lo <= hi:                       # 二分：O(log n)，页多时不至于卡死
        mid = (lo + hi) // 2
        s, e = merged[mid]
        if addr < s:
            hi = mid - 1
        elif addr > e:
            lo = mid + 1
        else:
            return True
    return False

def main():
    if len(sys.argv) != 3:
        print("用法: python vad_gap.py vads.txt pages.txt")
        return 1
    vads = merge(load_ranges(sys.argv[1]))
    pages = sorted({s for s, _ in load_ranges(sys.argv[2])})
    gaps, cur = [], None
    for p in pages:
        if covered(vads, p):
            if cur:
                gaps.append(cur)
                cur = None
            continue
        if cur and p <= cur[1] + 0x1000:
            cur = (cur[0], p)
        else:
            if cur:
                gaps.append(cur)
            cur = (p, p)
    if cur:
        gaps.append(cur)
    print("VAD 区间数: %d, 已映射页数: %d, 未覆盖区间数: %d"
          % (len(vads), len(pages), len(gaps)))
    for s, e in gaps:
        print("0x%016x - 0x%016x  (%d 页)" % (s, e, (e - s) // 0x1000 + 1))
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|--------|------|----------|
| 把「VAD 有页无」当隐藏 | 大量误报 | 那是正常换页，只认「页有 VAD 无」方向 |
| 24H2 镜像套 25H2 偏移 | 读出的 Vpn 全乱 | `windows.info` 的 build 与符号目录必须一致 |
| 把 `StartingVpn` 直接当虚拟地址 | 区间完全错位 | 必须 `<<12`，并叠加 `StartingVpnHigh << 44` |
| 把 `ParentValue` 当纯指针 | 奇地址解引用崩溃 | 先 `& ~0x7` 清低位再解引用 |
| 大页按 4KB 计数 | 差集凭空多出几百页 | 检查 PDE 的 PS 位（bit 7），按 2MB 展开 |
| `malfind` 空就判无注入 | 漏掉摘树场景 | 必跑 `memmap` 与 `yarascan` 双路 |
| 私有/映射混淆 | 把映像段当私有 shellcode | 看 `u.VadFlags.PrivateMemory` 位 |
| 进程已退出仍用 CR3 | `memmap` 结果为空或串页 | 先从 `psscan` 确认 EPROCESS 存活，再用 `DirectoryTableBase` |

## 进阶方向

- **`_SUBSECTION` 反查文件**：从 `_MMVAD` 的 `Subsection` 走到 `_CONTROL_AREA.FilePointer`，再取 `FILE_OBJECT.FileName`，可以证明「伪造成映像 VAD」的区间背后没有真实文件。
- **PFN 反向索引自动化**：以 `_MMPFN.u4.PteFrame` 建倒排表，从物理页反查所有映射它的 PTE，覆盖 VAD 摘除与 PTE 伪造两种场景（需按 build 处理 `_MMPFN` 布局差异）。
- **5 级分页与大页**：`StartingVpnHigh`/`EndingVpnHigh` 与 2MB/1GB 大页的组合，是差集脚本最容易出错的边界（部分 build 的大页拆分行为未验证）。
- **hiberfil 中的 VAD 残影**：休眠文件的进程上下文里保留了 VAD 树快照，可与内存镜像的树做版本对比，定位「运行期被摘掉」的节点。
- **HVCI 与 PTE 写保护**：HVCI 保护的是内核代码页映射，不直接保护用户 PTE；这一点在公开文档里描述不完整，实践中需按具体配置验证（未验证）。

## 参考来源

- [Vergilius Project — _MMVAD_SHORT (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_MMVAD_SHORT) （访问于 2026-12-14）
- [Vergilius Project — _EPROCESS (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_EPROCESS) （访问于 2026-12-14）
- [Vergilius Project — _POOL_HEADER (Windows 11 25H2)](https://www.vergiliusproject.com/kernels/x64/windows-11/25h2/_POOL_HEADER) （访问于 2026-12-14）
- [Volatility 3 — 插件索引（含 vadinfo / vadwalk / malfind / memmap）](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.html) （访问于 2026-12-14）
- [PyPI — volatility3 版本历史](https://pypi.org/project/volatility3/) （访问于 2026-12-14）
- [Microsoft Learn — Windows 11 release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) （访问于 2026-12-14）
