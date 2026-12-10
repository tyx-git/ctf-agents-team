---
title: "CTF Pwn - Windows 内核令牌窃取：EPROCESS 遍历与原语构造"
categories: ["pwn"]
topics:
  - "EPROCESS/Token 的结构偏移与版本差异定位"
  - "从任意读写到令牌替换：ActiveProcessLinks 遍历"
  - "SeDebugPrivilege、SeAssignPrimaryToken 与提权路径"
  - "受保护进程（PPL）与 Credential Guard 的阻断点"
  - "令牌替换后的稳定性问题与恢复手法"
signals:
  - "拿到内核任意读写但无执行：需要靠改数据完成提权"
  - "目标为 Windows 10/11 x64，EPROCESS 偏移随版本变化"
  - "题目提供的符号表含 PsInitialSystemProcess 或 nt! 前缀"
  - "x64 上 Token 字段在 0x358–0x4b8 区间漂移，1903 约 0x360、22H2 约 0x4b8"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - Windows 内核令牌窃取：EPROCESS 遍历与原语构造

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2，以 x64 为主，标注 32 位差异
> **最后更新**：2026-12-10
> **覆盖**：任意读写原语、EPROCESS/Token 定位、令牌替换、PPL 与 VBS 阻断、稳定性恢复
> **参考**：Windows Internals 第 7 版、Microsoft Learn WDK 文档、Vergilius Project 结构库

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

**信号：只有任意读写，没有执行原语。** 驱动 IOCTL 能读写内核地址，但 SMEP/SMAP/KPTI 齐全、栈不可执行；这类题的唯一出口是数据路径，令牌替换优先于任何 ROP 构想。

**信号：符号表带 `nt!` 前缀或出现 `PsInitialSystemProcess`。** 出题人希望你用符号而非猜偏移，先把字段偏移钉死再谈利用；符号表同时给出 ntoskrnl 基址，连 KASLR 都省了。

**信号：目标明确是 Windows 10/11 x64。** 第一件事是拿 build 号（`winver`、注册表 `CurrentBuildNumber`），因为 0x360 与 0x4b8 两套偏移之间差了一整个结构体版本。

**判读：能读 `MZ`/`PE\0\0` 不等于能读任意地址。** 在 ntoskrnl 基址、用户态地址、非分页池各读一次，确认原语边界后再定偏移表。

**判读：题目给了 EPROCESS 提示却不给版本。** 走“字符串扫描 + 链表双向自洽”的自校验路线，不要赌单一偏移。

**判读：目标进程是 lsass、csrss 或带 PPL 的杀软。** 先把 `EPROCESS.Protection` 归零，否则后续句柄全部被拒，看起来像令牌没换成功。

## 核心知识点

这一节按“结构 → 定位 → 利用 → 权限 → 阻断 → 稳定性”展开，先建立可复现的偏移认知，再谈写入。

### 1. EPROCESS 与 Token 的实际布局

EPROCESS 是内核中增删最频繁的结构之一，**没有任何一个偏移跨版本稳定**，同一条利用链在 1909 与 22H2 上往往只差这一个数。
x64 上 `Token` 字段是 `_EX_FAST_REF` 而不是裸指针：低 4 位存对象引用计数，取真实对象地址必须 `& ~0xF`，否则写进去的是带计数位的脏值。
`Token` 在结构里位于 `UniqueProcessId` 之后不远处，而 `ActiveProcessLinks` 通常紧邻 `UniqueProcessId`，两者一起构成定位进程的锚点。
下列经验值只是起点，落地前必须用符号或结构自校验确认：

```
版本(x64)         Token    UniqueProcessId  ActiveProcessLinks  ImageFileName
Win7 SP1          0x208    0x180            0x188               0x2e0
Win10 1809-1909   0x358    0x2e0            0x2e8               0x450
Win10 20H2-22H2   0x4b8    0x440            0x448               0x5a8
Win11 21H2-23H2   0x4b8    0x440            0x448               0x5a8
```

`Token` 指向 `_TOKEN`，内部常用偏移：`TokenId` 0x10、`AuthenticationId` 0x18、`Privileges` 0x40（`_SEP_TOKEN_PRIVILEGES`，三个相邻 64 位掩码）。
LocalSystem 的 `AuthenticationId` 为 0x3e7，这是“拿到的确实是 SYSTEM 令牌”最快的验证点，比看进程名可靠。
有 PDB 时一条命令即可：`dt nt!_EPROCESS Token UniqueProcessId ActiveProcessLinks ImageFileName`，`dt nt!_TOKEN` 再取内部字段。
32 位与 ARM64 的结构规模差很多，x64 偏移表不能套用；WOW64 进程在内核里仍是完整 x64 EPROCESS，但纯 32 位内核题要另查一套表。
同一大版本内偏移可能只跳 0x8–0x18，跨大版本（1909 → 20H2）会跳 0x100 以上，看到“差一点”的迹象就换表而不是硬调。

### 2. 偏移定位的三条路线

按可用信息从强到弱排序，能拿符号就不要猜偏移：**符号 → 特征码 → 结构自校验**。
**符号路线**：题目给 `ntoskrnl.pdb`、`.map` 或带 `nt!` 前缀的符号表时，用 `dia2dump`、`pdbparse` 或 WinDbg 的 `dt` 直接取字段偏移；`PsInitialSystemProcess` 可解析时，System 的 EPROCESS 就是一次解引用。
需要记住：`PsInitialSystemProcess` 是 ntoskrnl 的全局变量，**不导出**，只有 PDB/私有符号给得出地址；导出函数 `IoGetCurrentProcess` 反而更容易拿，它的实现就是读 `gs:[188h]` 拿当前线程的 `ApcState.Process`。
**特征码路线**：在 ntoskrnl 的 `.text` 里找 `48 8B 05 ?? ?? ?? ??`（`mov rax, [rip+disp]`）这类全局变量引用，验证目标落在 `.data` 且解引用后 `ImageFileName` 为 `System`。
特征码的坑：32 位对应形态是 `A1`/`8B` 系列，混用架构会扫到完全无关的指令；x64 上还要跳过 `E8` 相对调用产生的假位移。
**结构自校验路线**：在内存里扫 `System` 的 `ImageFileName` 候选，按版本表回退 0x100–0x600 得到基址，再校验三个条件同时成立：

- `UniqueProcessId == 4`
- `ActiveProcessLinks.Flink->Blink == 自身地址`
- `Token & ~0xF` 指向的对象在非分页池，且 `AuthenticationId == 0x3e7`

自校验比任何偏移表都可靠，因为链表与 PID 是结构自身的语义约束，偏移写错几乎不可能同时满足。
只命中 `System` 字符串就动手是最常见的翻车方式：字符串可能来自池头、日志缓冲，甚至另一结构里的进程名字段。
`ImageFileName` 是 15 字节 ASCII 加 `\0`，用宽字符扫描会漏；反过来扫 UTF-16 命中时，多半不是 EPROCESS。
`ActiveProcessLinks` 在页边界附近、且是环形链表，拿到任一节点后 `Flink->Blink` 必然指回该节点的 `Links` 字段，可用来反推基址。
版本表与自校验冲突时，以自校验为准：表可能对应相邻 build，而链表和 PID 在当前内存里是实证。
符号与特征码都不可用时，最后手段是逐偏移试探：以链表自洽与 PID 4 作为联合判据，命中即停，别在错偏移上继续遍历。
定位完成后固定一份快照，后续所有读写都在同一 build、同一份快照上做，避免中途变量污染结论。

### 3. 从任意读写到令牌替换

核心只有三步：还原或绕过 KASLR → 定位 System 的 EPROCESS → 把当前进程的 `Token` 指针换成它的。
关键认知：直接改 `EPROCESS.Token` 走的是数据路径，**不经过** `NtSetInformationProcess` 的令牌赋值检查，因此 `SeAssignPrimaryTokenPrivilege` 在这条路上根本不会被查询。
链条写法：`PsInitialSystemProcess` → 解引用得 System EPROCESS → `+Token偏移` 取 `_EX_FAST_REF` → `& ~0xF` 得到令牌对象 → 写入当前进程的 `Token` 字段。
遍历写法：从 System 的 `ActiveProcessLinks` 出发，每步 `list = read64(list)`，用 `list - Links偏移` 还原基址，比对 `UniqueProcessId` 找自己的 PID。
`ActiveProcessLinks` 存的是下一个 EPROCESS 中该字段的地址，不是结构基址，所以每次都要减去偏移，这一步算错就会读出“下一个节点加错位”的垃圾。
命中判定要两条同时满足：PID 对得上，且 `ImageFileName` 前 15 字节与进程名一致；只看 PID 会在 PID 复用或读到池垃圾时误判。
链表是环形的：System 的 `Flink` 指向第一个用户进程，绕一圈会回到 System，必须设步数上限（如 0x1000）防止死循环。
若符号表给了 `IoGetCurrentProcess`，直接解引用它的返回值拿当前 EPROCESS，比遍历快且少踩偏移；它的语义就是返回调用线程所属进程。
写入前确认对齐：`Token` 字段是 8 字节对齐的指针，用 `write64` 写；若原语只能 4 字节写，分两次写会短暂出现“半新半旧”的令牌指针，运行中的进程可能立刻崩。
多核与调度：写入瞬间其他核上的线程可能仍用旧令牌，验证放在同一线程内完成，或先把目标进程挂起再写。
写完立刻从用户态验证：`whoami /priv` 出现 `SeDebugPrivilege`、`whoami /groups` 出现 `Mandatory Label\System Mandatory Level`，说明令牌已切换。
没生效的第一嫌疑不是权限而是写错了地址：把写入前后的 `read64` 结果打印出来，确认目标字段真的变了。
令牌对象基址是 `Token & ~0xF`，拿到它就能直接读写 `_TOKEN` 内部字段，不必再反推 EPROCESS 基址。
已持有的句柄不会被重新鉴权：换完令牌后旧句柄仍按旧身份放行，要访问新对象得重新开一个句柄。
进程运行中写入 8 字节对齐指针基本是单指令原子操作；要整体替换结构（如 SID 数组）才需要先挂起目标进程。
`SessionId`、`IntegrityLevel` 存在令牌对象里而不是 EPROCESS 上，换指针时自动随对象一起换过去，复制字段方案则要单独处理。
若写入后权限毫无变化，确认写的是 `EPROCESS` 里的 `Token` 字段，而不是某处缓存的 `_TOKEN*` 副本。
另一条省事路径：不换指针，只把当前令牌的 `Privileges` 与 `IntegrityLevel` 抬上去，权限够用且不改对象生命周期。

### 4. 权限字段：直接改 Privileges 往往更省事

`_SEP_TOKEN_PRIVILEGES` 是 `Present`、`Enabled`、`EnabledByDefault` 三个相邻的 64 位掩码，位号等于权限 LUID 的低位编号：

```
SeAssignPrimaryTokenPrivilege = 3   -> 0x0000000000000008
SeTcbPrivilege                = 7   -> 0x0000000000000080
SeDebugPrivilege              = 20  -> 0x0000000000100000
```

`Present` 表示令牌“拥有”该权限，`Enabled` 表示当前生效；只置 `Present` 不置 `Enabled`，`SeSinglePrivilegeCheck` 仍返回假，这是“改了却没反应”的头号原因。
把三个掩码全写 `0xFFFFFFFFFFFFFFFF` 最省事，但会让部分校验走进“权限过多”的异常分支；测试时先只开需要的位，稳定后再考虑全开。
用户态路径的依赖要分清：`OpenProcess(PROCESS_ALL_ACCESS)` 需要 `SeDebugPrivilege` 已**启用**（不只是 Present）；`CreateProcessAsUser`、`NtSetInformationProcess` 替换主令牌才需要 `SeAssignPrimaryTokenPrivilege`。
内核数据路径完全绕开这两者：你在改结构体，不在申请句柄，权限位只是给后续用户态操作铺路。
判据：目标是“让当前 shell 变 SYSTEM”，换 `Token` 指针最直接；目标是“以 SYSTEM 身份拉起新进程”，才需要同时补权限位与 `SessionId`。
`SeDebugPrivilege` 的另一用途是打开其他用户进程的句柄做令牌复制，但它对 PPL 进程无效，仍要先清 `Protection`。
`_TOKEN` 里的完整性级别字段决定 Integrity Level，只改权限不改它，浏览器类进程仍会以 Medium 运行。
32 位系统上掩码只有 32 位宽，64 位的高位权限（如 `SeTrustedCredManAccessPrivilege`）根本不存在，照抄 x64 掩码会写坏相邻字段。
写完掩码后调用一次 `GetTokenInformation(TokenPrivileges)` 回读，能确认位图真的落下，也顺带确认偏移没错。
回读时若发现某位被系统清掉，说明该权限在当前完整性级别下不可用，换一个位而不是反复重写同一处。

### 5. 阻断点：PPL、HVCI 与 Credential Guard

`EPROCESS.Protection` 是单字节 `_PS_PROTECTION`：低 3 位 Type、bit4 为 Audit、高 4 位 Signer；Lsa 轻保护常见 0x41，WinTcb 轻保护 0x51，完整保护 0x52。
PPL 的检查点在句柄打开路径上：不清 `Protection`，即便令牌已是 SYSTEM，`OpenProcess` 仍返回 `0xC0000022`；先把该字节写 0 再开句柄。
Signer 位决定谁能拿到句柄：调用者令牌的签名等级不低于目标时才放行，所以“换成 SYSTEM 令牌”并不自动等于“能开任何受保护进程”。
清 `Protection` 只解决句柄检查，进程内部的自我保护策略（签名策略、Mitigation 选项）仍可能拦住 `ReadProcessMemory`，抓凭据要另想办法。
HVCI/VBS 保护的是**代码页**：往 `.text` 打补丁会被 SLAT 拦下并蓝屏，但 `EPROCESS`、`_TOKEN` 属于可写数据页，令牌替换不受影响——这正是“只能改数据”的题反而好做的原因。
VBS 下写 `EPROCESS` 前先确认页属性：用 `!pte` 或 `MmIsAddressValid` 探一次，避免踩到只读映射或被 SLAT 重定向的地址。
Credential Guard 把 lsass 机密搬进 VTL1 的 `LsaIso`：换 lsass 令牌只能拿到进程身份，读不到 NTLM 哈希；VTL0 的任意写够不到 VTL1 的地址空间。
PatchGuard 周期校验 SSDT、IDT、关键 MSR 等结构，改这些会触发 `0x109`；`EPROCESS`/`_TOKEN` 不在检查清单内，但不要把进程长期挂在伪造链表上。
`_PS_PROTECTION` 写入要整字节替换而不是按位或：残留的 Audit 位会让检查退化为仅告警，表现为“有时拦有时不拦”。
清除保护后记得恢复原值，尤其是题目环境里还有其他检测进程在轮询该字段，残留的 0 本身就是可疑特征。
HVCI 还会校验驱动签名，题目若要求自己加载驱动，先确认测试机是否开了内存完整性，否则驱动根本加载不进去。
PPL 的判定发生在进程对象的打开路径上，与文件系统过滤无关，所以清 `Protection` 是最短路径。
`_PS_PROTECTION` 的 Type 与 Signer 要一起清零：只清 Signer，Type 仍会拦住句柄请求。
受保护进程的内存页本身没有额外加密，能开句柄就能读，难点始终在鉴权而不是加密。
VBS 开启时 `EPROCESS` 仍属 VTL0 的可写数据页，真正只读的是代码页与部分安全结构。
Credential Guard 下 `LsaIso` 是 VTL1 进程，换它的令牌同样没有意义。
检测方视角：`Protection` 突然归零、进程令牌被换成 SYSTEM，都是高价值告警点，真实环境会立刻触发取证。
若目标是抓凭据而非提权，先确认 lsass 的机密是否已被 Credential Guard 移走，否则整条链做完也拿不到哈希。

### 6. 稳定性：引用计数与恢复

`Token` 是 `_EX_FAST_REF`，低 4 位是引用计数。直接把裸指针写进去，进程退出时 `ObfDereferenceObject` 会把计数减成负数，表现为“提权成功，一退出就蓝屏”。
最小正确写法（`TOKEN_OFF` 为当前版本偏移）：

```
old = read64(cur + TOKEN_OFF)
sys = read64(system_eproc + TOKEN_OFF)
new = (sys & ~0xF) | (old & 0xF)
write64(cur + TOKEN_OFF, new)
```

为什么保留低位：这 4 位是本进程对该令牌对象的引用计数，清零后进程退出时 `ObfDereferenceObject` 会把计数减到 0 以下，对象被提前释放。
更温和的方案是复制字段而不换指针：`Privileges` 置位、`IntegrityLevel` 提到 System、必要时覆盖 `UserAndGroup` 的 SID 数组。这样不改变对象生命周期，退出时不会崩。
换指针方案必须**用完恢复**：把 `old` 存到用户态变量，验证完写回，再退出进程；题目环境中途崩溃等于丢分。
恢复后回读 `Token` 与 `_TOKEN` 引用计数，确认没有多减；这一步比“看起来没崩”更可信。
常见蓝屏码对照：`0x50` 多为解引用了错误的 Token 地址，`0xC2` 多为引用计数被破坏，`0x109` 则是碰了 PatchGuard 监控的结构。
测试顺序：先只读确认偏移，再写自己的进程，最后才碰 PPL 或其他用户进程；每一步都留一份可回滚的原值快照。
多核环境下换令牌后立即在其他核上跑线程可能看到旧令牌，验证放在同线程内完成更稳。
线程池与异步回调会在线程切换时刷新有效令牌，若验证脚本用了异步等待，失败可能只是时序问题，不是偏移错误。

## 攻击链与解题流程

整体按“原语 → 基址与版本 → 目标进程 → 替换 → 验证恢复”推进。
内核题最贵的错误是偏移：读到 0 往往不是没权限，而是偏移或版本错了。
因此每一步都给出失败分支，先把“读得对”证明出来，再谈写。

### Step 1：确认原语强度与可读性

**目的**：判定是双向读写还是单向写，决定后续是“读偏移”还是“盲写固定偏移”。
**命令**：封装 `read64(addr)`/`write64(addr, val)`，先在 ntoskrnl 基址读 `MZ` 与 `PE\0\0` 校验，再跨页读一次确认没有分块截断。
**失败分支**：读到全 0 或 `0xFFFFFFFF` 说明原语只覆盖特定区域，改用驱动暴露的分块读或物理内存映射，别继续猜偏移。

### Step 2：确定版本与基址

**目的**：把偏移表钉死到具体 build，避免 0x360 与 0x4b8 混用导致的错位写。
**命令**：`winver` 或注册表读 `CurrentBuildNumber`；内核侧用 IDT/MSR 泄漏或驱动对象回溯拿 ntoskrnl 基址，WinDbg 里 `vertarget` 对照。
**失败分支**：KASLR 未泄且无符号时，放弃基址路线，改用 `System` 字符串扫描加双向链表自校验直接定位 EPROCESS。

### Step 3：定位 System 与当前进程的 EPROCESS

**目的**：拿到 PID 4 的 `Token` 作为源，同时确认自己进程的 EPROCESS 地址。
**命令**：读 `PsInitialSystemProcess` 解引用；无符号则从候选基址校验 `UniqueProcessId == 4` 与 `Flink->Blink` 自洽，再遍历 `ActiveProcessLinks` 找自身 PID。
**失败分支**：遍历进入死循环或步数超限，说明 `ActiveProcessLinks` 偏移错了；读到 0 则可能踩到分页内存，换非分页池地址重试。

### Step 4：替换 Token 或权限位

**目的**：让当前进程以 SYSTEM 身份通过后续所有访问检查。
**命令**：`new = (sys_token & ~0xF) | (read64(cur + TOKEN_OFF) & 0xF)`，再 `write64(cur + TOKEN_OFF, new)`；保守方案改为写 `Privileges` 三个掩码。
**失败分支**：写入成功但无权限，检查是否写到了 `Protection` 或相邻字段；若目标是 PPL 进程，先清 `Protection` 再重试。

### Step 5：验证、取证与恢复

**目的**：确认令牌生效，拿到 flag 或凭据，并把环境恢复到不崩的状态。
**命令**：`whoami /priv`、`whoami /groups` 确认 `S-1-5-18` 与 System 完整性级别；随后 `write64(cur + TOKEN_OFF, old)` 写回原值。
**失败分支**：验证通过但退出即蓝屏，说明引用计数被破坏，改用复制 `Privileges` 的温和方案并放弃换指针。

## 常见变体与绕过

1. **只能写不能读**：盲写固定偏移，先用已知的 SYSTEM 令牌地址（若题目泄漏）或把自身 `Privileges` 掩码写全 1；没有读回校验时，优先选“写坏影响最小”的字段，比如权限位而不是指针。
2. **只能读不能写**：转为信息泄漏题，目标是泄 KASLR、泄 Token 地址、泄 flag 所在内存，再配合另一处有限写完成组合。
3. **Win11 24H2 偏移再次变动**：不要套 22H2 的表，优先解析题目给的 PDB；无符号则用链表自洽定位，把偏移当未知数解出来。
4. **目标进程带 PPL**：先写 `Protection = 0`，再开句柄；若保护字节所在页也被 VBS 标记只读，改攻非保护进程，别硬撞。
5. **HVCI 开启**：放弃任何 `.text` 补丁与 shellcode，全走数据路径；需要执行时改用合法的驱动回调或用户态落地。
6. **单次任意写**：不要换 Token 指针（会破坏引用计数），改为把自身 `_TOKEN.Privileges` 写全 1，一次写换永久权限。
7. **Credential Guard 开启**：lsass 内存里没有可用哈希，换令牌只解决权限不解决凭据，题目若要求 hash 需另找路径。
8. **多会话/服务进程**：换 Token 后 `SessionId` 不匹配会导致窗口与网络访问异常，必要时同步复制 `SessionId` 字段。

## 工具与脚本模板

    - WinDbg：`dt nt!_EPROCESS Token`、`!process 0 0`，离线核对字段偏移与进程链表。
    - Vergilius Project：按 build 号查 EPROCESS/TOKEN 的完整布局，交叉验证经验偏移表。
    - Microsoft Learn WDK：确认 `PsInitialSystemProcess`、`IoGetCurrentProcess`、`_PS_PROTECTION` 的语义。
    - pdbparse / dia2dump：从 PDB 批量导出结构偏移，脚本化生成版本表。
    - IDA 或 Ghidra：在 ntoskrnl 中定位 `PsInitialSystemProcess` 的引用与特征码。
    - Volatility 3：用 `windows.pslist`、`windows.pstree` 验证自建的偏移与遍历逻辑。
    - Capstone：写特征码扫描器时做反汇编校验，避免匹配到数据段假指令。
    - 自写原语封装：把驱动的读写 IOCTL 包成 `read64`/`write64`/`read_bytes`，统一做地址对齐与错误检查。
    - 快照脚本：写入前 dump 目标字段 16 字节，写入后再 dump 一次，失败时可直接回滚。
    - 版本对照表：维护 `build -> (Token, UniqueProcessId, Links, Protection)` 四元组，题目环境先查表再动手。
    - 验证脚本：`whoami /priv`、`GetTokenInformation` 输出令牌用户与完整性级别，作为成功判据。
    - 回滚脚本：把原始 `Token` 值、`Protection` 字节、`Privileges` 掩码各存一份，题目结束前统一还原。

## 易错点与验证

下表按出现频率排序，前三条几乎每道内核提权题都会遇到一次。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 换完令牌 `whoami` 仍是原用户 | 写到了错误的 EPROCESS 或别的进程 | 校验 `UniqueProcessId` 与 `ImageFileName` 双条件后再写 |
| 读偏移处全是 0 | 版本表用错或地址落在分页内存 | 换版本表，或改用符号/自校验重新定位 |
| 提权成功后退出即蓝屏 | `_EX_FAST_REF` 低 4 位引用计数被破坏 | `& ~0xF` 保留原低位，用完写回原值 |
| `OpenProcess` 返回 `0xC0000022` | 目标为 PPL，`Protection` 未清除 | 先整字节写 0，再开句柄，完事恢复 |
| 链表遍历死循环 | `ActiveProcessLinks` 偏移错位 | 加步数上限，用 `Flink->Blink` 双向自洽校验 |
| 写 `.text` 立刻蓝屏 | HVCI/VBS 拦截代码页修改 | 放弃打补丁，改走纯数据路径 |

验证要点：

- 令牌有效性看 `AuthenticationId == 0x3e7` 与 `S-1-5-18`，不要只看进程名。
- 每次写入前后各读一次目标字段，确认变化落在预期偏移上。
- 恢复原值后再退出进程，并在题目环境中复测一次不崩。
- 同一份脚本在两个 build 上各跑一遍，确认偏移表没有硬编码错。
- `Protection`、`SessionId`、`IntegrityLevel` 三个附属字段要与令牌同步处理。

## 进阶方向

- 研究 `_TOKEN` 的 `UserAndGroup` 与 `RestrictedSids` 布局，实现不换指针的权限伪造。
- 分析 PPL 的签名校验路径，理解为什么清 `Protection` 就能绕过句柄检查。
- 学习 VBS/HVCI 下数据页仍可写的边界，构造纯数据提权链。
- 转向对象管理器：`_OBJECT_HEADER` 与 `EX_FAST_REF` 的计数语义是稳定性的根。
- 用 ETW/内核回调监控令牌变更，理解防守方如何检测此类利用。
- 扩展到容器与 AppContainer 场景，观察令牌在作业对象中的继承规则。
- 研究 `SeCreateTokenPrivilege` 与 `NtCreateToken` 的路由，比较“造令牌”与“借令牌”的检测面。
- 复现不同 build 的偏移漂移，建立可自动更新的偏移推断脚本。

## 参考来源

- Windows Internals 第 7 版（Part 1/Part 2），进程与令牌章节
- Microsoft Learn：EPROCESS、TOKEN、PS_PROTECTION 相关 WDK 文档
- Vergilius Project 结构偏移库（按 build 查询 EPROCESS/TOKEN）
- Volatility 3 项目及其 Windows 进程插件实现
- WinDbg 官方文档中 `dt`、`!process`、`!token` 的用法说明
- 公开的 Windows 内核利用教学仓库与 CTF 题解汇编
