---
title: "CTF Pwn - 内核池与 Pool Party 类技术"
categories: ["pwn"]
topics:
  - "Windows 池分配器与 _POOL_HEADER 位域"
  - "分段池编码 freelist 与 safe unlink"
  - "Pool Party 任意递减原语的构造"
  - "Pipe/Token 喷溅与对象重叠"
  - "Win10 与 Win11 的偏移与稳定性差异"
signals:
  - "题目给出 .sys 驱动与 IOCTL 码，运行在 Windows 10/11 虚拟机"
  - "windbg 的 !pool 输出块首带 Seg 标记，PoolTag 为 Toke/NpFs/Proc"
  - "驱动调用 ExAllocatePoolWithTag/ExAllocatePool2，Size 来自用户输入"
  - "题面关键词出现 pool overflow、arbitrary decrement、Pool Party"
  - "崩溃码为 BAD_POOL_HEADER (0x19) 或 BAD_POOL_CALLER (0xC2)"
  - "开启 Driver Verifier Special Pool 后崩溃点与偏移发生变化"
  - "目标需要从 Medium IL 提到 SYSTEM，且只给了一个写原语"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - 内核池与 Pool Party 类技术

> **适用版本**：Windows 7 SP1 至 Windows 11 24H2 的内核池实现；重点区分 Win10 1809 之前（明文 freelist）与之后（Segment Heap 分段池），x64 偏移为 Win10 1903/21H2 实测值
> **最后更新**：2026-12-13
> **覆盖**：_POOL_HEADER 位域与块粒度、分段池 freelist 编码、Pool Party 递减原语、Pipe/Token 喷溅、任意写到提权的四条路线、WinDbg/Driver Verifier 调试
> **参考**：Microsoft Learn 内核驱动文档、NVD CVE-2023-21768/CVE-2024-21338、System Informer、Process Explorer、WinDbg 文档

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

### 判读判据

- 看到目标虚拟机 `winver` 为 1809 及以上 → 说明内核池已切到分段池（Segment Heap），块头的空闲链指针带 cookie 编码，旧式直接改 `Flink/Blink` 的 house 手法会撞安全合并断言。
- 看到 `!pool <addr>` 输出形如 `*ffff...  size:  ...  (Seg)` → 该块由分段堆管理，`PreviousSize/BlockSize` 仍可直接读，但 `Flink` 位置的值是编码值，不能当裸指针使用。
- 看到块头 PoolTag 为 `Toke`/`Proc`/`NpFs`/`Pipe` → 分别是 token、EPROCESS、管道缓冲、命名管道对象，是提权与喷溅最常用的目标。
- 看到驱动里 `ExAllocatePoolWithTag(NonPagedPool, user_len, tag)` 且 `user_len` 直接取自 `SystemBuffer` 前 8 字节 → 说明分配尺寸完全可控，先统计它落在哪个 0x10 粒度档位，不要急着溢出。
- 看到 IOCTL 使用 `METHOD_BUFFERED` 且 `IoStatus.Information` 被回填给用户 → 说明存在"长度与内容不一致"的可能，检查是否把内核侧实际拷贝长度原样返回。
- 看到崩溃 `BAD_POOL_HEADER (0x19)` → 说明池头（`PreviousSize`/`BlockSize`/`PoolType`）被写坏，而不是普通越界读，下一步应看相邻块间距。
- 看到崩溃 `BAD_POOL_CALLER (0xC2)` 且首次 `ExFreePool` 就崩 → 说明重复释放或释放了非池指针，优先怀疑句柄/对象生命周期而不是溢出。
- 看到开启 Special Pool（`verifier /flags 0x1`）后崩溃地址变化 → 说明是轻微越界写，关掉校验后必须重新计算相邻块间距。
- 看到题面只给 `.sys` 而无 PDB → 用 `strings -el` 找 4 字节小端 PoolTag 立即数，再从导入表定位 `IoCreateDevice` 的 `DeviceName`，不要硬啃反汇编。
- 看到目标启用 HVCI 或块头带 Protected 位 → 说明内核代码页不可写，只能走数据面（token、`PreviousMode`）路线，不要浪费时间找 `memcpy` 到代码段的机会。

### 决策路线

- 看到"分配大小可控、能重复触发几十万次" → 先做池喷溅测绘（同 tag 连续分配），再谈溢出，反过来会得到随机崩溃。
- 看到只有 1 字节越界或一次 `-1` 机会 → 走 Pool Party 式 freelist 破坏，而不是大块覆盖。
- 看到目标为 Win11 22H2 以上 → 先 `dt nt!_POOL_HEADER` 确认位域宽度，再决定 `BlockSize` 以 0x10 还是 0x8 为单位。
- 看到进程可创建大量 pipe → 用 `CreatePipe` + `WriteFile` 做 NonPagedPoolNx 喷溅，粒度可做到 0x10，不需要任何驱动权限。
- 看到已有任意写但无任意读 → 优先改 `_SEP_TOKEN_PRIVILEGES.Present`，不必先泄露 `PsInitialSystemProcess`。
- 看到驱动把 `SystemBuffer` 直接 `memcpy` 到池块且长度取 `InputBufferLength` → 重点查是否漏掉 `OutputBufferLength` 校验，这是最常见的溢出点。
- 看到题目已加载好驱动或给了 `SeLoadDriverPrivilege` → 直接从 IOCTL 入手，不必从 0 找攻击面。

### 补测清单（按序执行，命中即止）

1. `!vm` 与 `!poolused 4` 看池总量与 tag 分布，确认目标 tag 是否真的存在且量级足够喷溅。
2. `dt nt!_POOL_HEADER <addr>` 打印一个真实块，确认位域宽度和 `BlockSize` 单位，记下用户数据相对块首的偏移（通常 +0x10）。
3. `!poolfind <tag>` 找出同 tag 的连续块，量出间距，确认分配是否落在同一 page 内相邻位置。
4. 在分配函数返回处下 `ba w8 <addr>`，观察用户写入的数据第一次出现在块内的确切偏移，确认可覆盖边界。
5. `verifier /standard /driver xxx.sys` 打开标准校验复现一次崩溃，取调用栈判断是越界写还是 UAF。
6. 对每个候选 IOCTL 用 0x0 / 0x8 / 0x1000 / 0xffffffff 四组长度做边界探测，记录返回值和 `Information`。

## 核心知识点

### 池的三层结构与 _POOL_HEADER

- 池按 页（0x1000）→ chunk → block 组织；x64 的块粒度是 0x10，x86 是 0x8，`BlockSize/PreviousSize` 以该粒度为单位计数，不是字节数。
- x64 的 `_POOL_HEADER` 为 0x10 字节：+0x00 `PreviousSize:9`/`PoolIndex:7`，+0x02 `BlockSize:24`，+0x03 `PoolType:7` 加保护位，+0x04 `PoolTag`（4 字节 ASCII 小端），+0x08 `ProcessBilled`（配额记账指针）。
- `PoolIndex` 0 表示 NonPagedPool、1 表示 PagedPool；分段池启用后该字段语义变成 VS/DS 索引，必须重新 `dt` 确认，不能背旧值。
- 用户数据从"块首 + 0x10"开始，所以"溢出 0x10 字节"恰好覆盖下一个块的头，这是所有 pool overflow 题的基准距离。
- `PoolType` 的高位在多数 build 表示 protected pool，写入该池会直接触发 `BAD_POOL_HEADER`；先判断池类型再决定目标对象。
- `ProcessBilled` 指向配额记账对象，被改写会在释放时触发 `BAD_POOL_CALLER`，这是"看起来能写但一 free 就崩"的常见根因。
- 大块分配会走 big pool，头仍是 `_POOL_HEADER`，但物理上跨页、块间不连续，喷溅时不能假设相邻。
- `ExAllocatePool2(POOL_FLAG_NON_PAGED, size, tag)` 是 Win10 2004 之后的推荐接口，内部仍落到同一分配器；老驱动用 `ExAllocatePoolWithTag` 不代表池布局不同。
- 释放路径 `ExFreePoolWithTag` 会读 `BlockSize` 做前后合并，所以"改大 BlockSize"是制造重叠块的第一手段。
- 对齐由分配器保证到 0x10；手工构造 fake header 时必须让 `PreviousSize + BlockSize` 恰好覆盖到目标块，否则合并会转向错误地址。
- `!pool` 显示的 size 是给人看的十进制，分配器真正使用的是 `_POOL_HEADER.BlockSize` 的粒度值，两者混用会把间距算错一整倍。
- 一个 page 内最后一个块的 `BlockSize` 把尾部空闲空间一并算入，所以"块尾"不等于"page 尾"，溢出到 page 尾不会立刻触发页错误，只会在合并时暴露。

```text
0: kd> dt nt!_POOL_HEADER ffff8888`12345000
   +0x000 PreviousSize     : 0y000000010
   +0x000 PoolIndex        : 0y0000000
   +0x002 BlockSize        : 0y000000000000000010000000
   +0x003 PoolType         : 0y0000010
   +0x004 PoolTag          : 0x656b6f54   ; 小端字节序 "Toke"
   +0x008 ProcessBilled    : (null)
```

### 分段池与编码 freelist

- Win10 1809 起，内核池改为基于 Segment Heap 的实现：小尺寸走 VS（variable size）段，大尺寸走 DS（descriptor size）段，段本身按 64KB 级别向系统申请。
- 空闲块的链指针不再直接存 `Flink/Blink`，而是与 `RtlpHpHeapGlobals` 中的 cookie 异或后编码；直接把裸地址写进去，下一次分配必然崩在 `RtlpHpVsChunkCoalesce`。
- 每块的 `_HEAP_VS_CHUNK_HEADER` 里带 `Encoded` 标志与 `UnsafeSize`，安全合并会校验 `PreviousSize` 与相邻块 `BlockSize` 是否互补。
- `PoolType` 的 Segment 位只能由分配器设置，用户态驱动伪造会被 `RtlpHpPoolAlloc` 断言拒绝。
- 因此分段池上可行的破坏面缩小到三处：`BlockSize`、`PoolTag`、以及块尾之后紧邻的下一个块头。
- 编码 cookie 每次启动重新随机，不能跨重启复用同一个偏移；题目用快照恢复虚拟机时，重启后必须重新测绘。
- 段内还有 freelist 缓存（类似 LFH），连续 free 同尺寸块会进缓存而不回段，喷溅顺序会被打乱，需要用不同尺寸交错分配来"洗牌"。
- `!heap -k` 在部分 WinDbg 版本可以列出内核段，但 CTF 环境多半没有完整符号，实战用 `dt nt!_HEAP_VS_CHUNK_HEADER` 逐块读更可靠。
- 判断某块是否在段内，看 `PoolIndex` 值与 `!pool` 的 Seg 标记，两者一致才算结论，只看其中一个容易误判。
- 段的元数据（`_HEAP_VS_SEGMENT`）本身也从池里分配，喷溅过量会把段表挤到别的 page，导致相邻关系突变。
- 若 `dt` 显示 `_HEAP_VS_CHUNK_HEADER` 没有 `Encoded` 位，说明该段退回了旧式链表，按经典 safe unlink 处理即可。

```text
0: kd> !pool ffff8888`12345000
Pool page ffff8888`12345000 region is Nonpaged pool
 ffff8888`12345000 size:  0x70 previous size:    0  (Allocated)  Toke
 ffff8888`12345070 size:  0x30 previous size: 0x70  (Free)       ........
 ffff8888`123450a0 size:  0x50 previous size: 0x70  (Allocated)  NpFs
```

### Pool Party 的任意递减与任意写

- Pool Party（SafeBreach Labs，Black Hat Europe 2022）不是一个漏洞，而是一套把"池 freelist 破坏"工程化为稳定原语的方法论，适用于任意能改写空闲块头字段的缺陷。
- 第一步是让一个空闲块的 `BlockSize` 变大，使分配器认为它覆盖了相邻的已占用块，从而把同一段内存同时分给两个不同对象。
- 第二步在释放相邻块时，合并逻辑把攻击者构造的地址当成"前一块"写入 `PreviousSize`，等价于对任意地址执行一次 `-1`。
- 递减原语足以做两件事：把指针低字节减 1 指向邻近可控对象（伪造重叠），或把长度/引用计数减到回绕（0 变 0xff...）。
- 由递减升格为任意写：对重叠的两个对象，一个负责改 `Length`/`Pointer`，另一个负责写入，内核就会把任意地址当成合法缓冲区。
- 该技术依赖"可控的分配序列 + 精确的释放顺序"，至少需要三个以上同尺寸、内容可控的分配槽位才能稳定复现。
- 与经典 pool overflow 的差别：不要求越界长度，只要求能改写空闲块的 `BlockSize` 和一次 free，因此对 1 字节写漏洞也适用。
- 复现时把喷溅与释放封装成"分配—释放—再分配"三段式，任何一段顺序错乱都会让原语退化为随机崩溃。
- 递减后立即用 `!pool` 复查目标地址是否真的变了 1，再继续下一步，不要连做三次才验证。

```text
1) alloc A(0x60) -> free A              ; A 进 freelist，头在 A-0x10
2) 1 字节写坏 A.BlockSize（0x6 -> 0x7）  ; 分配器认为 A 覆盖到 B
3) alloc C(0x70)                        ; 返回区域同时覆盖 A 与 B
4) free B                               ; 合并把 fake prev 写进目标地址（-1）
5) !pool <目标地址> 复查，确认只减了 1
```

### 喷溅载体：Pipe、Token 与配额

- 匿名管道缓冲由 `NpFsdCreate`/`NpWriteData` 分配在 NonPagedPoolNx（老系统是 NonPagedPool），是用户态唯一能同时控制大小与内容的无特权喷溅载体。
- `CreatePipe` 后的每次 `WriteFile` 字节数决定缓冲块大小，实测按 0x10 粒度对齐，能覆盖 0x20–0x1000 的常用档位。
- 管道句柄受配额限制，要喷几万块必须分批关闭重建，否则 `CreatePipe` 返回 `ERROR_NO_SYSTEM_RESOURCES`。
- `_TOKEN` 由 `SepAllocToken` 从 NonPagedPoolNx 分配，tag 为 `Toke`，结构与偏移随 build 变化，必须 `dt nt!_TOKEN` 现场取。
- Win10 1903 x64 上 `_TOKEN.Privileges`（`_SEP_TOKEN_PRIVILEGES`）位于 +0x40，三个 `ULONG64` 分别是 `Present/Enabled/EnabledByDefault`；Win11 有前移，不要背旧偏移。
- 把 `Present` 与 `Enabled` 的低位全置 1 即可拿到 `SeDebugPrivilege` 等特权，之后打开 SYSTEM 进程不再需要内核写。
- `_EPROCESS.Token` 是 `_EX_FAST_REF`，低 4 位是引用计数，写指针时必须保持低 4 位不变，否则引用计数错乱在进程退出时蓝屏。
- 喷溅失败最常见的原因是配额：PagedPool 受 `PagedPoolSize` 限制，NonPaged 受物理内存约束，喷 10 万块前先 `!vm` 看剩余。
- 命中率最高的组合是 0x40/0x60/0x80 三档交错，单一尺寸容易被段内缓存吸收而不进入目标 page。
- 用 `WriteFile` 写满缓冲后不要关闭句柄，关闭会立刻释放缓冲，喷溅句柄要一直持有到 Step 4 结束。

### 版本差异与偏移获取

| 场景 | 判据 | 动作 |
| --- | --- | --- |
| Win10 1809–21H2 | `!pool` 带 Seg，块头 0x10 | 按分段池处理，禁止裸写 Flink |
| Win11 22H2+ | 位域宽度变化，PoolType 多保护位 | 现场 `dt nt!_POOL_HEADER` 重算单位 |
| Win7 / Server 2008 | freelist 为明文双向链 | 可用经典 safe unlink 覆盖 |
| 只有 .sys 无符号 | 有 tag 立即数与导入表 | `strings -el` + IDA 交叉引用定位分配点 |
| 可开 Special Pool | 一开就崩且地址变化 | 判定为小越界，改用喷溅逼近而非放大 |
| 目标启用 HVCI | 内核代码页只读 | 只做数据面改写，放弃代码段覆盖 |

- 所有偏移都以 `dt nt!_XXX` 现场打印为准；同一大版本的不同补丁也可能改 `_EPROCESS`/`_TOKEN` 布局。
- 做"遍历进程找 SYSTEM"的最小字段集是 `UniqueProcessId`、`ActiveProcessLinks`、`Token` 三个，其余都可以现查。
- `PsInitialSystemProcess` 是导出符号，脚本里应读 `nt` 基址再加固定偏移，不要写死绝对地址。
- Win11 引入 `_EPROCESS.Protection`（PS_PROTECTION）字节，改 token 前先确认进程没被 PPL 保护，否则写得进却用不了。
- 若 `_SEP_TOKEN_PRIVILEGES` 落在只读页（新版 token 加固），改走 `_KTHREAD.PreviousMode` 路线，不要硬写只读页。
- 判断分段池开关最可靠的方式是 `!vm` 的类型统计加 `!pool` 的 Seg 标记，只看 build 号会误判。
- `dt nt!_TOKEN <addr> +0x40` 可以直接看三个 `ULONG64`，比逐字段展开快，也避免符号缺失时的字段名错误。
- 若 `dt` 报 `Symbol not found`，用 `x nt!Sep*Token*` 找相邻符号，再按结构步长手工推算 `Privileges`。

### 从内核写原语到提权取 flag

- 路线 A（最小写）：改当前进程 token 的 `Privileges.Present/Enabled`，拿到 `SeDebugPrivilege` 后打开 SYSTEM 进程，再按常规用户态手法读受保护文件。
- 路线 B（换 token）：遍历 `ActiveProcessLinks` 找 PID 4 的 `_EPROCESS`，把当前进程 `Token` 换成 System 的，注意保留 `_EX_FAST_REF` 低 4 位。
- 路线 C（PreviousMode）：把当前线程 `_KTHREAD.PreviousMode` 由 1 改 0，此后用户态 `NtReadVirtualMemory` 等调用直接以内核权限执行，绕过全部参数校验。
- 路线 D（回调）：改写 `PspCreateProcessNotifyRoutine` 数组项让驱动代码在创建进程时执行，需要可执行页，HVCI 下不可行。
- 提权成功的判据是 `whoami /priv` 出现 `SeDebugPrivilege` 且 `whoami /groups` 的完整性级别为 System，而不是"没有蓝屏"。
- 取 flag 时注意题目常把它放在只有 SYSTEM 可读的路径，提权后直接 `type` 即可，不必再写内核 shellcode。
- 只有任意读时，用 `NtQuerySystemInformation(SystemModuleInformation)` 泄露 nt 基址，再读 `PsInitialSystemProcess` 得到 token 地址，反推要写的偏移。
- 收尾要恢复被改的字段（token 指针、Privileges），否则进程退出或关机时蓝屏，评分脚本可能直接判失败。
- 只有写没有读时，`_KTHREAD.PreviousMode` 可借 `gs:[0x188]`（x64 KPCR 自引用）反查，不必先泄露 `nt` 基址。
- 提权后立刻用 `GetTokenInformation` 校验 `TokenElevation`，比 `whoami` 更适合脚本断言，也更少受本地化输出影响。

## 攻击链与解题流程

### Step 1 确认池类型与目标 tag

**目的**：确定目标系统是分段池还是经典池，锁定可利用的 PoolTag 与块尺寸，为后续测绘定基准。

**命令**：

```text
winver
vertarget
!vm
!poolused 4
!poolfind NpFs
dt nt!_POOL_HEADER ffff8888`12345000
```

**失败分支**：若 `!poolfind` 找不到目标 tag，说明该 tag 只在分配瞬间存在，改为在 `ExAllocatePoolWithTag` 返回处下断（`bp nt!ExAllocatePoolWithTag "r $t0=@rcx; g"` 抓返回值）；若完全没有符号，退回 `strings -el xxx.sys | findstr /i "Toke NpFs"` 找 tag 立即数。

### Step 2 定位可触发 IOCTL 与可控长度

**目的**：从设备对象走到具体分发函数，确认用户输入能控制分配尺寸或写入长度。

**命令**：

```text
!drvobj \Driver\VulnDrv 2
!devobj \Device\VulnDev
!devstack ffff... 
!irp <addr> 1
u nt!NtDeviceIoControlFile
```

**失败分支**：`!drvobj` 显示 `MajorFunction[14]` 为空时，说明题目把 IRP_MJ_DEVICE_CONTROL 挂在过滤驱动上，需 `!devstack` 找到真实设备栈；若设备名被符号链接隐藏，用 `WinObj` 查 `\GLOBAL??` 下的 `DosDevices` 别名。

### Step 3 喷溅与布局测绘

**目的**：把目标池块的可控邻居固定下来，得到"可预测的相邻关系"，这是后续原语成立的前提。

**命令**：

```python
# pipe 喷溅 0x60 档位（块大小 0x60 = header 0x10 + data 0x50）
handles = spray_pipes(n=4096, size=0x50, payload=b"\x41" * 0x50)
# 另一种交错尺寸，迫使块进入同一 page 的不同槽位
handles += spray_pipes(n=2048, size=0x30, payload=b"\x42" * 0x30)
# windbg: !poolfind NpFs 0x60 → 数连续块并记下间距
```

**失败分支**：若喷溅后连续块数远小于预期，说明触发路径同时分配了别的 tag 打乱布局，先关闭无关服务（`sc config <svc> start= disabled`）再喷；若块间距不是 0x10 的整数倍，说明目标落在 big pool，换 0x1000 以下尺寸重试。

### Step 4 构造并验证写原语

**目的**：把"能溢出/能改头"变成"能写指定地址"，并确认写入的值与预期逐字节一致。

**命令**：

```text
ba w8 ffff8888`12346010
g
db ffff8888`12346010 L10
!pool ffff8888`12346000
!poolval ffff8888`12346000
```

**失败分支**：若断点从不命中，说明覆盖点不在该块，回头用 Step 3 的偏移重算；若命中但值差 1 或差 0x10，说明 `BlockSize` 单位搞错（x86 0x8 / x64 0x10）；若命中后立即 `BAD_POOL_HEADER`，说明改到了 `PoolType` 保护位，改用只改 `BlockSize` 低字节的最小写。

### Step 5 提权、取 flag 与清理

**目的**：把写原语兑现成 SYSTEM 权限，读取 flag 并让系统保持可运行，避免评分前蓝屏。

**命令**：

```text
!process 0 0
dt nt!_TOKEN <token> +0x40
whoami /priv
whoami /groups
type C:\Users\Administrator\Desktop\flag.txt
```

**失败分支**：若改完 token 后 `whoami` 仍报拒绝访问，检查是否被 PPL 保护（`dt nt!_EPROCESS <addr> Protection`），此时改走 `PreviousMode` 路线；若一改就蓝屏，说明 `_EX_FAST_REF` 低位被破坏，重新按"保留低 4 位"构造指针。

## 常见变体与绕过

- **Pool Party 递减**：改写空闲块 `BlockSize` 使合并写到任意地址；判据是 `!pool` 里目标地址的值每次执行恰好减 1，且没有其他字节变化。
- **空闲块头放大**：把 `BlockSize` 直接改大造成重叠分配；判据是同一地址在 `!pool` 里同时出现在两个不同 tag 的块中。
- **UAF 同尺寸替换**：释放后立刻用 pipe buffer 占位；判据是释放后再读该块，内容变成 `0x41` 填充而不是原对象字段。
- **Lookaside 绕过**：利用已废弃的 lookaside 单链表不校验块头；判据是 `!pool` 看不到该块但仍能被分配返回，说明走了旁路缓存。
- **Big Pool 跨页覆盖**：大块分配的尾部紧跟下一个页的元数据；判据是溢出 0x1000 边界后崩溃地址落在 `Mm` 相关函数而非池函数。
- **Quota 记账劫持**：改 `ProcessBilled` 让释放时把任意地址当配额块写；判据是 free 瞬间崩在 `PsReturnPoolQuota`。
- **Paged/NonPaged 混淆**：把 paged 块指针当 nonpaged 用；判据是 IRQL 提升后访问触发 `PAGE_FAULT_IN_NONPAGED_AREA (0x50)`。
- **受保护池降级**：先想办法让目标对象分配进普通池再打；判据是 `!pool` 的 Protected 位从 1 变 0 且仍可 free。
- **仅任意读路线**：不动写原语，靠读 token 与 EPROCESS 拼出 KASLR 与偏移，再用合法 API 提权；判据是全程没有触发任何池校验崩溃。
- **池块跨段迁移**：喷溅把目标块从 VS 段挤到 DS 段；判据是 `!pool` 的 Seg 标记改变且 `BlockSize` 单位随之变化。
- **标签复用混淆**：两个驱动共用同一 tag 让测绘误判；判据是 `!poolfind` 结果中出现明显不同的尺寸分布。

## 工具与脚本模板

- `windbg -k net:port=50000,key=...`：双机内核调试入口，`!pool`/`!poolfind`/`!poolused`/`dt`/`ba` 全部依赖它。
- `kd -kl`：本机内核调试（需先 `bcdedit /debug on`），适合题目给的是本地 VM 快照。
- `bcdedit /dbgsettings net hostip:192.168.1.10 port:50000 key:1.2.3.4`：配置网络调试，避免串口在云环境不可用。
- `verifier /standard /driver vuln.sys`：打开标准校验，快速把静默越界变成可定位崩溃；`/flags 0x1` 单独开 Special Pool。
- `gflags /p /enable vuln.exe`：用户态页堆对照，确认漏洞是否只在内核侧可触发。
- `System Informer`：图形化看句柄、池 tag、线程 `PreviousMode`，比 `!process` 更快定位目标。
- `Process Explorer`：看进程完整性级别与 token 特权，验证提权是否真的生效。
- `WinObj`：枚举 `\Device` 与 `\GLOBAL??` 符号链接，确认用户态可打开的路径。
- `pnputil /add-driver vuln.inf /install`：安装测试驱动，避免手写注册表。
- `sc create vuln type= kernel binPath= C:\vuln.sys`：手工注册驱动，配合 `sc start vuln` 触发入口。
- `LiveKD`：不重启做快照式内核调试，适合只能远程 shell 的靶机。
- `objdump -d` / IDA：定位 `IoCreateDevice` 与分发函数，`strings -el` 先找 tag 再交叉引用。
- `!poolval <addr>`：校验块头与相邻块一致性，喷溅后用一条命令筛出被破坏的块。
- `!pte <addr>`：确认目标地址所在页的可写属性，判断能否直接写 token 而不触发只读页异常。
- `bp nt!ExFreePoolWithTag "kb 8; g"`：临时抓释放调用栈，定位到底是谁在 free 目标块。

```python
# 依赖：仅 ctypes（Windows 自带）；分批喷溅，避免句柄配额耗尽
import ctypes, ctypes.wintypes as w
k32 = ctypes.WinDLL("kernel32", use_last_error=True)

def spray_batched(total, size, payload):
    kept = []
    for _ in range(total // 4096):
        for _ in range(4096):
            r, wr = w.HANDLE(), w.HANDLE()
            if not k32.CreatePipe(ctypes.byref(r), ctypes.byref(wr), None, 0):
                return kept
            n = w.DWORD()
            k32.WriteFile(wr, payload, size, ctypes.byref(n), None)
            kept.append((r, wr))
        for r, wr in kept[:-4096]:      # 只保留最近一批，其余归还配额
            k32.CloseHandle(r); k32.CloseHandle(wr)
        kept = kept[-4096:]
    return kept
kept = spray_batched(32768, 0x50, b"\x41" * 0x50)
print(len(kept))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 本地复现稳定，靶机一打就蓝屏 | 靶机 build 不同导致 `_TOKEN` 偏移漂移 | 现场 `dt nt!_TOKEN` 重取偏移，脚本里把偏移做成启动时解析 |
| Special Pool 下必崩，关闭后不崩 | 越界长度小于一个块，落在填充区 | 把喷溅尺寸对齐到 0x10，并把溢出点后移到下一个块头 |
| 喷溅 5 万块后 `CreatePipe` 全失败 | 句柄/配额耗尽 | 分批 4096 个一组，用完即关，喷溅前 `!vm` 确认余量 |
| 改完 token 后 `whoami` 没变化 | 进程被 PPL 保护或改了错误的 `_EX_FAST_REF` | 先查 `Protection` 字节，再核对低 4 位引用计数 |
| 崩溃在 `RtlpHpVsChunkCoalesce` | 直接写了裸 Flink 指针 | 分段池下只改 `BlockSize`/`PoolTag`，不要碰链指针 |
| 同一地址在两次运行中偏移不同 | KASLR + 池 cookie 每次启动重随机 | 用 `!poolfind` 现场定位，不写死地址 |
| 溢出后返回成功但对象没坏 | `METHOD_BUFFERED` 下内核又拷了一份副本 | 确认目标缓冲是池分配而非栈上 `SystemBuffer` 副本 |
| 断点命中但值比预期少 0x10 | 把用户数据偏移当成块首偏移 | 用 `!pool` 的块首地址加 0x10 重新下断 |
| 喷溅后目标 tag 消失 | 目标对象已被替换释放 | 改成"先分配目标再喷溅"的顺序 |

- 验证：`!pool <addr>` 连续两次输出中 `BlockSize` 等于预期值，且相邻块 tag 未变，才算布局成功。
- 验证：断点命中时 `db <addr> L10` 的内容与脚本写入逐字节相等，才算原语可控。
- 验证：`!poolval` 对目标块报 consistent，才算没有误伤邻近块。
- 验证：`whoami /priv` 出现目标特权且 `whoami /groups` 显示 System 完整性，才算提权成功。
- 验证：提权后 `type` flag 成功且进程退出后系统不蓝屏，才算收尾合格。
- 验证：把同一脚本在干净快照上重跑一次仍成功，才算摆脱偶然性。

## 进阶方向

- 用 `!heap -k` 与 `dt nt!_HEAP_VS_CHUNK_HEADER` 手工重建 VS 段的块链，验证"编码 freelist 的 cookie 是否真的按 CPU 而非进程随机"。
- 在 Win11 上比较 `_SEP_TOKEN_PRIVILEGES` 是否被移入只读页，用 `!pte` 查页属性，设计不依赖可写 token 的提权路线。
- 构造一个最小驱动，只暴露"改 BlockSize 一字节"的接口，量化 Pool Party 在 100 次试验中的成功率与崩溃分布。
- 研究 big pool 与 page 边界的交互，测出跨页溢出不崩的最大长度，作为"隐形溢出"检测手段。
- 对比 `NpFsdCreate` 与 `NtCreateFile` 两条管道缓冲分配路径，确认哪条在目标 build 上更稳定。
- 用 ETW（`Microsoft-Windows-Kernel-Pool`）记录分配序列，把"喷溅顺序"从经验变成可复现的数据。
- 探索 HVCI 下只用数据面（`PreviousMode` + 合法 API）完成提权的最短链路，测量所需写次数。
- 在同一 build 上对比 `ExAllocatePool2` 与 `ExAllocatePoolWithTag` 的块头字节，确认推荐接口是否引入了额外标志位。

## 参考来源

- Microsoft Learn：Pool Allocations（内核池分配接口与标志）——https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/pool-allocations （访问于 2026-12-13）
- Microsoft Learn：Kernel-Mode Driver Architecture 文档总览——https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/ （访问于 2026-12-13）
- Microsoft Learn：WinDbg 与内核调试器文档——https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/ （访问于 2026-12-13）
- Microsoft Sysinternals：Process Explorer——https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer （访问于 2026-12-13）
- System Informer 项目仓库（原 Process Hacker）——https://github.com/winsiderss/systeminformer （访问于 2026-12-13）
- NVD：CVE-2023-21768（Windows Ancillary Function Driver 提权）——https://nvd.nist.gov/vuln/detail/CVE-2023-21768 （访问于 2026-12-13）
- NVD：CVE-2024-21338（Windows 内核提权，appid.sys）——https://nvd.nist.gov/vuln/detail/CVE-2024-21338 （访问于 2026-12-13）
- Microsoft Security Response Center 更新指南——https://msrc.microsoft.com/update-guide/ （访问于 2026-12-13）
