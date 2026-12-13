---
title: "CTF Reverse - ALPC 端口消息注入"
categories: ["reverse"]
topics:
  - "ALPC 对象模型与端口命名"
  - "PORT_MESSAGE 与属性块结构"
  - "复制已连接端口句柄"
  - "消息发送/接收的阻塞语义"
  - "会话与完整性级别的硬约束"
signals:
  - "非安全产品进程大量枚举系统句柄"
  - "目标进程句柄表里出现成规模的 ALPC Port 类型句柄"
  - "对目标进程出现 PROCESS_DUP_HANDLE 权限的打开记录"
  - "`\\RPC Control\\` 命名空间下出现新增端口对象"
  - "目标线程阻塞在内核 ALPC 等待上且调用栈来自非预期模块"
  - "服务行为变化但缺少对应的 RPC 或网络事件"
  - "跨会话或跨完整性级别的端口连接一律返回拒绝访问"
load_when: "目标上出现对 ALPC 端口的句柄复制或消息投递迹象、需要判断本地消息面注入是否可行时加载本文"
---

# CTF Reverse - ALPC 端口消息注入

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) · 24H2 (26100)；Server 2019/2022。ALPC 自 Vista 起取代 LPC，本文描述的行为在这些版本上一致，个别结构字段随构建增补
> **最后更新**：2026-12-14
> **覆盖**：ALPC 端口对象、连接与消息结构、句柄复制后的消息投递、属性块携带的句柄转移、会话/完整性约束。不覆盖 RPC 运行时（rpcrt4）的接口调用链，也不覆盖内核侧 ALPC 实现
> **参考**：Microsoft Learn《Interprocess Communications》、Sysinternals《Handle》《WinObj》文档、NtObjectManager 项目文档、《Windows Internals》7th ed. Ch.3
> **边界**：`knowledge/pwn-windows-rpc-alpc.md` 从漏洞利用视角讲 ALPC/RPC 服务端缺陷与消息解析错误；本文讲的是「用端口与消息做执行面/数据面投递」这一原语，二者不重叠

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

1. **句柄枚举本身是第一信号**：`NtQuerySystemInformation` 的 `SystemExtendedHandleInformation`（64 号类）能一次拿到全系统句柄表。除安全产品外，普通进程几乎不会调它 → API Monitor 抓 `NtQuerySystemInformation` 的 `SystemInformationClass` 值；值为 64 时基本可以定性为在扫句柄。
2. **`PROCESS_DUP_HANDLE` 的打开记录**：复制别的进程句柄必须带这个权限。开启对象访问审计后 4656 会记录 `Process` 对象的访问掩码，出现 `0x0040`（`PROCESS_DUP_HANDLE`）且调用方非系统组件 → `wevtutil qe Security /q:"*[System[(EventID=4656)]]" /f:text /c:20`。
3. **目标句柄表里 ALPC Port 数量异常**：系统进程常有几个到几十个，普通用户态进程通常个位数。突然出现几十个 `ALPC Port` 且没有对应服务 → `handle64.exe -p <pid> -a | findstr /i "ALPC"`。
4. **命名空间出现新端口**：`\RPC Control\` 与 `\Sessions\<n>\BaseNamedObjects\` 是命名端口的主要落点。用 WinObj 或 `NtObjectManager` 的 `Get-NtDirectory \RPC Control` 对比基线，新增对象就是嫌疑 → `WinObj.exe` 手工比对或 `Get-NtDirectoryEntry`。
5. **线程卡在 ALPC 等待**：WinDbg `!threads` 里 `WaitReason` 显示 `UserRequest`，`!thread` 的栈顶在 `NtAlpcSendWaitReceivePort`/`NtWaitForSingleObject`，且该栈对应模块可疑（非目标映像）→ `windbg -p <pid> -c "!threads;q"`。
6. **服务行为变化但没有 RPC 事件**：如果目标动作由 RPC 触发，`Microsoft-Windows-RPC` 的 ETW 会有调用记录；只有 ALPC 直连时这条链路是空的。「行为发生、RPC 无记录、网络无流量」三件事同时成立，指向本地消息面 → `logman query providers | Select-String RPC` 确认采集是否开启。
7. **ACL 拒绝的固定形态**：跨会话连接返回 `STATUS_ACCESS_DENIED`，跨完整性级别同理。如果同一份代码在管理员上下文能连、在普通用户上下文连不上，说明命中的是端口 DACL 而不是代码 bug → `Accesschk.exe -o \RPC Control\<端口名>`。
8. **句柄复制后的 ClientId 不一致**：消息里的 `ClientId` 由内核按**发送方**填充。复制受害进程的连接句柄再发送，服务端看到的发送方仍是你自己。若日志里出现「连接登记为 A、消息来自 B」，就是这类手法的直接证据 → 见易错点表第 1 行。
9. **端口 section 的大块内存**：`NtAlpcCreatePortSection` 允许把一个节对象挂到端口上做零拷贝视图。目标进程突然多出一个 `MEM_MAPPED` 且大小整齐（4KB 倍数）的区域，值得单独看 → WinDbg `!address` 或 pe-sieve 的 `Mapped` 分类。

## 核心知识点

### ALPC 的对象模型与端口命名

ALPC 是内核对象，不是文件，也不是 socket。三种角色：

- **服务端端口**：`NtAlpcCreatePort` 创建，有名字（`\RPC Control\<name>`）或匿名，进入对象管理器命名空间后才可被连接。
- **连接端口**：`NtAlpcConnectPort` 由客户端产生，是对「已建立连接」的句柄，服务端通过 `NtAlpcAcceptConnectPort` 得到自己那一端的连接端口。
- **消息**：在连接上传输，结构固定为 `PORT_MESSAGE` 头 + 紧随的数据区；附加数据放在属性块里。

端口对象的核心字段包括连接队列、消息队列、`SequenceNo`、`PortContext`、以及每个连接的方向与配额。对攻击面而言重要的是：**句柄是进程私有的**，跨进程必须先复制；而复制只需要目标进程的 `PROCESS_DUP_HANDLE`。

LRPC（本地 RPC）就是跑在 ALPC 上的 RPC：`rpcrt4.dll` 在本地传输时把 RPC 调用封装成 ALPC 消息。所以「RPC 能做的事」在 ALPC 层都能看到原形，但反过来不成立——ALPC 上的消息不一定是 RPC。

### PORT_MESSAGE 与 ALPC_MESSAGE_ATTRIBUTES 的结构

```c
typedef struct _PORT_MESSAGE {
    union { struct { USHORT DataLength; USHORT TotalLength; } s1; ULONG Length; } u1;
    union { struct { USHORT Type; USHORT DataInfoOffset; } s2; ULONG ZeroInit; } u2;
    union { CLIENT_ID ClientId; double DoNotUseThisField; };
    ULONG MessageId;
    union { ULONG_PTR ClientViewSize; ULONG CallbackId; };
} PORT_MESSAGE;
```

- `u1.Length` 同时编码数据长度与总长度，两者关系写反是 `STATUS_INVALID_PARAMETER` 的常见来源。
- `u2.Type` 取值区分请求/回复/断开/异常等（`LPC_REQUEST`、`LPC_REPLY`、`LPC_PORT_CLOSED`、`LPC_CLIENT_DIED` 一类），直接决定服务端走哪个分支。
- `ClientId` 由内核填充，**不可伪造**——这是下面第 3 小节的关键。
- 数据区紧跟在头之后，用 `NtAlpcSendWaitReceivePort` 时由 `SendMessage` 指针指向的一块连续内存承载，长度上限由端口配额决定。

属性块是第二个结构：

```c
typedef struct _ALPC_MESSAGE_ATTRIBUTES {
    ULONG AllocatedAttributes;   // 调用方声明缓冲区能装多少种属性
    ULONG ValidAttributes;       // 内核回填实际有效的位
} ALPC_MESSAGE_ATTRIBUTES;
```

常用属性位有 `ALPC_MESSAGE_HANDLE_ATTRIBUTE`、`ALPC_MESSAGE_VIEW_ATTRIBUTE`、`ALPC_MESSAGE_SECURITY_ATTRIBUTE`、`ALPC_MESSAGE_CONTEXT_ATTRIBUTE`、`ALPC_MESSAGE_TOKEN_ATTRIBUTE`、`ALPC_MESSAGE_DIRECT_ATTRIBUTE`。具体位值与缓冲区布局随 SDK 版本有出入，**以目标机 `winternl.h` 或 phnt 为准**，不要背数字。

### 借用已连接端口：句柄定位与复制

四步：

1. `OpenProcess(PROCESS_DUP_HANDLE, FALSE, target_pid)`；
2. 用 `NtQuerySystemInformation(SystemExtendedHandleInformation)` 枚举该 PID 的句柄表，得到句柄值与对象类型索引；
3. 用 `NtQueryObject(ObjectTypesInformation)` 建立「类型索引 → 类型名」映射，筛出 `ALPC Port`；
4. `DuplicateHandle(hTarget, (HANDLE)value, GetCurrentProcess(), &hLocal, 0, FALSE, DUPLICATE_SAME_ACCESS)`。

复制完成后你持有的是**同一连接对象**的句柄，指向同一个端口对象。这里有个必须清醒的事实：

> 消息的 `ClientId` 由内核按发送方填充，复制句柄不会让你变成受害进程。你发到这条连接上的消息，服务端看到的发送方是你自己。

那这条原语还有什么用？三点：

- **进入已认证的连接上下文**：服务端在 `NtAlpcAcceptConnectPort` 时已经把连接与客户端身份（令牌、`ClientId`、`PortContext`）绑定，很多服务端**只在 accept 时校验一次**，之后按连接查上下文。你的消息落进这条已授权的连接里，可能被当作已认证客户端的请求处理。
- **读取发往该连接的回复**：复制的是双向连接，你有机会读到服务端回给受害进程的数据。
- **配合属性块做句柄转移**：见下一节的 `ALPC_MESSAGE_HANDLE_ATTRIBUTE`。

### 发送与接收的调用序列

```c
NTSTATUS NtAlpcSendWaitReceivePort(HANDLE PortHandle, ULONG Flags,
                                   PPORT_MESSAGE SendMessage,
                                   PALPC_MESSAGE_ATTRIBUTES SendAttributes,
                                   PPORT_MESSAGE ReceiveMessage,
                                   PSIZE_T BufferLength,
                                   PALPC_MESSAGE_ATTRIBUTES ReceiveAttributes,
                                   PLARGE_INTEGER Timeout);
```

一次调用可以只发、只收、或发完就等回复（`Timeout` 给 `NULL` 表示无限等，给 0 表示立即返回）。三个实战要点：

- **先发后收要分两次**：把 `SendMessage` 与 `ReceiveMessage` 同时给，语义是「发一条、然后阻塞等一条」，容易在服务端不回包时挂死。
- **缓冲区长度是双向的**：`BufferLength` 传入时是接收缓冲大小，返回时是实际消息大小；缓冲小了返回 `STATUS_BUFFER_TOO_SMALL` 且回填所需大小，按这个值重试即可。
- **消息与数据要一起提交**：`SendMessage` 指向的缓冲区必须连续包含头 + 数据，`DataLength` 只描述数据部分；分两次传会被拒。

属性块携带句柄时，内核在接收方进程里**新建一个句柄**指向同一对象。这带来一个很实用的原语：把本地建好的、装着载荷的节对象，通过 `ALPC_MESSAGE_HANDLE_ATTRIBUTE` 递给目标，目标进程随后自己 `NtMapViewOfSection` 就能看到内容——全程没有一次跨进程写。

### 会话、完整性与端口 ACL 的约束

三道硬约束，任何一道不满足都是 `STATUS_ACCESS_DENIED`：

| 约束 | 具体表现 | 绕过可能性 |
| --- | --- | --- |
| 会话隔离 | 会话 1 的进程连不上会话 0 的命名端口 | 需在目标会话内有代码执行，等于绕回起点 |
| 完整性级别 | 低完整性进程连不上中/高完整性的端口 | 需先提完整性，或让高完整性进程代连 |
| 端口 DACL | 连接请求按端口安全描述符检查 | 有 `SeDebugPrivilege` 不等于能改 DACL；改 DACL 需要对象写权限 |

Win8 之后 `NtAlpcSendWaitReceivePort` 对长度、方向、属性块一致性的校验明显加严，早期「随便给个长度就能塞过去」的写法已不可用。跨会话基本不可行这一条，在 2012 年之后的公开资料里反复出现，至今没有看到稳定反例。

另外注意 AppContainer：UWP/沙箱进程默认只能连系统显式授权的端口，即使同会话同完整性也一样。这类目标不在本原语的可行域内。

### 与 RPC 注入、线程注入的分工

| 维度 | ALPC 消息面 | RPC 调用链 | 线程注入 |
| --- | --- | --- | --- |
| 触发单位 | 一条消息 | 一次接口调用 | 一个线程 |
| 需要的权限 | `PROCESS_DUP_HANDLE` 或端口连接权 | 目标接口的绑定与认证 | `PROCESS_VM_*`/`PROCESS_CREATE_THREAD` |
| 执行点 | 服务端消息处理线程 | 服务端 worker 线程 | 任意（你指定的入口） |
| 可控粒度 | 数据/句柄/视图 | 参数与序列化数据 | 完整代码 |
| 典型失败码 | `STATUS_ACCESS_DENIED`、`STATUS_PORT_DISCONNECTED` | `RPC_S_*` 系列 | `STATUS_ACCESS_DENIED` |

一句话分工：**要执行自己的代码用线程注入，要借用服务端已有能力走 ALPC/RPC**。ALPC 相比 RPC 更底层，能碰到 RPC 封装不暴露的属性（句柄、视图），但也失去了接口描述带来的「参数语义」。

### 时效性：当前版本窗口与失效分层

- **原语仍成立**：`NtAlpc*` 系列在 Win10 22H2 / Win11 23H2·24H2 上完整可用，`NtAlpcCreatePortSection`、`NtAlpcImpersonateClientOfPort` 均未废弃；`SystemExtendedHandleInformation` 的 64 号类未变。
- **需要额外前置条件**：同会话、兼容的完整性级别、目标确实持有连接端口、你有 `PROCESS_DUP_HANDLE` 或端口本身可连接。四个条件缺一个就退回别的原语。
- **已被默认策略封堵的部分**：跨会话端口连接（会话隔离）、AppContainer 到任意端口的连接（能力模型）、PPL 进程的句柄打开（保护机制）。这些不是补丁，是设计约束。
- **失效原因是校验加严而非禁用**：Win8 起对消息长度、属性块、方向的校验让「构造畸形消息」的容错空间大幅缩小；服务端侧普遍改成 accept 时绑定身份 + 每条消息复核 `ClientId`，让「借用连接」的价值下降。
- **2024–2026 的变化**：检测侧的重心从 API hook 转到句柄行为（复制、枚举）与服务端日志一致性检查；ETW-TI 对 ALPC 的覆盖未见公开文档，实际可见性需在目标构建上用 `logman query providers` 与实测确认。ALPC 端口 DACL 的默认收紧在部分功能更新里出现，具体版本未验证。

## 攻击链与解题流程

### Step 1 侦察：本机有哪些命名端口，目标连了谁

**目的**：确定可行的端口而不是盲试；同时拿到目标 PID 与它持有的连接。

**命令**：

```powershell
handle64.exe -a -u > handles.txt                        # 全量句柄快照
Get-Process | Where-Object {$_.SessionId -eq 1} | Select-Object Id,ProcessName
WinObj.exe                                              # 浏览 \RPC Control
```

**失败分支**：`handle64` 报「拒绝访问」→ 未提权，改用同用户目标的 `-p <pid>`；`\RPC Control` 下端口很多且无基线 → 先记录当前集合，再触发一次目标动作做差分，新增项才是线索。

### Step 2 定位目标进程里的 ALPC 连接句柄

**目的**：把「端口对象」缩小到「目标持有的那条连接」。

**命令**：

```powershell
handle64.exe -p <pid> -a | Select-String -Pattern 'ALPC'
handle64.exe -a -u > handles.txt; python alpc_handles.py handles.txt    # 统计分布，见「工具与脚本模板」
```

**失败分支**：目标里 ALPC 句柄很多分不清哪个是连接 → 用「同一端口对象被两个进程持有」做交集（服务端一条、客户端一条）；句柄类型显示为 `ALPC Port` 但 `NtQueryObject` 拿不到名字 → 匿名端口，只能靠对象地址与句柄数量变化推断。

### Step 3 复制句柄并验证可用性

**目的**：确认复制到的确实是一条可用连接，而不是已经断开的残骸。

**命令**：

```c
HANDLE hTarget = OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid);
HANDLE hLocal = NULL;
DuplicateHandle(hTarget, (HANDLE)handleValue, GetCurrentProcess(), &hLocal,
                0, FALSE, DUPLICATE_SAME_ACCESS);
// 试探：发一个零长度请求或查询端口信息
NtAlpcQueryInformation(hLocal, AlpcPortBasicInformation, &info, sizeof(info), &ret);
```

**失败分支**：`DuplicateHandle` 返回 `ERROR_INVALID_HANDLE` → 句柄值在枚举与复制之间被关闭，重扫；`NtAlpcQueryInformation` 返回 `STATUS_INVALID_HANDLE` → 复制到的是**服务端端口**而非连接端口，服务端端口不能直接收发消息，需要走 accept 流程。

### Step 4 构造消息并投递

**目的**：让消息落进服务端的处理分支，或者把资源（节）递过去。

**命令**：

```c
// 头 + 数据的连续缓冲；长度为字节数，不是元素数
BYTE buf[sizeof(PORT_MESSAGE) + dataLen] = {0};
PPORT_MESSAGE msg = (PPORT_MESSAGE)buf;
msg->u1.Length = (USHORT)(sizeof(PORT_MESSAGE) + dataLen);
msg->u2.s2.Type = LPC_REQUEST;
memcpy(buf + sizeof(PORT_MESSAGE), data, dataLen);

SIZE_T rlen = sizeof(recvBuf);
NtAlpcSendWaitReceivePort(hLocal, 0, msg, NULL,
                          (PPORT_MESSAGE)recvBuf, &rlen, NULL, &timeout);
```

**失败分支**：`STATUS_INVALID_PARAMETER` → `Length` 与 `DataLength` 关系写错，或数据区没跟在头后面；`STATUS_PORT_DISCONNECTED` → 连接已断，回 Step 2；`STATUS_BUFFER_TOO_SMALL` → 用回填的 `rlen` 扩容重试；长时间无响应 → 服务端在处理但没回包，改用零超时轮询。

### Step 5 验证服务端反应并清理

**目的**：确认消息真的被处理了，而不是静默丢弃；同时把复制来的句柄还回去。

**命令**：

```powershell
Get-WinEvent -LogName 'Microsoft-Windows-RPC' -MaxEvents 20 -ErrorAction SilentlyContinue |
  Select-Object TimeCreated,Id,Message
Get-Process -Id <pid> | Select-Object Id,ProcessName,CPU,StartTime
```

```c
CloseHandle(hLocal);
CloseHandle(hTarget);
```

**失败分支**：服务端行为无变化且 RPC 日志无记录 → 消息被过滤（`Type` 不对或服务端只接受特定 `MessageId`）；服务端崩溃 → 消息结构与其期望的私有格式不符，说明它用的是自定义协议而不是裸 ALPC，改走 RPC 接口路线。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 按名字连接当客户端 | 端口有名字且 ACL 允许 | 不需要复制句柄 | 会在服务端留下一条新连接记录 |
| 复制目标连接句柄 | 有 `PROCESS_DUP_HANDLE` | 进入已建立的连接上下文 | `ClientId` 仍是自己，严格服务端会发现 |
| 自建端口并诱使目标连接 | 能影响目标行为 | 你成为服务端，收目标的消息 | 需要目标主动连，可控性差 |
| 端口 section 零拷贝 | 数据量大 | `NtAlpcCreatePortSection` 挂节 | 目标侧出现整齐的 `MEM_MAPPED` 区 |
| 属性块传句柄 | 目标愿意接收句柄 | 内核在目标进程建句柄 | 目标句柄表新增对象，可审计 |
| 视图属性直接映射 | 双方都支持 | 无中间拷贝，性能最好 | 映射区来源难解释 |
| 安全属性携带令牌 | 目标接受安全属性 | 传递安全上下文 | 校验失败率高，兼容性差 |
| 异步发送 + 零超时轮询 | 服务端不回包 | 不阻塞，可并发多条 | 消息序与 `MessageId` 需自己维护 |
| 经 LRPC 间接调用 | 目标是 RPC 服务端 | 走 rpcrt4，参数语义清晰 | 受接口与认证约束，见 rpcrt4 一篇 |
| 反向 impersonation | 你是服务端 | `NtAlpcImpersonateClientOfPort` 取客户端令牌 | 属提权面，不是注入面 |

## 工具与脚本模板

- **System Informer**：进程属性 → Handles 页签，按 `Type` 排序筛 `ALPC Port`，能直接看到对象地址与访问掩码。
- **Sysinternals handle**：`handle64.exe -p <pid> -a | findstr /i alpc`，最轻量的现场取证；`-u` 显示用户名。
- **Sysinternals WinObj**：浏览 `\RPC Control`、`\Sessions\<n>\BaseNamedObjects`，确认端口是否命名、何时新增。
- **Sysinternals AccessChk**：`accesschk.exe -o \RPC Control\<name>` 看端口 DACL，判断连接被拒是权限还是会话。
- **API Monitor**：抓 `NtAlpc*` 全family 的调用序与参数，定位失败在 connect、accept 还是 send。
- **WinDbg**：`!handle 0 f "ALPC Port"` 列句柄，`!object \RPC Control` 看对象树，`!threads` 看谁在等消息。
- **Process Monitor**：过滤 `Process`/`Thread` 类事件辅助定位，ALPC 本身在 Procmon 里不完整可见，不要指望它。
- **NtObjectManager（PowerShell）**：`Get-NtDirectory \RPC Control`、`Get-NtAlpcPort` 一类 cmdlet，把命名空间查询脚本化。
- **ETW（logman / wpr）**：`logman create trace rpc -p "Microsoft-Windows-RPC" 0xffff -o rpc.etl -ets`，用 RPC 事件的有无反推是否走了 LRPC。
- **Volatility 3**：`vol -f mem.raw windows.handles --pid <pid>`，对离线内存镜像做同类判定。
- **Python（下面脚本）**：解析 `handle64` 快照，统计各进程 ALPC 句柄分布并挑出异常项。

```python
#!/usr/bin/env python3
"""体检：解析 Sysinternals handle64 的全量输出，统计 ALPC 端口句柄分布。

采集：handle64.exe -a -u > handles.txt
只读：纯文本解析，不接触目标进程。
输出格式在不同 handle 版本间有差异，解析器按「进程分组标题 + 缩进句柄行」两段式处理。
"""
import re
import sys
from collections import Counter, defaultdict

GROUP = re.compile(r"^(?P<image>[^\s]+?)\s+pid:\s*(?P<pid>\d+)", re.IGNORECASE)
HANDLE = re.compile(r"^\s+(?P<h>[0-9A-Fa-f]+):\s+(?P<type>[A-Za-z][A-Za-z0-9 _]*?)\s*(?:\(|$)")


def parse(path):
    """返回 {pid: {"image": str, "alpc": [句柄...], "types": Counter}}。"""
    procs, cur = {}, None
    for line in open(path, encoding="utf-8", errors="replace"):
        g = GROUP.match(line)
        if g:
            cur = g.group("pid")
            procs[cur] = {"image": g.group("image"), "alpc": [], "types": Counter()}
            continue
        h = HANDLE.match(line)
        if h and cur:
            typ = h.group("type").strip()
            procs[cur]["types"][typ] += 1
            if typ.lower() == "alpc port":
                procs[cur]["alpc"].append(h.group("h").upper())
    return procs


def main(path):
    procs = parse(path)
    rows = [(pid, p["image"], len(p["alpc"])) for pid, p in procs.items()]
    rows.sort(key=lambda r: r[2], reverse=True)
    print(f"{'PID':>7}  {'进程':<32}{'ALPC 句柄数'}")
    for pid, image, n in rows[:20]:
        if n == 0:
            continue
        print(f"{pid:>7}  {image[:32]:<32}{n}")
    total = sum(r[2] for r in rows)
    print(f"\n解析进程 {len(rows)} 个，ALPC 句柄合计 {total} 个")
    print("提示：普通用户态进程通常个位数；突然出现几十个且无对应服务，优先怀疑端口枚举/复制。")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python alpc_handles.py handles.txt")
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 复制句柄后服务端拒绝，说客户端不匹配 | `ClientId` 由内核按发送方填充，复制句柄不改变身份 | 在服务端侧打印消息的 `ClientId`，与预期客户端比对 |
| `DuplicateHandle` 成功但发送报 `STATUS_INVALID_HANDLE` | 复制到的是服务端端口，不是连接端口 | `NtAlpcQueryInformation` 取端口信息，看是否为连接方向 |
| `NtAlpcSendWaitReceivePort` 永久阻塞 | `Timeout` 传了 `NULL` 且服务端不回包 | 改零超时轮询，或先只发不收 |
| 消息发出去但服务端没反应 | `u2.Type` 与 `MessageId` 不匹配其协议，被静默丢弃 | 用 Procmon/API Monitor 对照正常客户端发出的消息头字段 |
| 连接请求被拒但权限看起来足够 | 跨会话或完整性级别不匹配，不是 DACL 问题 | `whoami /groups` 看完整性级别；`Get-Process -Id <pid> | Select SessionId` |
| 目标进程句柄表扫不到 ALPC | 枚举的是受限视图，或 `SystemExtendedHandleInformation` 被策略拦截 | 换 `SystemHandleInformation` 对照；确认调用方完整性级别 |
| 属性块带句柄后目标报错 | `AllocatedAttributes` 与结构体大小不一致 | 按目标机头文件重算，打印 `sizeof(ALPC_MESSAGE_ATTRIBUTES)` |

## 进阶方向

1. **服务端 per-connection 身份绑定的强度**：多数服务端只在 accept 时校验一次，但哪些组件在每条消息上复核 `ClientId`，没有公开的系统性结论，未验证。
2. **ETW-TI 对 ALPC 的实际覆盖**：TI 提供程序对 `NtAlpcSendWaitReceivePort` 是否有事件、事件 ID 与字段是什么，未见公开文档，需要在目标构建上用 PPL 消费者实测。
3. **端口 section 的配额与回收**：`NtAlpcCreatePortSection` 在大对象下的配额限制与失败码，未验证。
4. **AppContainer 之外的隔离模型**：Windows 沙箱（Windows Sandbox）与 Hyper-V 隔离容器里 ALPC 命名空间的可见范围，需实测。
5. **与 RPC 的边界在检测上的体现**：LRPC 走 ALPC 时 RPC ETW 是否照常产生事件，直接影响「有没有 RPC 记录」这条判据是否成立，未验证。

## 参考来源

- [Interprocess Communications](https://learn.microsoft.com/en-us/windows/win32/ipc/interprocess-communications) （访问于 2026-12-14）
- [Windows Native API (winternl.h) reference](https://learn.microsoft.com/en-us/windows/win32/api/winternl/) （访问于 2026-12-14）
- [DuplicateHandle function (handleapi.h)](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle) （访问于 2026-12-14）
- [Handle - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/handle) （访问于 2026-12-14）
- [WinObj - Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/winobj) （访问于 2026-12-14）
- [sandbox-attacksurface-analysis-tools（NtObjectManager）](https://github.com/google/sandbox-attacksurface-analysis-tools) （访问于 2026-12-14）
- [phnt - Windows Native API headers](https://github.com/winsiderss/phnt) （访问于 2026-12-14）
- [T1055 Process Injection - MITRE ATT&CK](https://attack.mitre.org/techniques/T1055/) （访问于 2026-12-14）
