---
title: "CTF Reverse - rpcrt4 远程调用链注入"
categories: ["reverse"]
topics:
  - "MSRPC 接口与端点模型"
  - "RpcMgmtInqIfIds 枚举边界"
  - "server stub 落进程的五个条件"
  - "DCOM 与 MSRPC 的差别"
  - "RPC 事件日志与 ETW 可见性"
signals:
  - "目标进程加载 rpcrt4.dll 但未注册任何可见服务"
  - "出现对 135 端口与随后高位动态端口的绑定流量"
  - "端点映射表被反复查询且来源是普通用户进程"
  - "同一接口 UUID 在短时间被多次绑定失败后成功"
  - "本地出现 ncalrpc 端点名而非网络端口的调用记录"
  - "RPC 日志通道未启用却有人以它为空作为「没发生」的证据"
  - "DCOM 激活结果落到了非预期的宿主进程"
load_when: "需要对 Windows 上的 RPC 接口做枚举、判断某个接口的调用到底在哪个进程执行、或区分 MSRPC 与 DCOM 两条链路时加载本文"
---

# CTF Reverse - rpcrt4 远程调用链注入

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) · 24H2 (26100)；Server 2019/2022。MSRPC 编程模型自 Vista 起未变，rpcrt4.dll 的导出与调用约定在这些版本上一致
> **最后更新**：2026-12-14
> **覆盖**：MSRPC 的接口/绑定/传输三层、`RpcMgmtInqIfIds` 的适用边界、server stub 落到目标进程的条件、DCOM 与纯 MSRPC 的差异、RPC ETW 与事件通道。不覆盖具体接口的漏洞细节，也不覆盖 SSPI 认证协议内部
> **参考**：Microsoft Learn《RPC start page》《RpcMgmtInqIfIds》《RpcServerRegisterIf2》、MS-RPCE 开放规范、《Windows Internals》7th ed. Ch.10
> **边界**：`knowledge/pwn-windows-rpc-alpc.md` 讲 RPC/ALPC 服务端的解析缺陷与利用；本文讲「接口枚举 + 调用链归属判断」这套分析原语，不重复服务端漏洞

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

1. **`rpcrt4.dll` 加载但没有服务注册**：客户端也会加载 rpcrt4，所以加载本身不说明问题；真正的信号是「加载了 rpcrt4，且该进程没有监听任何 RPC 端点」。查监听：`Get-NetTCPConnection -OwningProcess <pid> -State Listen`。两者同时成立时，这个进程只可能是客户端或调用链中间人。
2. **135 之后紧跟高位端口流量**：端点映射器（epmapper）在 135 上，先 `bind` 查端点，再连动态端口，这是 MSRPC over TCP 的固定节奏。抓包里出现「135 上一次 bind + 其后高位端口一次 bind」就是一次完整的端点解析 → `netsh trace start capture=yes ...` 或 Wireshark 过滤 `dcerpc`。
3. **端点映射表被反复查询**：正常客户端查一次缓存住。短时间几十次 epmapper 查询通常意味着枚举脚本在扫接口 → Wireshark 统计 `dcerpc` 会话数，或用 Impacket `rpcdump.py -p 135 <host>` 复现。
4. **绑定失败后重试成功**：第一次 `bind` 返回 `abstract_syntax` 不支持（接口不在），换 UUID 或换版本后成功，这是接口枚举的典型轨迹 → 抓包看 `bind` 的 interface UUID 与 `bind_ack` 的结果码。
5. **`ncalrpc` 端点名出现在本地调用里**：本地 RPC 走 ALPC，端点名形如 `\RPC Control\` 下的对象名。这类调用**不产生任何网络流量**，只在进程/句柄层可见 → `handle64.exe -p <pid> -a | findstr /i "ALPC"`。
6. **RPC 日志为空被当作「没发生」**：`Microsoft-Windows-RPC` 通道在多数默认安装里没有启用。先 `wevtutil gl Microsoft-Windows-RPC` 确认存在与启用状态，再谈记录。未启用时「无日志」什么都不能证明。
7. **DCOM 激活落到非预期宿主**：`CoCreateInstanceEx` 返回成功，但实际加载服务的是 `DllHost.exe` 或 `svchost.exe` 里的某个宿主，不是你直接调用的进程。判断依据是激活配置（`AppID`/`LocalServer32`）而不是你的预期 → 查 `HKEY_CLASSES_ROOT\AppID\{...}`。
8. **低权限进程成功调用高权限接口**：这说明接口注册时没有要求认证，或 `RpcServerRegisterAuthInfo` 没配对安全回调。检查该接口的注册 flags（是否允许匿名、是否 `RPC_IF_ALLOW_SECURE_ONLY`）→ 见「核心知识点」第 4 节的条件表。
9. **同一 UUID 出现多个版本号**：接口版本是绑定的一部分，`v1.0` 与 `v3.0` 是两个独立接口。绑定 `v3.0` 到只注册 `v1.0` 的端点会返回 `RPC_S_PROTSEQ_NOT_SUPPORTED` 或 `abstract_syntax` 不支持，别误判成「接口不存在」。

## 核心知识点

### MSRPC 的三层结构：接口、绑定、传输

MSRPC 的抽象非常干净，理解这三层就理解了全部判据：

- **接口（interface）**：由 UUID + 主次版本号标识，加上一组方法（opnum）。接口本身只是 IDL 编译产物，没有任何运行时存在性——除非有人在某个进程里把它**注册**了。
- **绑定（binding）**：把「接口」和「某个端点上的服务」连起来。绑定的组成是 `ProtocolSequence`（如 `ncacn_ip_tcp`、`ncacn_np`、`ncalrpc`）+ 端点 + 认证信息 + 接口 UUID。
- **传输（transport）**：由 `ProtocolSequence` 决定。`ncacn_ip_tcp` 走 TCP，`ncacn_np` 走命名管道，`ncalrpc` 走本地 ALPC（无网络）。

`rpcrt4.dll` 是这三个层次的运行时实现：客户端侧提供 stub 与绑定，服务端侧提供 adapter 与 worker 调度。所以任何「接口在哪个进程执行」的问题，答案只有一个：

> 哪个进程**注册**了这个接口，并把它分配给了**某个端点的 adapter**，该方法就在哪个进程的 worker 线程上执行。

客户端绑定成功只证明「某处有服务端」，不证明服务端是你以为的那个进程。

### 接口枚举与 RpcMgmtInqIfIds 的用法

```c
RPC_STATUS RpcMgmtInqIfIds(RPC_BINDING_HANDLE Binding, RPC_IF_ID_VECTOR** IfIdVector);
```

签名简单，但**适用边界是这条链路上最容易搞错的一点**：

- `Binding` 必须是 **server-side 的绑定句柄**——也就是 `RpcServerUseProtseqEp` / `RpcServerUseProtseq` 得到的那个，或由 `RpcBindingCopy` 从服务端句柄派生。用普通客户端绑定调用会返回 `RPC_S_INVALID_BINDING`。
- 因此它枚举的是**当前进程里已注册的接口**。它能回答「我这个进程挂了哪些接口」，不能直接回答「对面那台机器/那个进程挂了哪些接口」。
- 想看别的进程的接口表，只有两条路：一是对方把端点暴露出来，你拿 UUID 逐个 `bind` 试探（慢且只能判存在性）；二是在其进程内执行代码再调用本 API——RpcView 这类工具走的就是后者，它往目标进程注入一小段 stub。

这条边界本身就是结论：**接口枚举需要执行面**。这也解释了为什么「RPC 注入」在实践中常常退化成「先在目标里拿到执行面，再用 RPC 做投递」。

### rpcrt4 的调用链：从 stub 到目标进程的 worker

一次调用在两侧分别发生什么：

客户端侧：

1. IDL 生成的 `stub` 把参数按 NDR 序列化到缓冲区；
2. `rpcrt4!NdrClientCall*` 拿到绑定句柄，选择传输，发出 `bind`（首次）与 `request`；
3. 阻塞等 `response`，反序列化返回值。

服务端侧：

1. adapter 线程从端点读出 `request`，按接口 UUID 找到注册的 `RPC_SERVER_INTERFACE`；
2. 调用 dispatch 表里 opnum 对应的 `stub`；
3. `stub` 反序列化参数，调用你写的实现；
4. 返回值再序列化回 `response`。

服务端这段全部发生在**注册了接口的那个进程**，线程是该进程调用 `RpcServerListen`（或 `RpcServerInterfaceGroupActivate`）后由 rpcrt4 创建的 worker。你的客户端进程在整条链路上只是发数据。

所以「调用链注入」在本地的正确定义是：**借目标进程已注册的接口，让它自己的 worker 线程执行你的请求**。可控的是 opnum 选择与序列化参数，不可控的是没有这个接口时你能做什么。

### 什么样的目标进程会被复用

server stub 落到某个进程，五个条件缺一不可：

| 条件 | 对应 API / 配置 | 缺了会怎样 |
| --- | --- | --- |
| 接口已注册 | `RpcServerRegisterIf` / `...If2` / `...If3Ex` | `bind` 返回 `abstract_syntax` 不支持 |
| 接口分配到端点 | `RpcServerUseProtseqEp` / `RpcServerUseProtseq` / `...If` 的 Endpoint 参数 | 接口存在但无人监听，`RPC_S_SERVER_UNAVAILABLE` |
| 服务端在监听 | `RpcServerListen` / `RpcServerInterfaceGroupActivate` | 端点开着但没有 dispatcher，请求超时 |
| 认证满足 | `RpcServerRegisterAuthInfo` + 客户端凭据 + 接口安全回调 | `RPC_S_ACCESS_DENIED` 或 `RPC_S_BINDING_INCOMPLETE` |
| 方法级放行 | 安全回调里按 opnum 判断、`RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH` 之类 flag | 绑定成功但首个 request 被拒 |

反向用这张表也成立：审计一个可疑进程「能不能被 RPC 触达」，就是把这五条逐条验证一遍。任何一条断了，这个进程在当前配置下就不是 RPC 面。

### DCOM 与 MSRPC 的差别

很多分析把两者混为一谈，其实差在「谁决定端点」和「谁决定宿主」：

| 维度 | 纯 MSRPC | DCOM |
| --- | --- | --- |
| 调用入口 | 直接 `RpcBind` 到指定 protseq/endpoint | `CoCreateInstanceEx`，经 RPCSS 激活 |
| 端点来源 | 你查 epmapper 或直接指定 | OXID 解析器动态分配，你通常不知道端口 |
| 执行宿主 | 注册接口的那个进程，稳定可预期 | 由注册表激活配置决定（`InprocServer32`/`LocalServer32`/`AppID`），可能是 `DllHost.exe` 或自定义 exe |
| 认证默认 | 可以匿名（取决于接口安全回调） | 默认要求认证，跨机常需协商到包完整性/隐私 |
| 可见性 | 抓 `dcerpc` 就能看清 | 激活阶段与调用阶段混在一起，端口动态，分析更难 |

关键结论：**DCOM 不保证「调用在你想要的进程里执行」**。代理进程（`DllHost.exe`）或 `svchost` 宿主是常态。要判断实际执行点，看 `AppID` 的 `RunAs` 与 `LocalService` 配置，而不是猜。

### 日志与 ETW：Microsoft-Windows-RPC 面

可见性分三层，能力递减：

- **ETW 提供程序 `Microsoft-Windows-RPC`**：能给出 RPC 调用事件，但需要在目标机上主动开启会话。`logman create trace` 或 `wpr -start` 启动后才有数据。
- **事件通道 `Microsoft-Windows-RPC`**：多数默认安装里不存在或未启用，`wevtutil gl Microsoft-Windows-RPC` 直接报「找不到」时很常见。此时「日志里没有」是无效证据。
- **网络抓包**：`ncacn_ip_tcp` 与 `ncacn_np` 的流量可抓可解；`ncalrpc` 完全不产生网络流量，抓包看不见。
- **ALPC 层**：本地 RPC 的真实形态，只能用句柄/对象观察，或者对 rpcrt4 下断点。

实践建议：分析前先记录这三层的**基线**（通道是否存在、ETW 是否可开、是否有本地 RPC 流量），再用「行为发生但三层都无记录」这一组合去反推 `ncalrpc`。单靠一层下结论必然出错。

### 时效性：当前版本窗口与失效分层

- **原语仍成立**：`RpcMgmtInqIfIds`、`RpcServerRegisterIf3Ex`、`RpcServerInterfaceGroupActivate` 在 Win10 22H2 / Win11 23H2·24H2 上可用；MSRPC 的 NDR 编码未变。
- **默认配置收紧的部分**：Windows 防火墙入站默认不放行 135 与动态端口范围，跨机 MSRPC 需要显式放行；匿名 `bind` 在系统接口上普遍被安全回调拒绝，2003/2008 时代那种「无认证直连」的路径在现代默认配置上基本不通。
- **失效原因不是 API 消失，而是接口迁移**：大量原本走 `ncacn_ip_tcp`/`ncacn_np` 的接口改走 `ncalrpc`，网络面收窄；同一能力仍在，但只能在本地命中。
- **可见性依赖部署**：`Microsoft-Windows-RPC` 通道默认未启用，把「无日志」当作「无调用」是常见误判，2024–2026 没有变化。
- **2024–2026 观察**：检测侧更依赖端点映射器查询频率与绑定失败序列这类行为特征；DCOM 激活审计（`Microsoft-Windows-DistributedCOM`）在部分企业基线里已开启，但覆盖面随策略而非版本变化，具体程度未验证。

## 攻击链与解题流程

### Step 1 枚举端点与接口面

**目的**：先确定「有没有 RPC 面」，再谈调用哪个接口，避免拿 UUID 盲试。

**命令**：

```powershell
Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -eq 135}
netsh interface ipv4 show tcpconnections | Select-String ':135'
```

```powershell
python rpcdump.py -p 135 <host> > dump.txt
python rpc_inventory.py dump.txt        # 汇总，见「工具与脚本模板」
```

**失败分支**：135 无监听 → 目标可能只提供 `ncalrpc` 或 `ncacn_np`，改查命名管道 `\\.\pipe\` 与本地端点；`rpcdump` 超时 → 防火墙拦或 epmapper 被限制，改用 `ncacn_np` 试 `\pipe\epmapper`。

### Step 2 绑定并验证接口真实存在

**目的**：区分「UUID 存在」与「接口可调用」，这两件事在 RPC 里是两回事。

**命令**：

```c
RPC_WSTR uuid = (RPC_WSTR)L"<interface-uuid>";   // 从枚举结果里取，不要猜
RPC_BINDING_HANDLE h = NULL;
RpcStringBindingComposeW(NULL, (RPC_WSTR)L"ncacn_ip_tcp", (RPC_WSTR)L"<host>",
                         (RPC_WSTR)L"<endpoint>", NULL, &str);
RpcBindingFromStringBindingW(str, &h);
status = RpcMgmtInqIfIds(h, &vec);      // 客户端句柄会失败，见下文
```

**失败分支**：`RPC_S_INVALID_BINDING` → 用的是客户端句柄，`RpcMgmtInqIfIds` 需要 server-side 句柄；`RPC_S_PROTSEQ_NOT_SUPPORTED` → 协议序列不匹配（该端点只支持 `ncacn_np`）；`EPT_S_NOT_REGISTERED` → 端点解析失败，接口未注册到 epmapper，需直接指定 endpoint。

### Step 3 判定执行宿主：谁会真的跑代码

**目的**：把「哪个进程注册了这个接口」钉死，这是整条分析链的落点。

**命令**：

```powershell
Get-Process | Where-Object { $_.Modules.ModuleName -contains 'rpcrt4.dll' } |
  Select-Object Id,ProcessName,SessionId
Get-NetTCPConnection -State Listen | Where-Object {$_.LocalPort -gt 1024} |
  Select-Object LocalAddress,LocalPort,OwningProcess
```

```powershell
handle64.exe -p <pid> -a | Select-String -Pattern 'ALPC'
```

**失败分支**：监听端口归属进程与预期不符 → DCOM 场景下执行点在 `DllHost.exe`，按 `AppID` 回查；找不到持有端点的进程 → 走 `ncalrpc`，端点不在 TCP 表里，改用 ALPC 句柄与对象命名空间排查（见 `knowledge/reverse-alpc-injection.md`）。

### Step 4 触发调用并观察

**目的**：确认请求真的被目标进程的 worker 处理，而不是被中间层吃掉。

**命令**：

```powershell
wpr -start rpc -filemode                       # 需要对应 profile 或自定义 provider
logman create trace rpctrace -p "Microsoft-Windows-RPC" 0xffff -o rpc.etl -ets
```

```c
// 最小调用：先只做 bind，不发 request，确认绑定与认证都过
status = RpcBind(h, 0, 0, vec, NULL);
```

**失败分支**：`RPC_S_ACCESS_DENIED` → 认证级别或安全回调拒了，降级/升级 `RpcBindingSetAuthInfo` 后重试；绑定成功但 request 超时 → 服务端 worker 没起来（`RpcServerListen` 未调用）或接口只支持 `ncalrpc`；`ncalrpc` 目标时抓包全空属正常，改用进程侧观察。

### Step 5 结果验证与基线清理

**目的**：把「发生了」变成可复述的证据，并停掉所有采集会话。

**命令**：

```powershell
wevtutil gl Microsoft-Windows-RPC            # 先确认通道存在与启用
Get-WinEvent -LogName 'Microsoft-Windows-DistributedCOM' -MaxEvents 10 -ErrorAction SilentlyContinue
logman stop rpctrace -ets
```

**失败分支**：通道不存在 → 只能依赖抓包与进程侧证据，记录「该层不可见」而不是「无发生」；`logman stop` 报会话不存在 → 可能已被 `wpr -cancel` 清理，检查 `logman query -ets` 列表。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| `ncalrpc` 本地端点 | 同机、同会话 | 无网络流量，走 ALPC | 抓包全不可见，只能进程侧观察 |
| `ncacn_np` 命名管道 | 管道可访问 | 用一个管道承载多接口 | 管道 ACL 与模拟是额外约束 |
| `ncacn_ip_tcp` 直连动态端点 | 已知端点号 | 跳过 epmapper | 端点号随服务重启变化 |
| 经 epmapper 解析 | 只知接口 UUID | 标准流程，多一次 135 往返 | 135 查询是最显眼的信号 |
| 匿名 bind 试探 | 接口允许无认证 | 无需凭据即可判存在性 | 现代系统接口普遍拒绝 |
| 带认证的 bind（协商/包完整性） | 接口要求认证 | 需要可用凭据 | 凭据使用会被记录 |
| DCOM 激活 | 需要 COM 对象而非裸接口 | 执行点由激活配置决定 | 端口动态，激活审计可覆盖 |
| 异步/回调接口 | 接口定义含 callback | 服务端反向调用你的端点 | 需要你侧可被回连 |
| 横向：跨主机 MSRPC | 网络可达且端口放行 | 同一套 API，换 host | 防火墙与横向检测最关注这条 |
| 本地进程内枚举后转投递 | 已在目标内有执行面 | 枚举与调用同一进程 | 已越过前置门槛，价值在于隐蔽 |

## 工具与脚本模板

- **Impacket `rpcdump.py`**：`python rpcdump.py -p 135 <host>`，枚举 epmapper 上的接口与端点，最常用的第一手材料。
- **Impacket `rpcmap.py`**：按接口探测绑定结果，适合判断「接口存在但调不动」的具体错误码。
- **Samba `rpcclient`**：`rpcclient -U "" -N <host>`，对 `ncacn_np` 上的接口做交互式验证。
- **RpcView**：图形化查看**运行中进程**注册的接口表；它通过向目标注入 stub 实现枚举，所以能进入受保护进程以外的大部分目标。
- **API Monitor**：抓 `RpcServerRegisterIf*`、`RpcServerUseProtseqEp`、`RpcMgmtInqIfIds` 的调用序，直接看清注册与监听。
- **WinDbg**：对 `rpcrt4!NdrServerCall2` / `RPCRT4!I_RpcSend` 下断点，定位请求落在哪个线程。
- **Process Monitor**：看 `\\.\pipe\` 访问与 `Device\NamedPipe` 事件，`ncacn_np` 路线最有用。
- **ETW（`logman` / `wpr`）**：`logman create trace ... -p "Microsoft-Windows-RPC" 0xffff`，采集后需自行解析 ETL。
- **`wevtutil`**：确认 `Microsoft-Windows-RPC` 通道是否存在、是否启用——这是判断「日志为空」是否有意义的前置。
- **Wireshark**：过滤 `dcerpc`，能直接看 `bind`/`bind_ack`/`request` 的 UUID、opnum 与结果码。
- **Volatility 3**：`vol -f mem.raw windows.dlllist --pid <pid>` 找加载 rpcrt4 的进程，配合 `windows.handles` 找本地端点。
- **Python（下面脚本）**：解析 `rpcdump` 输出，产出接口清单与「网络面/本地面」分布。

```python
#!/usr/bin/env python3
"""体检：解析 Impacket rpcdump.py 的输出，产出一份接口清单与可见性统计。

用法：python rpc_inventory.py dump.txt
只读：纯文本解析，不发起任何连接。
rpcdump 的输出在不同版本/目标上字段顺序会变，因此按「键: 值」逐行归并，
而不是按固定行号取字段。
"""
import re
import sys
from collections import OrderedDict

FIELD = re.compile(r"^\s*(Protocol|Provider|UUID|Annotation|Endpoint|Binding)\s*:\s*(.*)$", re.IGNORECASE)


def parse(path):
    """归并成 [{protocol, uuid, endpoint, annotation}...]，遇到 UUID 开新条。"""
    records, cur = [], None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = FIELD.match(line)
        if not m:
            continue
        key, val = m.group(1).lower(), m.group(2).strip()
        if key == "uuid":
            cur = OrderedDict(protocol="", uuid=val, endpoint="", annotation="")
            records.append(cur)
            continue
        if cur is None:
            continue
        if key == "protocol":
            cur["protocol"] = val
        elif key == "endpoint":
            cur["endpoint"] = val
        elif key == "annotation":
            cur["annotation"] = val
    return records


def main(path):
    recs = parse(path)
    if not recs:
        sys.exit("未解析到任何 UUID，检查 dump 是否为 rpcdump 的文本输出")
    net = [r for r in recs if r["protocol"].startswith("ncacn_")]
    local = [r for r in recs if r["protocol"].startswith("ncalrpc") or r["protocol"] == ""]
    print(f"接口条目 {len(recs)} 个：网络面 {len(net)}，本地面/未知 {len(local)}\n")
    print(f"{'Protocol':<16}{'Endpoint':<14}{'UUID'}")
    for r in recs:
        print(f"{(r['protocol'] or '-'):<16}{(r['endpoint'] or '-'):<14}{r['uuid']}")
    if local:
        print(f"\n注意：{len(local)} 个条目走本地面，抓包不可见，需转进程侧观察。")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python rpc_inventory.py dump.txt")
    main(sys.argv[1])
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 拿到 UUID 就认为能调用 | 接口存在 ≠ 可绑定，认证与安全回调是独立门槛 | 先只做 `RpcBind` 不发 request，看返回码 |
| `RpcMgmtInqIfIds` 返回 `RPC_S_INVALID_BINDING` | 传的是客户端绑定句柄 | 换 `RpcServerUseProtseqEp` 得到的 server-side 句柄 |
| 135 通但调用报端点未注册 | 接口只注册到 epmapper 之外，或服务未 `RpcServerListen` | 直接指定 endpoint 再 bind 一次对照 |
| 服务端进程里看不到 worker 线程 | adapter 尚未激活，或接口只分配给其它 endpoint | 检查 `RpcServerInterfaceGroupActivate` 的返回值 |
| DCOM 调用在 `DllHost.exe` 里执行 | 激活配置指向代理宿主，不是你的目标进程 | 查 `HKCR\AppID` 的 `LocalService`/`RunAs` |
| RPC 日志为空就断言没发生 | 通道默认未启用 | `wevtutil gl Microsoft-Windows-RPC`，不存在则结论作废 |
| 32 位客户端调 64 位服务端崩溃 | stub 与结构体对齐不一致 | 核对两侧 IDL 与 `#pragma pack`，或统一架构复现 |
| `ncalrpc` 目标抓不到包 | 本地 RPC 走 ALPC，不产生网络流量 | 用句柄/对象观察或对 rpcrt4 下断点 |

## 进阶方向

1. **接口注册表的跨进程读取**：rpcrt4 在进程内的接口表结构未见公开文档化布局，RpcView 的实现方式是可参考的路径，但稳定性随版本变化，未验证。
2. **`RpcServerRegisterIf3Ex` 安全回调绕过**：回调里按 opnum 放行的接口在参数边界上的实际风险，需要逐接口分析，无通用结论。
3. **DCOM 激活的审计覆盖**：`Microsoft-Windows-DistributedCOM` 在哪些默认模板里启用、能覆盖到哪一步（激活/调用/身份），依赖组策略而非版本，未验证。
4. **`ncalrpc` 与 ALPC 端点名的对应关系**：端点名到 `\RPC Control\` 对象的映射规则能否用于无注入枚举，未验证。
5. **跨版本 stub 兼容性**：同一接口在不同 Windows 构建上的 opnum 增补情况，会影响「按老 IDL 调用新服务端」的失败码判定。

## 参考来源

- [RPC start page](https://learn.microsoft.com/en-us/windows/win32/rpc/rpc-start-page) （访问于 2026-12-14）
- [RpcMgmtInqIfIds function (rpcdce.h)](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcmgmtinqifids) （访问于 2026-12-14）
- [RpcServerRegisterIf2 function (rpcdce.h)](https://learn.microsoft.com/en-us/windows/win32/api/rpcdce/nf-rpcdce-rpcserverregisterif2) （访问于 2026-12-14）
- [MS-RPCE: Remote Procedure Call Protocol Extensions](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/) （访问于 2026-12-14）
- [fortra/impacket](https://github.com/fortra/impacket) （访问于 2026-12-14）
- [silverf0x/RpcView](https://github.com/silverf0x/RpcView) （访问于 2026-12-14）
- [DCE/RPC - Wireshark Wiki](https://wiki.wireshark.org/DCE/RPC) （访问于 2026-12-14）
- [T1021 Remote Services - MITRE ATT&CK](https://attack.mitre.org/techniques/T1021/) （访问于 2026-12-14）
