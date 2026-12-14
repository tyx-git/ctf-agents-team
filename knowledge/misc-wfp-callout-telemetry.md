---
title: "CTF Misc - WFP callout 驱动断遥测"
categories: ["misc"]
topics: ["wfp", "callout", "fwpm-layer", "bfe", "netsh-wfp"]
signals:
  - 'netsh wfp show filters 导出的 XML 出现陌生 filterKey，layerKey 为 ALE_AUTH_CONNECT_V4 且 action 为 block'
  - 'EDR 控制台显示设备离线，但本地 EDR 服务仍在运行且本地日志持续写入，说明是出站连接被拦而非服务停止'
  - '目标进程的 socket 返回 10061 或 10060，netstat -anob 里却找不到对应远端地址的已建立连接'
  - '系统上多出一个非微软签名的内核驱动，driverquery 可见但其服务键没有 InfPath，setupapi 日志也无安装记录'
  - 'netsh wfp show callouts 出现非微软 providerKey，且 applicableLayer 集中在连接授权层'
  - 'BFE 服务被停止或启动类型被改，随后所有基于 WFP 的过滤同时失效，防火墙与第三方网络管控一起失灵'
  - '只阻断 IPv4 时 IPv6 上传仍通，双栈环境下遥测部分恢复，表现为间歇性在线'
  - 'netsh wfp capture 生成的诊断包里 filter 的 weight 高于同层厂商条目，出现权重抢占'
load_when: "加载本文的条件：需要解释 EDR 在线状态与本地服务状态矛盾、从 netsh wfp 导出与 BFE 状态反推是否存在 callout 级阻断、或 CTF 给出网络过滤清单要求定位哪条规则切断了上传时。"
---

# CTF Misc - WFP callout 驱动断遥测

> **适用版本**：Windows 7–11 25H2 / Server 2008 R2–2025；WFP 用户态 API（`fwpmu.h`）与内核 API（`fwpmk.h`/`fwpsk.h`）接口稳定；`BFE` 服务自 Windows 8 起为受保护服务，无法被普通管理员停止。
> **最后更新**：2026-12-14
> **覆盖**：WFP 的 engine/layer/sublayer/callout/filter 五对象模型、层选择与阻断语义、权重与 sublayer 的裁决顺序、`netsh wfp` 三类导出与 XML 字段、BFE 与驱动签名的证据链。
> **参考**：Microsoft Learn 的 WFP 架构与 `FwpmCalloutAdd0`/`FwpmFilterAdd0`/`netsh wfp` 文档、WDK 的 WFP callout 驱动章节、公开的 WFP 攻防研究。
> **边界**：与 `knowledge/misc-windows-edr-telemetry.md` 的分工：它讲用户态的 ETW、WMI、事件日志这些遥测源如何被降级；本文讲内核网络栈里的过滤点如何让「数据根本发不出去」，两者是不同层的缺口。与 `knowledge/misc-network-pentest.md` 的分工：它讲协议与端口层面的攻防，本文只讲主机侧 WFP 对象。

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

1. **在线状态与本地状态矛盾**：控制台显示离线，但 `Get-Service` 里 EDR 服务为 `Running`、本地日志仍在增长，且 `Get-NetTCPConnection` 看不到到厂商端点的连接。
2. **连接被拒而非超时**：目标进程 socket 返回 `10061`（`WSAECONNREFUSED`）说明栈里有人主动拒绝；返回 `10060`（`WSAETIMEDOUT`）说明包被丢弃；两者指向不同的阻断层。
3. **导出里有陌生 filter**：`netsh wfp show filters` 生成的 `wfp_filters.xml` 中出现 `filterKey` 不在基线清单内、`layerKey` 为 `ALE_AUTH_CONNECT_V4`、`action.type` 为 `FWP_ACTION_BLOCK` 的条目。
4. **陌生 provider/callout**：`netsh wfp show callouts` 的 `wfp_callouts.xml` 里 `providerKey` 与已知安全产品不符，且 `applicableLayer` 指向连接授权层。
5. **驱动侧证据**：`driverquery /v` 多出一个内核驱动，`sc qc <name>` 显示 `TYPE: 1 KERNEL_DRIVER`、`START_TYPE: 0 BOOT_START`，但服务键没有 `InfPath`，`setupapi.dev.log` 也无记录。
6. **BFE 状态异常**：`sc query BFE` 为 `STOPPED`，此时 `netsh wfp show state` 报错，且防火墙、第三方网络管控一起失效——这是「一刀切」而非「精准阻断」的特征。
7. **双栈不对称**：只阻断 `_V4` 层时，`Test-NetConnection -ComputerName <endpoint> -Port 443` 走 IPv6 仍成功，表现为间歇性在线。
8. **权重抢占**：`wfp_filters.xml` 里可疑 filter 的 `weight` 高于同 sublayer 的厂商条目，说明是按权重排在前面而不是靠 sublayer 提升。
9. **会话级残留**：`netsh wfp show state` 的 `session` 列表出现 `FWPM_SESSION_FLAG_DYNAMIC` 的会话，进程退出后其 filter 应自动消失，残留说明会话未正常关闭。
10. **ETW 缺失**：`Microsoft-Windows-WFP` 提供程序被禁用或日志无记录，但网络行为明显异常，属「关证据 + 改行为」的组合。

## 核心知识点

### 五个对象：engine、layer、sublayer、callout、filter

WFP 的配置全由这五类对象组成，理解它们的引用关系才能读懂导出文件：

- **engine**：由 `FwpmEngineOpen0` 打开的会话句柄，携带 `FWPM_SESSION0`。`FWPM_SESSION_FLAG_DYNAMIC` 决定会话关闭时其创建的对象是否自动删除——这是「临时投放、进程退出即消失」的关键开关。
- **layer**：网络栈上的固定挂载点，如 `FWPM_LAYER_ALE_AUTH_CONNECT_V4`、`FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4`、`FWPM_LAYER_STREAM_V4`、`FWPM_LAYER_OUTBOUND_TRANSPORT_V4`。层由系统预定义，不能自建。
- **sublayer**：层内的分组，带 `weight`（UINT16）。同一层内先比 sublayer 权重，再比 filter 权重。
- **callout**：一段分类逻辑。内核侧由 `FwpsCalloutRegister0` 注册到驱动，再由 `FwpmCalloutAdd0` 把 `FWPM_CALLOUT0`（含 `calloutKey`、`applicableLayer`）登记进 BFE。用户态 callout 自 Windows 7 起支持，可用的层受限，注册路径与内核不同，以 `FwpmCalloutAdd0` 文档的 Remarks 为准。
- **filter**：真正生效的规则。`FwpmFilterAdd0` 提交 `FWPM_FILTER0`，把 `layerKey`、`subLayerKey`、`weight`、`action`、`filterCondition` 绑在一起。

调用顺序上，一个 filter 的 `action.type` 取 `FWP_ACTION_CALLOUT_TERMINATING` 时才会调用 callout 的分类函数并由它给出裁决；取 `FWP_ACTION_CALLOUT_INSPECTION` 时只能观测不能阻断，取 `FWP_ACTION_BLOCK`/`FWP_ACTION_PERMIT` 时直接由引擎裁决、不调 callout。

### 层选择：在哪个 FWPM_LAYER_* 才能阻断

层决定了「能看到什么」与「能不能阻断」，选错层是最常见的「规则加了但不生效」原因：

| 层 | 时机 | 能否阻断 | 典型可见字段 |
| --- | --- | --- | --- |
| `FWPM_LAYER_ALE_AUTH_CONNECT_V4` | 连接建立前的授权 | 能 | `ALE_APP_ID`（进程路径）、`IP_REMOTE_ADDRESS`、`IP_REMOTE_PORT` |
| `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4` | 入站连接授权 | 能 | 本地端口、远端地址 |
| `FWPM_LAYER_ALE_FLOW_ESTABLISHED_V4` | 流已建立 | 不能（只观测） | 五元组、方向 |
| `FWPM_LAYER_STREAM_V4` | 流数据 | 能（可丢数据） | 流上下文、数据段 |
| `FWPM_LAYER_DATAGRAM_DATA_V4` | UDP 数据报 | 能 | 数据报元数据 |
| `FWPM_LAYER_OUTBOUND_TRANSPORT_V4` | 传输层出站 | 能 | 本地/远端地址与端口 |

要点：

- 只有 `ALE_AUTH_CONNECT` 层能在「连接还没建」时阻断，效果最干净：对端看不到 SYN，本地进程拿到 `WSAECONNREFUSED` 或超时。
- `FLOW_ESTABLISHED` 只用于观测，在这里写 block 不会生效，是典型误用。
- 阻断 UDP 的 DNS 查询（53 端口）属于另一条思路：让 EDR 解析不到厂商域名，效果是「连接超时」而非「连接被拒」。
- 双栈环境必须同时处理 `_V4` 与 `_V6`，只挂 V4 会留下 IPv6 通道。

### 权重与 sublayer：为什么 block 会被 permit 覆盖

裁决不是「谁先添加谁生效」，而是按权重排序后逐条匹配：

1. 同一层内先比 **sublayer weight**，高的 sublayer 先匹配。
2. 同一 sublayer 内比 **filter weight**。`FWP_VALUE0` 可以是 `FWP_UINT8`（0–15）或 `FWP_UINT64`（0–2^64-1），两种表示不能混比。
3. 第一个匹配且产生「终止性裁决」的 filter 决定结果；`FWP_ACTION_PERMIT` 若不带 `FWP_ACTION_FLAG_TERMINATING`，只是「不拦」而非「终局放行」，后续 filter 仍可拦。
4. callout 返回的 `FWPS_CLASSIFY_OUT0` 必须清掉 `rights & FWPS_RIGHT_ACTION_WRITE`，否则引擎会认为还有后续裁决者，你的 block 会被后续 permit 覆盖。

第 4 条是最容易踩的坑：很多「规则加了但不生效」实际是 `rights` 没清。清位之后，callout 的 `actionType = FWP_ACTION_BLOCK` 才是终局。

对 EDR 对抗而言，权重竞争意味着：安全产品可以给自己注册一条高权重 permit filter，把发往厂商端点的流量放行，从而绕过同层低权重的 block。2023–2026 的产品普遍这么做，所以「精准拦某个 IP」的成功率在下降，「按进程整体断网」反而更稳。

### netsh 与 XML 取证锚点

`netsh wfp` 是唯一免开发就能读出 WFP 全量状态的工具，三类导出对应三类对象：

- `netsh wfp show filters`：生成 `wfp_filters.xml`，含每个 filter 的 `filterKey`、`displayData`、`layerKey`、`subLayerKey`、`weight`、`action`、`filterCondition`、`providerKey`。
- `netsh wfp show callouts`：生成 `wfp_callouts.xml`，含 `calloutKey`、`applicableLayer`、`providerKey`、`flags`。
- `netsh wfp show state`：生成 `wfp_state.xml`，含当前 session 列表、provider、sublayer 与统计计数。
- `netsh wfp capture start` / `stop`：生成诊断 cab，内含上述 XML 与运行时快照，适合离线分析。

读 XML 的优先顺序：先看 `layerKey` 是否是「能阻断的层」，再看 `action.type` 是否 block，再看 `weight` 与 `subLayerKey` 判断是否被更高权重放行，最后看 `providerKey` 归属哪个厂商。四步走完，基本能定位「谁在拦」或「谁在放行」。

BFE 的证据面：`sc qc BFE` 的 `START_TYPE`、`sc query BFE` 的 `STATE`、`mpssvc` 的依赖关系。BFE 停止时所有 WFP 对象失效，防火墙与第三方网络管控同时失灵，这种「全灭」形态与精准 callout 阻断有本质区别。

### 时效性：当前版本窗口与失效分层

| 分层 | 状态 | 说明 |
| --- | --- | --- |
| L1 内核 callout + ALE_AUTH_CONNECT 阻断 | 仍然成立 | Windows 7 至 11 25H2 行为一致；需要能加载的驱动，见 L3 |
| L2 用户态 callout | 条件可用 | 自 Windows 7 起支持，可用层受限且需要管理员；2024 年后部分安全产品会监控用户态 `FwpmCalloutAdd0` 调用 |
| L3 驱动签名门槛 | 窗口收窄 | Windows 11 22H2 起新装机型默认 HVCI，未通过 WHQL 的 callout 驱动在加载阶段被拒（`0xC0000428`/`577`），需测试签名并关内存完整性 |
| L4 停 BFE 一刀切 | 已失效 | Windows 8 起 BFE 为受保护服务，`sc stop BFE` 返回 5（拒绝访问）；只能靠驱动在栈内阻断，不能停服务 |
| L5 精准按远端 IP 拦 | 窗口收窄 | 2023–2026 的 EDR 用高权重 permit filter 与多区域端点对抗；按 IP 拦的成功率随产品更新下降 |
| L6 按进程路径整体断网 | 仍然成立 | `ALE_APP_ID` 匹配进程映像路径，权重竞争空间小，效果稳定但行为特征明显 |
| 仅历史题 | TDI 过滤驱动 / `ipfltdrv` | Windows Vista 后逐步废弃，Windows 8 起不再支持；老样本里的 `\Device\Ip` 挂钩属历史形态 |

判断顺序：先确认 BFE 在跑（否则一切 WFP 结论无意义），再看目标是否开 HVCI（决定驱动能否加载），最后看厂商是否注册了高权重 permit（决定按 IP 拦是否有效）。

### 能力边界与 CTF 出题面

- **能**：在连接授权层按进程/地址/端口阻断出站；在流层丢数据段；让对端看不到任何握手包；对 UDP 与 ICMP 同样适用。
- **不能**：阻断已经建立的连接上的在途数据（除非在 `STREAM` 层丢包）；阻止 EDR 通过内核自有路径绕过某些层；在 BFE 停止时做任何事；影响不经 IP 栈的通道（如某些带外管理）。
- **副作用**：阻断后本地进程通常立即拿到错误，`netstat` 里看不到 `SYN_SENT` 残留；如果只丢包不拒绝，会留下超时重试的长尾，行为差异明显。

典型出题面：给一份 `wfp_filters.xml` 与 `wfp_callouts.xml`，问「哪条规则切断了上传、为什么同层的 permit 没生效」；或给「控制台离线但服务在跑」的现象，要求区分是服务停止、DNS 失败还是连接被拒；或给一个 callout 驱动二进制，要求从 `FWPS_CALLOUT0` 的 `classifyFn` 反推它拦了哪个层的哪些条件。

## 攻击链与解题流程

### Step 1 侦察：确认 BFE、现有 filter 与网络行为

**目的**：确定 WFP 引擎可用，并采集「谁在管网络」的基线，避免把厂商规则误判为攻击。

**命令**：

```cmd
sc query BFE
netsh wfp show state
netsh wfp show filters
```

```powershell
Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
  Where-Object { $_.RemotePort -eq 443 } |
  Select-Object -First 10 LocalPort, RemoteAddress, OwningProcess
Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match 'wfp|netio|bfe' } |
  Select-Object Name, State, StartMode
```

**失败分支**：

- `sc query BFE` 为 `STOPPED`：WFP 不可用，任何 filter 都不生效，先 `sc start BFE`（受保护服务可能返回 5，需重启恢复）。
- `netsh wfp show filters` 报「找不到元素」：当前目录不可写或引擎未初始化，换到 `C:\Windows\Temp` 再执行。
- `Get-NetTCPConnection` 无输出但网络正常：可能是 WFP 层已阻断导致没有 Established 状态，转 Step 4 从进程侧验证。

### Step 2 选层与匹配条件

**目的**：确定在哪个层、按什么条件匹配，才能既阻断目标又不误伤自身。

**命令**：

```powershell
# 只读：从现有导出里看目标层已有哪些规则
$xml = [xml](Get-Content '.\wfp_filters.xml')
$xml.wfpfilter | Where-Object { $_.layerKey -like '*ALE_AUTH_CONNECT_V4*' } |
  Select-Object filterKey, displayData, weight, @{n='action';e={$_.action.type}}
```

**失败分支**：

- 目标层没有任何规则：该层可能未被任何组件使用，确认名字拼写（`ALE_AUTH_CONNECT_V4` 与 `ALE_AUTH_CONNECT_V6` 是两层）。
- 匹配条件用 `ALE_APP_ID` 但拿不到进程路径：该字段只在部分层可用，改用 `IP_REMOTE_ADDR`/端口组合。
- 想拦域名但只有 IP 条件：WFP 不解析域名，必须先解析再按 IP 拦，或改在 DNS 层阻断。

### Step 3 注册 callout 与 filter

**目的**：把分类逻辑挂到目标层，并产生可被 `netsh` 读到的对象。

**命令**：

```text
# 结构提示，不提供可直接编译的完整驱动代码
DriverEntry:
  FwpsCalloutRegister0(DeviceObject, &g_Callout, &g_CalloutId)
  FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine)
  FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL)      # calloutKey + applicableLayer
  FwpmFilterAdd0(g_Engine, &filter, NULL, &g_FilterId) # layerKey + subLayerKey + weight + action
```

```powershell
# 只读验证：新对象是否出现在导出里
netsh wfp show callouts
netsh wfp show filters
```

**失败分支**：

- `FwpmCalloutAdd0` 返回 `0x80320009`（`FWP_E_ALREADY_EXISTS`）：`calloutKey` 与已有对象冲突，换 GUID。
- `FwpmFilterAdd0` 返回 `0x8032000C`（`FWP_E_WRONG_SESSION`）：engine handle 来自另一个会话，重新 `FwpmEngineOpen0` 后一次提交。
- 返回 `0x8032002C`（`FWP_E_INCOMPATIBLE_LAYER`，以 `fwerr.h` 为准）：`applicableLayer` 与 filter 的 `layerKey` 不一致，二者必须指向同一层。

### Step 4 验证阻断效果与错误码

**目的**：区分「连接被拒」「超时」「DNS 失败」三种结果，确认阻断发生在预期的层。

**命令**：

```powershell
Test-NetConnection -ComputerName '<endpoint>' -Port 443 -InformationLevel Detailed
Get-NetTCPConnection -RemotePort 443 -ErrorAction SilentlyContinue |
  Select-Object State, RemoteAddress, OwningProcess
```

```powershell
# 从目标进程侧看：连接失败的错误码决定了阻断层
$c = New-Object System.Net.Sockets.TcpClient
try { $c.Connect('<endpoint>', 443) } catch { $_.Exception.InnerException.SocketErrorCode }
```

**失败分支**：

- 返回 `ConnectionRefused`（10061）：block 在 `ALE_AUTH_CONNECT` 生效，属预期；若期望「静默丢包」，改在 `OUTBOUND_TRANSPORT` 层丢弃。
- 返回 `TimedOut`（10060）：包被丢弃而非拒绝，检查是否只写了 inspect 型 callout 而没有 block。
- 完全连得上：filter 权重不足被 permit 覆盖，回 `wfp_filters.xml` 比对 `weight` 与 `subLayerKey`。
- 只有 IPv4 失败：补 `_V6` 层的对应规则。

### Step 5 清理与痕迹对账

**目的**：删除对象、卸载驱动，并列出无法消除的痕迹。

**命令**：

```text
# 结构提示：按 id 删除，顺序与添加相反
FwpmFilterDeleteById0(g_Engine, g_FilterId)
FwpmCalloutDeleteById0(g_Engine, g_CalloutId)
FwpmEngineClose0(g_Engine)
FwpsCalloutUnregisterById0(g_CalloutId)
```

```powershell
netsh wfp show filters
netsh wfp show state
Get-WinEvent -ListProvider '*WFP*' -ErrorAction SilentlyContinue | Select-Object Name
```

**失败分支**：

- 删除后 filter 仍在导出里：对象属于 persistent 会话（未置 `FWPM_SESSION_FLAG_DYNAMIC`），需按 id 显式删除或重启 BFE。
- 驱动卸载失败：仍有 filter 引用该 callout，先删 filter 再 `FwpsCalloutUnregisterById0`。
- 事件提供程序不存在：改用 `netsh wfp capture` 的诊断包作为行为证据，不要断言「没有日志就没事」。

## 常见变体与绕过

### 变体 1：只阻断 ALE_AUTH_CONNECT_V4

最直接的形态：连接建立前拒绝，进程立刻拿到错误。机制差异：对端完全看不到握手。检测差异：`wfp_filters.xml` 里该层新增 block 条目，且 `netstat` 无 `SYN_SENT` 残留。

### 变体 2：用 INSPECTION 型 callout 只观测

`action.type` 取 `FWP_ACTION_CALLOUT_INSPECTION`，只记录不阻断。机制差异：可用于测绘 EDR 的端点与上报节奏，不改变行为。检测差异：无连接失败现象，只有 callout 注册记录，取证难度更高。

### 变体 3：提高 sublayer 权重抢占

自建 sublayer 并给高 `weight`，让自家 filter 先于厂商规则匹配。机制差异：不必知道对方的具体规则即可压制。检测差异：`wfp_filters.xml` 出现陌生 sublayer 且权重高于系统默认层。

### 变体 4：按远端地址段阻断

按 EDR 的多个区域端点做地址段匹配。机制差异：覆盖多端点，规则数量可控。检测差异：厂商更新端点后失效，表现为「阻断一段时间后恢复在线」。

### 变体 5：按 ALE_APP_ID 阻断整个进程

匹配进程映像路径，对该进程的所有出站连接阻断。机制差异：不依赖端点清单，权重竞争空间小。检测差异：该进程完全失去网络，行为特征极强，`netstat` 里该 PID 无任何外联。

### 变体 6：阻断 DNS 而非阻断连接

在 53 端口上丢弃查询，让 EDR 解析不到厂商域名。机制差异：错误表现为解析失败而非连接被拒。检测差异：`Resolve-DnsName` 超时，但直连 IP 仍可通，是识别该手法的关键对照。

### 变体 7：在 STREAM 层丢数据段

连接能建立，但在流层丢弃上传数据。机制差异：握手正常、上传卡住，最难与网络质量区分。检测差异：`FLOW_ESTABLISHED` 有记录但无后续数据事件，`wfp_filters.xml` 里规则在 `STREAM_V4` 层。

### 变体 8：借 Windows 防火墙规则代替驱动

用 `netsh advfirewall` 或 `New-NetFirewallRule` 加出站阻断。机制差异：无需驱动与签名，落地门槛最低。检测差异：规则出现在防火墙策略里，`Get-NetFirewallRule` 一目了然，且 `wfp_filters.xml` 能看到对应 filter 但无自定义 callout。

### 变体 9：动态会话让规则随进程消失

`FWPM_SESSION_FLAG_DYNAMIC` + 短生命周期宿主进程。机制差异：进程退出即清理，静态检查几乎无残留。检测差异：只能靠 `wfp_state.xml` 的 session 列表与短时间窗口的行为异常。

### 变体 10：只拦 IPv4 留 IPv6 通道

刻意只处理 `_V4`，让双栈下的 IPv6 保持可用。机制差异：既可断主通道又可保留回连能力。检测差异：`Test-NetConnection` 对同一端点 IPv4 失败、IPv6 成功，是极强的矛盾点。

## 工具与脚本模板

1. **netsh wfp**：`show filters`、`show callouts`、`show state`、`capture start/stop`；导出文件名固定，注意当前目录。
2. **WDK WFP callout 示例**：官方示例工程是最小骨架的对照基准，含 `FwpsCalloutRegister0` 与 classify 回调的完整流程。
3. **WinDbg**：`lm` 定位 callout 驱动、`!drvobj` 看驱动对象，配合 `fwpsk`/`fwpmk` 符号读结构。
4. **Process Monitor**：过滤 `Operation is Load Image` 抓驱动加载，`RegSetValue` 抓服务键写入。
5. **TCPView / netstat -anob**：看连接态与归属进程，区分「无连接」与「连接失败」。
6. **Wireshark**：抓包确认是否有 SYN 发出、是否收到 RST，定位阻断发生在本地还是链路。
7. **sc.exe / driverquery**：`sc qc BFE`、`sc qc <driver>`、`driverquery /v` 看服务与驱动状态。
8. **sigcheck**：校验 callout 驱动签名，区分厂商产品与自签样本。
9. **infverif.exe**（WDK）：校验驱动 INF 的 `AddService` 与组别声明。
10. **API Monitor**：观察用户态 `FwpmEngineOpen0`/`FwpmFilterAdd0` 调用，抓到「谁在改 WFP」。
11. **Get-NetFirewallRule**：排除「其实是防火墙规则而非 callout」这一最常见误判。
12. **只读核查脚本**（PowerShell，仅采集与统计）：

```powershell
# 只读：导出 WFP 状态并统计层/动作/权重分布，附 BFE 与第三方驱动
$out = Join-Path $env:TEMP 'wfp-audit'
New-Item -ItemType Directory $out -Force | Out-Null
Push-Location $out
try {
  netsh wfp show state   | Out-Null
  netsh wfp show filters | Out-Null
  netsh wfp show callouts| Out-Null

  if (Test-Path '.\wfp_filters.xml') {
    $x = [xml](Get-Content '.\wfp_filters.xml')
    $x.wfpfilter |
      Group-Object { $_.layerKey } |
      Sort-Object Count -Descending |
      Select-Object -First 10 Count, Name
    '== 同层最高权重条目 =='
    $x.wfpfilter | Sort-Object { [double]$_.weight } -Descending |
      Select-Object -First 5 displayData, layerKey, weight, @{n='action';e={$_.action.type}}
  }

  '== BFE =='
  sc.exe query BFE

  '== 非微软签名的网络类驱动 =='
  Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue |
    Where-Object { $_.PathName -match '\.sys$' } |
    ForEach-Object {
      $p = $_.PathName -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\"
      if (Test-Path $p) {
        $s = Get-AuthenticodeSignature $p
        if ($s.SignerCertificate -and $s.SignerCertificate.Subject -notmatch 'Microsoft') {
          [pscustomobject]@{ Name = $_.Name; State = $_.State; Signer = $s.SignerCertificate.Subject }
        }
      }
    } | Select-Object -First 20
}
finally { Pop-Location }
```

> 脚本只调用 `netsh wfp show` 三类只读导出、`sc query` 与签名查询；不添加/删除 filter，不改 BFE，可直接在 CTF 取证阶段跑并把 `wfp-audit` 目录整体带走。

## 易错点与验证

| 易错点 | 现象 | 根因 | 验证方式 |
| --- | --- | --- | --- |
| 在有 `FLOW_ESTABLISHED` 层写 block | 规则可见但流量不受影响 | 该层只用于观测，不支持阻断 | 换到 `ALE_AUTH_CONNECT` 层后重测 |
| 忘记清 `FWPS_RIGHT_ACTION_WRITE` | callout 返回 block 但连接仍成功 | 引擎认为还有后续裁决者 | 在 classify 里清 `rights` 位后复测 |
| 权重低于厂商 permit | 精准按 IP 拦偶尔失效 | 厂商注册了高权重放行规则 | 比对 `wfp_filters.xml` 的 weight 与 subLayerKey |
| 只处理 IPv4 | 双栈下间歇性在线 | `_V4` 与 `_V6` 是两层 | 用 IPv6 地址单独测试连通性 |
| 停 BFE 想一刀切 | `sc stop BFE` 返回 5 | Windows 8 起 BFE 为受保护服务 | `sc qc BFE` 看启动类型与保护状态 |
| 把防火墙规则当 callout | 找到阻断却无自定义驱动 | 规则来自 `mpssvc` 而非 callout | `Get-NetFirewallRule` 对照 `wfp_callouts.xml` |
| 阻断后驱动卸载失败 | `FwpsCalloutUnregisterById0` 返回错误 | filter 仍引用 callout | 先删 filter 再反注册 callout |
| 误判超时为拦截 | 现象是 `10060` 而非 `10061` | 包被丢弃而非主动拒绝 | 抓包看是否有 RST 回应 |

## 进阶方向

- **WFP 对象关系图**：写一个枚举器把 `provider → sublayer → filter → callout` 的引用关系画成图，用于快速定位「谁放行了谁」。
- **权重竞争实验**：构造高低权重的 permit/block 组合，系统化测出裁决顺序，验证「sublayer 权重优先于 filter 权重」。
- **用户态 callout 的可用层**：逐个层测试用户态注册的可行性，形成「层 → 内核/用户态」对照表。
- **ETW 与 WFP 交叉**：接 `Microsoft-Windows-WFP` 与 `Microsoft-Windows-Kernel-Network`，对比「filter 命中」与「实际丢包」的时间差。
- **与 EDR 遥测降级的组合**：把本文的连接层阻断与 `knowledge/misc-windows-edr-telemetry.md` 的 ETW 降级放在一起，评估「数据发不出 + 日志不记录」的双层缺口。
- **诊断包逆向**：解析 `netsh wfp capture` 生成的 cab，建立不依赖现场环境的离线 WFP 快照分析方法。

## 参考来源

- [Microsoft Learn — netsh wfp](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wfp)（访问于 2026-12-14）
- [Microsoft Learn — FwpmCalloutAdd0 function (fwpmk.h)](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpmk/nf-fwpmk-fwpmcalloutadd0)（访问于 2026-12-14）
- [Microsoft Learn — FwpmFilterAdd0 function (fwpmu.h)](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfilteradd0)（访问于 2026-12-14）
- [Microsoft Learn — FwpmEngineOpen0 function](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0)（访问于 2026-12-14）
- [Microsoft Learn — FWPM_FILTER0 structure](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_filter0)（访问于 2026-12-14）
- [Microsoft Learn — FwpsCalloutRegister0 function](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/nf-fwpsk-fwpscalloutregister0)（访问于 2026-12-14）
- [Microsoft Learn — Windows Filtering Platform callout drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/windows-filtering-platform-callout-drivers2)（访问于 2026-12-14）
- [Microsoft Learn — Windows Filtering Platform start page](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page)（访问于 2026-12-14）
