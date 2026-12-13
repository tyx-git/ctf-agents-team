---
title: "CTF Reverse - 网络配置与 DC 发现"
categories: ["reverse"]
topics:
  - "网卡、路由与 DNS 后缀判定企业内网"
  - "NetGetJoinInformation 与 DsGetDcName 的判定链"
  - "代理、PAC 与 WPAD 作为企业网旁证"
  - "沙箱 NAT 与虚拟网卡的稳定指纹"
  - "探测行为在 DNS 与流量侧的暴露"
signals:
  - "ipconfig /all 的 Connection-specific DNS Suffix 为空，Primary Dns Suffix 只有 .local 或 localdomain"
  - "NetGetJoinInformation 返回 2（NetSetupWorkgroupName），而不是 3（NetSetupDomainName）"
  - "默认网关 10.0.2.2、DNS 10.0.2.3，网卡 MAC 以 08:00:27 开头"
  - "MAC 前缀为 52:54:00、00:0C:29、00:50:56 或 00:15:5D"
  - "nltest /dsgetdc 返回 1355（域不存在）或 1722（RPC 服务器不可用）"
  - "DNS 服务器直接是 8.8.8.8、1.1.1.1 或 9.9.9.9，内网段无解析记录"
  - "路由表只有一条默认路由加一个 192.168.x 段，没有 10/8 或 172.16/12 的企业网段"
  - "dsregcmd /status 显示 AzureAdJoined 为 YES 而 DomainJoined 为 NO"
load_when: "需要判断目标是否在企业内网、是否加入域、能不能解析到域控，或者要解释「为什么 DC 发现失败」时加载本文，直接取对应小节的判定链与命令。"
---

# CTF Reverse - 网络配置与 DC 发现
> **适用版本**：Windows 10 22H2（19045）、Windows 11 23H2（22631）/ 24H2（26100）、Windows Server 2019（17763）/ 2022（20348）；域功能级以 Server 2016 起步
> **最后更新**：2026-12-14
> **覆盖**：只覆盖「从主机自身读出网络与域归属」这一侧——网卡/路由/DNS 后缀/代理/DsGetDcName/LDAP ping，以及这些探测在 DNS 日志与流量上的痕迹；不覆盖域内权限提升与横向
> **参考**：Microsoft Learn（NetGetJoinInformation / DsGetDcNameW / GetAdaptersAddresses）、MITRE ATT&CK T1016 与 T1482、Windows DNS 服务器调试日志文档
> **边界**：沙箱本体特征、典型返回值与「反沙箱决策树」的整体组织交给 `knowledge/misc-windows-sandbox-fingerprint.md`；本文只负责网络与域这一根支线，不重复该文件的分辨率、进程快照等小节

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

1. **`ipconfig /all` 里 Search List 为空、DNS 后缀只有 `.local`** → 大概率工作组主机或 Linux 网关下的沙箱，企业环境几乎一定下发 DNS 后缀 → `ipconfig /all | findstr /i "suffix dns servers gateway"`
2. **`NetGetJoinInformation` 返回 2** → `NetSetupWorkgroupName`，本机没加入域（这是权威判定，比看后缀可靠）→ 见「核心知识点」的最小代码
3. **`nltest /dsgetdc:<domain>` 返回 1355** → `ERROR_NO_SUCH_DOMAIN`：既可能是未加入域，也可能是域控制器不可达/域名拼错 → 先确认 join 状态，再 `Resolve-DnsName -Type SRV`
4. **返回 1722** → `RPC_S_SERVER_UNAVAILABLE`：DNS 解析成功但 135/389/88 不通，防火墙或分段阻碍，属于「有域但摸不到 DC」→ `Test-NetConnection <dc> -Port 389`
5. **默认网关 10.0.2.2 且 DNS 是 10.0.2.3** → VirtualBox NAT 的固定组合，几乎不可能是生产网络 → 交叉看 `Get-NetAdapter` 的 MAC 前缀是否为 `08:00:27`
6. **MAC 前缀命中 52:54:00 / 00:0C:29 / 00:50:56 / 00:15:5D** → QEMU/KVM、VMware、Hyper-V 的 OUI，虚拟化直接证据 → `Get-NetAdapter | Select Name, MacAddress`
7. **`AutoConfigURL` 为空且 WinHTTP 为 DIRECT** → 没有企业代理，企业网通常至少有 PAC 或显式代理 → `netsh winhttp show proxy` 与 `reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"`
8. **DNS 直指公共解析器** → 出网走公共 DNS 的主机多半不在企业 AD 环境，除非是企业自建的转发器伪装成该地址 → `Get-DnsClientServerAddress -AddressFamily IPv4`
9. **路由表存在 10/8 或 172.16/12 且下一跳是内网网关** → 企业内网概率高，值得继续探 AD 端口 → `route print -4` 或 `Get-NetRoute -AddressFamily IPv4`
10. **`dsregcmd /status` 显示 AzureAdJoined=YES、DomainJoined=NO** → 云加入（Entra ID）主机，没有传统 DC，`DsGetDcName` 必然失败但主机确实在企业管辖区 → 改用 `dsregcmd` 与 Intune 注册信息判断

## 核心知识点

### 三处真源：IP Helper、注册表与 WMI
同一份网络配置在不同 API 上的取值与代价都不同，选错源会得到「看起来对但过期」的结论：

| 真源 | 关键 API/键 | 拿到的字段 | 代价与可见性 |
| --- | --- | --- | --- |
| IP Helper | `GetAdaptersAddresses`（`GAA_FLAG_INCLUDE_GATEWAYS`） | 每个适配器的地址、网关、DNS、后缀 | 无特权、无网络请求，最干净 |
| 路由 | `GetIpForwardTable2` / `GetBestRoute2` | 目的前缀、下一跳、接口索引 | 无需特权，纯本地 |
| 注册表 | `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` | `Domain`、`NV Domain`、`NameServer`、`SearchList` | 只读键，可能被策略写过 |
| WMI | `Win32_NetworkAdapterConfiguration` | `DNSServerSearchOrder`、`DNSDomainSuffixSearchOrder` | 走 WMI 服务，`WMI-Activity` 日志会记录 |

`IP_ADAPTER_ADDRESSES` 是链表结构：`Next` 指向下一个适配器，`FirstDnsServerAddress` 是 `IP_ADAPTER_DNS_SERVER_ADDRESS` 链表，`FirstGatewayAddress` 只在带 `GAA_FLAG_INCLUDE_GATEWAYS` 时有效。字段偏移随 SDK 版本增加（例如 `Ipv6IfIndex`、`ZoneIndices` 的加入），**必须用结构体自带 `Length` 校验**，不要按固定偏移强转。

注册表里两个键最容易读错：`Domain` 是历史遗留的单标签后缀，GPO 与 DHCP 都可能写；`NV Domain` 是「非易失」版本，只在显式配置时存在。二者都可能残留着「机器曾经加入过、现已退域」的旧域名——这就是为什么判定必须以 `NetGetJoinInformation` 为准。

### DNS 后缀不等于域加入：两级证据
企业主机的后缀通常来自 DHCP option 15（Connection-specific）或 option 119（SearchList），而域加入状态来自 NetSetup 服务。**后缀存在不代表加入域**，退域后后缀还常被保留。

正确的两级证据链：
1. 一级：`NetGetJoinInformation` 返回 `NetSetupDomainName`，且 `pszName` 给出域名。这是本地权威状态，不依赖网络。
2. 二级：能解析该域的 SRV 记录，证明域真实存在且可达：
   - `_ldap._tcp.dc._msdcs.<domain>` → 域控定位
   - `_kerberos._tcp.<domain>` → KDC
   - `_gc._tcp.<forest>` → 全局编录

```powershell
$d = 'corp.example.com'
Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$d" -Type SRV -ErrorAction SilentlyContinue |
  Select-Object Name, NameTarget, Port
```

只满足一级 → 已加入但当前离线/隔离（典型沙箱：镜像做过 sysprep，join 状态残留）。只满足二级 → 域名可达但主机未加入（分析机常见）。两级都满足 → 真正的域内主机。

### DsGetDcName 与 LDAP ping：代价与暴露面
`DsGetDcNameW` 是「找 DC」的标准入口，返回 `DOMAIN_CONTROLLER_INFOW`（含 `DomainControllerName`、`DomainControllerAddress`、`DomainName`、`DnsForestName`、`DcSiteName`、`ClientSiteName`）。两个常用标志位：`DS_DIRECTORY_SERVICE_REQUIRED`（0x10，只接受真正的 DC 而不是任意可登录服务器）、`DS_FORCE_REDISCOVERY`（0x1，跳过缓存）。

它的内部动作比函数名复杂：先按域查 SRV 记录，再对候选 DC 发 **CLDAP ping**——一个走 UDP 389 的连接less LDAP 查询，base 为空、属性取 `netlogon`，用返回的 `DnsForestName`/`NtVer` 判断该 DC 是否真的可用。这意味着即使 `DsGetDcName` 返回失败，网络侧也已经留下了「SRV 查询 + UDP 389 数据报」两条痕迹。

代价与约束：
- 调用要求本机已加入域（或显式传目标域且能解析），未加入时典型错误是 `1355`。
- 返回的 `DomainControllerName` 默认带 `\\` 前缀（`DS_RETURN_DNS_NAME` 才是纯 DNS 名），字符串拼接时容易多出反斜杠。
- 一次调用可能连查多个候选 DC，超时设置不好会把样本卡住十几秒——这本身是沙箱侧的可疑信号。

### 代理、PAC 与 WPAD：企业网的旁证
企业网络的第三根支柱是代理，它比域名更「难伪装」：域名可以随便写注册表，代理要有真实的 PAC 服务。

三个位置都要读，因为它们互不覆盖：

| 位置 | 键/命令 | 说明 |
| --- | --- | --- |
| 每用户 WinINET | `HKCU\...\Internet Settings`：`ProxyEnable`、`ProxyServer`、`AutoConfigURL` | 交互式用户生效，系统服务不读这里 |
| 每机器策略 | `HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings` | 策略优先，`ProxySettingsPerUser=0` 时全机生效 |
| WinHTTP | `netsh winhttp show proxy` | 服务与系统组件走这条，与浏览器配置**互不同步** |

PAC 的两种分发：显式 `AutoConfigURL`（一个 HTTP 地址，读它就是一次网络请求），或 WPAD 自动发现——先查 DHCP option 252，再查 `wpad.<domain>` 与 `wpad` 这两个名字。所以「看到一条对 `wpad` 的 DNS 查询」几乎等价于「这台机器在尝试自动代理发现」，这是经典检测点。

### 探测行为的暴露：DNS 查询图与流量侧
主机侧的枚举本身可以在网络侧被完整重建，这决定了「探一下就走」并不隐蔽：

- **DNS 侧**：SRV 查询的模式极其固定（`_ldap._tcp.dc._msdcs`、`_kerberos._tcp`），Windows DNS 服务器开启调试日志后能看到查询名、客户端 IP 与时间；即使不开，递归解析器的缓存与上游日志也留痕。
- **UDP 389**：CLDAP ping 是「一个几百字节的 UDP 包到 389」，在流量里与正常 LDAP 差异明显，多数 IDS 有专门规则。
- **端口序列**：`135 → 389 → 88 → 445 → 3268` 的短时间连击，是「有人在探 AD」的教科书形状。
- **nltest 一类工具**：会同时查 SRV 并连 RPC，进程创建与网络连接两条日志可以互相对上。

反过来，防御方常用「单主机对多个域控的 SRV 查询」做狩猎规则；攻击方若只是想判「有没有域」，`NetGetJoinInformation`（纯本地）比 `DsGetDcName`（必然出网）代价低一个数量级。

### 时效性：当前版本窗口与失效分层
**依赖窗口**：`NetGetJoinInformation`、`GetAdaptersAddresses`、`GetIpForwardTable2` 在 Win10 22H2 到 Win11 24H2、Server 2019/2022 上行为一致，不受补丁影响。`DsGetDcName` 的语义也稳定，变的是「环境默认值」。

**三层状态（2026-12 视角）**：
- **原语仍成立**：读网卡/路由/DNS 后缀、`NetGetJoinInformation` 判 join 状态、MAC OUI 判虚拟化。全部本地、无网络、无特权。
- **需要额外前置条件**：`DsGetDcName` 需要已加入域且能解析 SRV；CLDAP ping 需要 UDP 389 出站；PAC 读取需要目标地址可达（否则样本会阻塞在超时上）。
- **已被默认策略封堵/仅剩检测面**：把「域探测」当隐蔽侦察已不成立——SRV 查询与 CLDAP 在 DNS 日志和流量侧都有明确指纹；企业普遍对 wpad 名字做告警。

**近 24 个月变化（2024–2026）**：
1. 混合加入成为主流：大量终端只有 Entra ID 加入（`dsregcmd` 里 `AzureAdJoined=YES`），没有可发现的 DC，「找 DC 就代表在企业内」这条假设失效。
2. NTLM 在 Windows 11 24H2 起进入弃用路线，依赖 NTLM 的探测与中继面在收敛，Kerberos/88 端口的价值上升。
3. WPAD 在企业侧被 GPO 与注册表普遍禁用，`AutoConfigURL` 为空的比例显著上升——「没有代理」不再等于「不是企业」。
4. 云上虚拟网络的默认网段（如 10.0.0.0/16）与本地企业网段重叠，单看网段判断内外网已不可靠，必须结合 DNS 后缀与 join 状态。

**结论**：网络/域探测今天仍是**高价值判据**，但必须三源交叉（join 状态 + SRV 可达 + 代理/网段），任何单一指标都能被镜像作者轻易伪造或残留。

## 攻击链与解题流程

**Step 1 · 本地网络全景，不出网**

**目的**：在不产生任何网络请求的前提下拿到网卡、地址、网关、DNS 与路由，先排掉「明显是沙箱」的可能。

**命令**：
```powershell
Get-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, IPv4DefaultGateway, DNSServer
Get-NetAdapter | Select-Object Name, MacAddress, Status, LinkSpeed
Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix, NextHop, InterfaceAlias
```

**失败分支**：`Get-NetIPConfiguration` 不可用（PowerShell 2.0/Server Core 精简）→ 退回 `ipconfig /all` 与 `route print -4`；输出为空但网卡存在 → 检查是否是 IPv6-only，改看 `Get-NetIPAddress -AddressFamily IPv6`。

**Step 2 · 判定域加入状态**

**目的**：用本地权威状态回答「这台机器属不属于某个域」，不依赖目标网络是否可达。

**命令**：
```powershell
# P/Invoke 调用 NetGetJoinInformation（只读）
Add-Type -Namespace W32 -Name Net -MemberDefinition @'
[DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
public static extern int NetGetJoinInformation(string server, out IntPtr name, out int status);
[DllImport("netapi32.dll")]
public static extern int NetApiBufferFree(IntPtr buf);
'@
$p = [IntPtr]::Zero; $st = 0
$rc = [W32.Net]::NetGetJoinInformation($null, [ref]$p, [ref]$st)
$name = [Runtime.InteropServices.Marshal]::PtrToStringUni($p)
[W32.Net]::NetApiBufferFree($p)
"rc=$rc status=$st name=$name"   # status: 2=Workgroup 3=Domain
```

**失败分支**：`rc=1722`（RPC 服务器不可用）→ `LanmanWorkstation` 服务被停，改用注册表 `HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters` 的 `DnsDomain`（可能为空）并标注为间接证据；`status=1`（Unjoined）→ 主机既不加入域也不在工作组，典型容器/精简镜像。

**Step 3 · 交叉验证 DNS 后缀与 SRV 可达性**

**目的**：区分「镜像残留的旧域名」与「真实可达的域」，避免被 sysprep 后的注册表骗。

**命令**：
```powershell
$suffix = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters').SearchList
Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$suffix" -Type SRV -ErrorAction SilentlyContinue |
  Select-Object Name, NameTarget, Port, TTL
ipconfig /displaydns | Select-String -Pattern "_ldap|_kerberos"
```

**失败分支**：SRV 查询超时 → 先 `Resolve-DnsName -Type A` 验证解析器本身可用，再判断是 DNS 被拦还是域不存在；返回 NXDOMAIN 但 join 状态为域 → 说明是离线快照，可直接判定为「已加入但隔离」。

**Step 4 · 找 DC 并量化代价**

**目的**：拿到域控地址与站点信息，同时观察一次真实调用会花多久、留下什么。

**命令**：
```powershell
# 计时版 DsGetDcName，观察一次调用是否被候选 DC 拖慢
$sw = [Diagnostics.Stopwatch]::StartNew()
nltest /dsgetdc:$suffix /force
$sw.Elapsed.TotalMilliseconds
Test-NetConnection -ComputerName $suffix -Port 389 -InformationLevel Quiet
```

**失败分支**：`1355` → 未加入域或域名错，回到 Step 2 的结论；`1722` → DNS 通但 RPC 不通，改用 UDP 389 的 CLDAP 或 88 端口继续判活；耗时 > 5 秒 → 样本侧必须做超时控制，否则在沙箱里会卡到被判定为异常行为。

**Step 5 · 输出环境判定并选路**

**目的**：把结果压成「企业域内 / 企业非域（云加入）/ 沙箱 / 未知」四档，供后续决策。

**命令**：
```powershell
[pscustomobject]@{
  JoinStatus = $st                 # 2=Workgroup 3=Domain
  Domain     = $name
  Suffix     = $suffix
  SrvOk      = [bool](Resolve-DnsName "_ldap._tcp.dc._msdcs.$name" -Type SRV -EA SilentlyContinue)
  Proxy      = (netsh winhttp show proxy) -join ' '
} | ConvertTo-Json
```

**失败分支**：`join=3` 但 SRV 不可达 → 归档为「隔离域主机」，不要当作「非域」；`join=2` 但存在企业代理与 10/8 路由 → 判为「企业非域」，这类主机往往仍能访问内网服务，后续改走代理侧探测。

## 常见变体与绕过

| 变体 | 适用条件 | 与主线的差异 | 代价/检测面 |
| --- | --- | --- | --- |
| 纯本地判定 | 完全不许出网 | 只用 `NetGetJoinInformation` + 网卡 + 路由 | 零网络痕迹，但无法区分「真域」与「残留域名」 |
| 注册表直读 | 无 PowerShell/无 netapi32 | 读 `Tcpip\Parameters` 与 `Netlogon\Parameters` | 值可能过期，需与 join 状态交叉 |
| WMI/CIM | 已有 WMI 通道 | `Win32_NetworkAdapterConfiguration` 一次拿全 | `WMI-Activity` 日志记录查询与客户端 PID |
| CLDAP ping 自实现 | 想绕过 `DsGetDcName` 的封装 | 直接发 UDP 389 的 LDAP search，取 `netlogon` 属性 | 报文形状极固定，IDS 规则命中率高 |
| SRV 暴力枚举 | 只知森林名不知域 | 枚举 `_ldap._tcp.dc._msdcs` 与 `_kerberos._tcp` 变体 | 查询量突增，DNS 侧一眼可见 |
| 端口判活 | 禁止发 LDAP | 只连 88/389/445/3268 判 DC 存在 | 需要处理超时，扫描序列本身是告警点 |
| `dsregcmd` 路线 | 云加入/混合加入 | 读 `AzureAdJoined`、`TenantName`，不找 DC | 只对 Entra 环境有效，传统域上字段为空 |
| 代理/PAC 反推 | 网络被封但代理可达 | 从 PAC 里读内网网段与例外列表 | PAC 由企业维护，可能是唯一可信的内网地图 |
| 网关与 MAC OUI | 判断虚拟化 | 只做沙箱排除，不做域判定 | 极易被伪造（改 MAC、桥接网络） |

## 工具与脚本模板

1. **ipconfig**：`ipconfig /all`，一次看全后缀、DNS、网关；`/displaydns` 看缓存里有没有 SRV 残留。
2. **Get-NetIPConfiguration**：结构化输出地址/网关/DNS，适合脚本消费。
3. **Get-NetAdapter**：`MacAddress` 用于 OUI 判定，`Status` 排除未连接的虚拟网卡。
4. **route / Get-NetRoute**：看是否存在企业网段路由，判断分段位置。
5. **Resolve-DnsName**：`-Type SRV` 查 `_ldap._tcp.dc._msdcs`，比 `nslookup` 更可靠地返回 target/port。
6. **nltest**：`nltest /dsgetdc:<domain> /force`，返回码 1355/1722 是最快的分类器。
7. **netsh winhttp show proxy**：WinHTTP 视图，必须与 WinINET 分开看。
8. **reg query**：读 `Internet Settings` 与 `Tcpip\Parameters`，无 PowerShell 时的兜底。
9. **Get-CimInstance**：`Win32_NetworkAdapterConfiguration`，字段全但会走 WMI 服务。
10. **dsregcmd**：`dsregcmd /status`，云加入环境的关键判据。
11. **ldapsearch / CLDAP 工具**：验证 389 可达与 rootDSE 内容，注意会产生明文 LDAP 流量。
12. **Wireshark / tcpdump**：过滤 `udp.port==389`，可直接看到 CLDAP ping 的请求/响应形状。

```powershell
# 用途：只读体检。汇总网络与域归属判定，除 SRV 查询外不产生流量。
# 不调用 DsGetDcName、不连 LDAP，输出 JSON 供人工判断。
Add-Type -Namespace W32 -Name NetInfo -MemberDefinition @'
[DllImport("netapi32.dll", CharSet=CharSet.Unicode)]
public static extern int NetGetJoinInformation(string server, out IntPtr name, out int status);
[DllImport("netapi32.dll")]
public static extern int NetApiBufferFree(IntPtr buf);
'@

function Get-JoinState {
    $p = [IntPtr]::Zero; $st = 0
    $rc = [W32.NetInfo]::NetGetJoinInformation($null, [ref]$p, [ref]$st)
    $name = if ($p -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::PtrToStringUni($p) } else { $null }
    if ($p -ne [IntPtr]::Zero) { [void][W32.NetInfo]::NetApiBufferFree($p) }
    # 0=Unknown 1=Unjoined 2=Workgroup 3=Domain
    [pscustomobject]@{ ReturnCode = $rc; Status = $st; Name = $name }
}

$join = Get-JoinState
$tcpip = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -ErrorAction SilentlyContinue
$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        Name = $_.Name
        Mac  = $_.MacAddress
        # 虚拟化 OUI：VirtualBox/VMware/QEMU/Hyper-V
        Virtual = $_.MacAddress -match '^(08-00-27|00-0C-29|00-50-56|52-54-00|00-15-5D)'
    }
}
$srvOk = $null
if ($join.Status -eq 3 -and $join.Name) {
    $srvOk = [bool](Resolve-DnsName -Name "_ldap._tcp.dc._msdcs.$($join.Name)" -Type SRV -ErrorAction SilentlyContinue)
}

[pscustomobject]@{
    Join        = $join
    DnsSuffix   = $tcpip.SearchList
    LegacyDomain= $tcpip.Domain
    Adapters    = $adapters
    SrvResolves = $srvOk
    WinHttpProxy= (netsh winhttp show proxy) -join '; '
} | ConvertTo-Json -Depth 4
```

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `Tcpip\Parameters\Domain` 有值就判定已加入域 | 该值可被 GPO/DHCP 写入，退域后常残留 | 用 `NetGetJoinInformation` 取 `Status`，只有 3 才是域加入 |
| `nltest` 返回 1355 就直接判「无域」 | 未加入域、域名拼错、DC 不可达都会落到这个码 | 先看 join 状态；再 `Resolve-DnsName -Type SRV` 区分「不存在」与「不可达」 |
| 看到网关 10.0.2.2 就断定沙箱 | 云上默认 VPC 也用 10.0.0.0/16，存在真实重叠 | 交叉 MAC OUI + DNS 后缀 + 代理三源，单一网段不作结论 |
| DNS 后缀存在但 SRV 查不到，判为「域不存在」 | 离线快照/隔离网，DNS 不可达而非记录不存在 | 用 `ipconfig /displaydns` 看是否有历史缓存；对比 join 状态 |
| 只读 WinINET 代理，结论是「无代理」 | 系统服务走 WinHTTP，两者互不同步；策略键可能覆盖用户键 | 三处都读：HKCU、HKLM Policies、`netsh winhttp show proxy` |
| `DsGetDcName` 返回的 DC 名带 `\\`，拼 URL 后请求失败 | 默认返回 UNC 形式，纯 DNS 名需要 `DS_RETURN_DNS_NAME` | 打印 `DomainControllerName` 原始值，去掉前缀再使用 |
| PAC 读取阻塞十几秒，被当成样本卡死 | `AutoConfigURL` 指向不可达地址，WinINET 默认超时长 | 显式设置超时，或先 `Test-NetConnection` 判活再读 PAC |
| 在 Entra 加入主机上找 DC，永远失败 | 该类主机没有域控，`DsGetDcName` 语义不适用 | `dsregcmd /status` 看 `AzureAdJoined`/`DomainJoined` 两个字段 |

## 进阶方向

1. **混合加入主机的网络指纹**：Entra 加入 + 内网可达的终端，其 DNS 后缀与代理行为与传统域主机不同，缺少公开的对照数据集（未验证）。
2. **CLDAP ping 的检测阈值**：单个 UDP 389 数据报是否足以触发告警，取决于 IDS 规则集，需要在授权环境用不同厂商规则实测（未验证）。
3. **IPv6-only 与 NAT64 环境下的 DC 发现**：`DsGetDcName` 在纯 IPv6 网络的回退顺序没有公开文档细化（未验证）。
4. **PAC 文件作为内网地图**：`FindProxyForURL` 里的例外列表常包含内网域名与网段，能否稳定提取取决于 PAC 实现风格，样本量不足（未验证）。
5. **网段判定的失效边界**：云 VPC 与传统企业网段重叠后，「10/8 即内网」这一启发式的准确率需要重新测量（未验证）。

## 参考来源

- [MITRE ATT&CK T1016 System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/) （访问于 2026-12-14）
- [MITRE ATT&CK T1482 Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/) （访问于 2026-12-14）
- [Microsoft Learn: NetGetJoinInformation](https://learn.microsoft.com/en-us/windows/win32/api/netapi32/nf-netapi32-netgetjoininformation) （访问于 2026-12-14）
- [Microsoft Learn: DsGetDcNameW](https://learn.microsoft.com/en-us/windows/win32/api/dsgetdc/nf-dsgetdc-dsgetdcnamew) （访问于 2026-12-14）
- [Microsoft Learn: GetAdaptersAddresses](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses) （访问于 2026-12-14）
- [Microsoft Learn: GetIpForwardTable2](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getipforwardtable2) （访问于 2026-12-14）
- [Microsoft Learn: InternetQueryOptionW](https://learn.microsoft.com/en-us/windows/win32/api/wininet/nf-wininet-internetqueryoptionw) （访问于 2026-12-14）
- [Microsoft Learn: NetApiBufferFree](https://learn.microsoft.com/en-us/windows/win32/api/lmapibuf/nf-lmapibuf-netapibufferfree) （访问于 2026-12-14）
