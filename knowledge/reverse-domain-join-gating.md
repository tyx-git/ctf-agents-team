---
title: "CTF Reverse - 域加入与环境键控"
categories: ["reverse"]
topics:
  - "NetGetJoinInformation 三态判定"
  - "DsGetDcName 与域控可达性"
  - "LDAP rootDSE 与 DNS SRV 探测"
  - "计算机名/DNS 后缀/组策略线索"
  - "离线加域与 Entra 加入造成的漏判"
signals:
  - "导入表出现 netapi32!NetGetJoinInformation 与 NetApiBufferFree 成对出现"
  - "导入 netapi32!DsGetDcNameW，或二进制内含 DS_DIRECTORY_SERVICE_REQUIRED 常量"
  - "字符串区出现 LDAP://、DC=、GC:// 或 _ldap._tcp.dc._msdcs"
  - "启动早期启动 nltest/dsregcmd/systeminfo 子进程且不读取输出做业务"
  - "非域环境下以固定退出码结束，域内主机上则继续执行"
  - "读取 HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters 的 Domain/NV Domain"
  - "查询 COMPUTER_NAME_FORMAT 的 ComputerNameDnsDomain 后与硬编码字符串比较"
load_when: "样本在启动早期判断是否加入域、探测域控是否可达，或在非域主机上静默退出；需要区分域门控、环境键控与单纯的环境探测时加载本文。"
---

# CTF Reverse - 域加入与环境键控

> **适用版本**：Windows 10 22H2 (19045) / Windows 11 23H2 (22631) 与 24H2 (26100) / Windows Server 2019·2022；`NetGetJoinInformation` 自 Win2000 起语义未变，`DsGetDcName` 的定位行为随 DNS 客户端策略变化
> **最后更新**：2026-12-14
> **覆盖**：域加入状态的三种查法（API/注册表/子进程）、域控可达性探测、LDAP 与 DNS SRV 侧信道，以及它们作为门控时的漏判面；不覆盖域内提权与凭据导出
> **参考**：Microsoft Learn NetGetJoinInformation、DsGetDcName、GetComputerNameEx、MITRE ATT&CK T1482/T1018
> **边界**：与 `knowledge/misc-windows-sandbox-fingerprint.md` 分工——该文覆盖通用沙箱指纹与环境判别框架，本文只讲"域加入/域可达"这一类键控，以及它在混合加入（Entra）与离线场景下的失效方式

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

1. **看到**：`netapi32!NetGetJoinInformation` 与 `netapi32!NetApiBufferFree` 成对导入，调用后立刻比较一个 32 位整数。
   **意味着**：在判 `NETSETUP_JOIN_STATUS`，`3`（`NetSetupDomainName`）才继续，是最典型的域门控。
   **下一步**：`dumpbin /imports sample.exe | findstr /i netapi32`，再用 x64dbg 断 `netapi32!NetGetJoinInformation`，读第三个参数指向的 DWORD。

2. **看到**：导入 `netapi32!DsGetDcNameW`，或二进制里出现 `DS_DIRECTORY_SERVICE_REQUIRED`（`0x10`）、`DS_RETURN_DNS_NAME`（`0x40000000`）一类 flags 常量。
   **意味着**：不只判"是否加域"，还在判"域控此刻是否可达"——这会把离线办公的笔记本全部排除。
   **下一步**：断 `netapi32!DsGetDcNameW`，记录 `DomainName` 入参与返回的 `DOMAIN_CONTROLLER_INFOW` 指针；失败时读 `GetLastError`。

3. **看到**：字符串区出现 `LDAP://`、`DC=`、`GC://` 或 `_ldap._tcp.dc._msdcs`。
   **意味着**：走 LDAP rootDSE 查询或 DNS SRV 记录查询，属于"轻量可达性探测"。
   **下一步**：`strings -el sample.exe | findstr /i "ldap dc= _msdcs"`；动态侧用 Wireshark 过滤 `ldap || dns`。

4. **看到**：启动早期 `CreateProcess` 拉起 `nltest.exe`、`dsregcmd.exe`、`systeminfo.exe`，随后只读退出码不读 stdout。
   **意味着**：用系统自带工具做环境判定，省去自己实现；这类样本在裁剪镜像上会因为工具缺失而"判据恒假"。
   **下一步**：Sysmon EID 1 看命令行，确认是否 `/dsgetdc:`、`/status` 一类参数；对比镜像里这些 exe 是否存在。

5. **看到**：非域主机上固定退出码（如 `0`、`1`、`0xC0000135`），域内主机上正常跑完。
   **意味着**：门控在入口，且只依赖域加入状态，不依赖后续网络。
   **下一步**：在测试域里复跑确认；没有域时先按 Step 4 伪造返回值，验证是否还有第二道门。

6. **看到**：读取 `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` 下的 `Domain`、`NV Domain`、`SearchList`。
   **意味着**：注册表侧写，静态更隐蔽，但 `Domain` 值在手动改过 DNS 后缀的机器上会缺失或与实际加入状态不一致。
   **下一步**：Procmon 过滤 `RegQueryValue` + `Path contains Tcpip\\Parameters`，与 `dsregcmd /status` 交叉。

7. **看到**：调用 `GetComputerNameExW` 且 `COMPUTER_NAME_FORMAT` 为 `ComputerNameDnsDomain`（`2`）或 `ComputerNameDnsFullyQualified`（`3`），结果与硬编码域名比较。
   **意味着**：把"机器名后缀"当域标识，改 hosts/后缀即可误导；也是对 `NetGetJoinInformation` 的低成本替代。
   **下一步**：`whoami /fqdn` 与 `Get-CimInstance Win32_ComputerSystem | select Domain` 对照，看哪个字段被比较。

8. **看到**：读取 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History` 或 `HKLM\SOFTWARE\Policies\Microsoft\Windows\*`。
   **意味着**：用组策略痕迹反推"企业托管机"，比域加入状态更宽（也包括 Intune 托管）。
   **下一步**：`gpresult /r` 与注册表项数量对照；空 History 但实际受管，说明策略来自 MDM 而非 GPO。

9. **看到**：代码里出现 `dsregcmd` 输出字符串解析（`AzureAdJoined`、`DomainJoined`、`TenantName`）。
   **意味着**：样本区分"传统加域"与"Entra 加入"，只对其中一类执行。
   **下一步**：`dsregcmd /status` 在目标机上跑一次，记录 `AzureAdJoined`/`DomainJoined`/`DeviceAuthStatus` 三项。

## 核心知识点

### NetGetJoinInformation：三态与名字缓冲

```c
LPWSTR name = NULL;
NETSETUP_JOIN_STATUS st = NetSetupUnknownStatus;
NET_API_STATUS rc = NetGetJoinInformation(NULL, &name, &st);
/* rc == NERR_Success(0)；st: 0=Unknown, 1=Unjoined, 2=WorkgroupName, 3=DomainName */
if (name) NetApiBufferFree(name);   /* 必须释放，否则每次调用泄漏一个缓冲 */
```

三个细节决定判据质量：

- **`st == 3` 只说明"加入了某个域"**，不说明域控可达、不说明是目标域。样本若只判 `3`，任何测试域、任何客户域都会通过。
- `name` 在域加入时返回**域的 NetBIOS 名**（如 `CONTOSO`），不是 DNS 名（`contoso.com`）。拿它和 `contoso.com` 比会恒假——这是一类常见实现错误，反而让样本"看起来要求很严"。
- 调用本身不产生网络流量，纯本地 LSA 查询；因此在没有网络隔离的沙箱里也返回 `2`（Workgroup），门控表现为"沙箱永远不通过"。

**Entra 加入的坑**：只加入 Entra ID（Azure AD）而未加传统域的机器，`NetGetJoinInformation` 返回值随混合加入状态变化，需在目标上实测（未验证）。企业里这类设备占比在 2024 年后快速上升，只判 `3` 的样本会整批漏掉。

### DsGetDcName：可达性探测与错误码

```c
DOMAIN_CONTROLLER_INFO *pdc = NULL;
DWORD rc = DsGetDcNameW(NULL, L"contoso.com", NULL, NULL,
                        DS_DIRECTORY_SERVICE_REQUIRED | DS_RETURN_DNS_NAME, &pdc);
/* 成功: pdc->DomainControllerName / DomainName / DnsForestName / DomainGuid */
if (pdc) NetApiBufferFree(pdc);
```

- 没有超时参数。定位过程走 DNS SRV + 站点计算，域控不可达时按 DNS 超时累计阻塞，实测常见 1–15 秒；样本把它放在入口会造成明显启动延迟。
- 常见失败码：`ERROR_NO_SUCH_DOMAIN`（1355，域名不存在或 DNS 解析不到 SRV）、`ERROR_NO_LOGON_SERVERS`（1311，找到记录但连不上）、`RPC_S_SERVER_UNAVAILABLE`（1722）、`ERROR_BAD_NETPATH`（53）。
- `DS_FORCE_REDISCOVERY`（`0x1`）会绕过缓存，样本用它确保"当前真的可达"；代价是每次都打 DNS。
- 失败时 `pdc` 可能未被赋值，释放前必须判空。

这条调用是**最强也最脆**的判据：它同时要求"加域"与"域控在线"，因此会排除所有离线办公、VPN 未连、差旅中的加域笔记本——而这些恰恰是常见目标。

### LDAP rootDSE 与 DNS SRV 两条链

**LDAP 路线**：`ldap_open(host, 389)` 或 `ldap_init` → `ldap_set_option(LDAP_OPT_PROTOCOL_VERSION, 3)` → `ldap_search_s(base="", scope=LDAP_SCOPE_BASE, filter="(objectClass=*)", attrs={"defaultNamingContext","rootDomainNamingContext","dnsHostName"}, ...)`。rootDSE 不需要绑定即可读（匿名可读是默认行为），因此"能读 rootDSE"只证明 389 可达，不证明凭据有效。要判"域内身份"还得 `ldap_bind_s`（简单绑定或 Negotiate），而简单绑定在启用了 LDAP 签名要求的域上会被拒（`strongerAuthRequired`，错误码 8）。

**DNS 路线**：`DnsQuery_W(L"_ldap._tcp.dc._msdcs.contoso.com", DNS_TYPE_SRV, DNS_QUERY_STANDARD, NULL, &results, NULL)`，读 `SRV` 记录的 target/port/priority/weight。同一族还有 `_kerberos._tcp`、`_gc._tcp`、`_kpasswd._tcp`。DNS 查询不触发认证日志，但会在 DNS 客户端留下事件，且 Sysmon EID 22（`DnsQuery`）直接记录 `QueryName`——这是最容易被抓到的一步。

两条链的分工：SRV 只证明"DNS 里有这个域"，LDAP 证明"389 端口有服务"，`DsGetDcName` 证明"完整定位链路通"。样本选哪条，直接决定它在隔离网络里的行为。

### 计算机名、DNS 后缀与 OU 线索

- `GetComputerNameExW(ComputerNameDnsDomain, buf, &len)` 返回主 DNS 后缀；`ComputerNameDnsFullyQualified` 返回 FQDN。注意这两个值来自网络配置，改注册表 `Tcpip\Parameters\Domain` 后需重启网络栈才生效。
- `GetAdaptersAddresses` 的 `IP_ADAPTER_ADDRESSES` 里有 `DnsSuffix`、`DomainName`、`DnsServerList`、`OperStatus`；多网卡（有线 + VPN）时会有多个后缀，样本若只取第一块网卡会误判。
- 注册表侧：`HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` 的 `Domain`/`NV Domain`/`SearchList`，以及 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History\{GUID}` 下的 `DisplayName`/`DSPath`。
- **OU 无法从本机直接取**。要拿 `distinguishedName` 必须查 LDAP 的 `computer` 对象（`(sAMAccountName=<host>$)`），这需要凭据或匿名可读的目录——样本若声称"按 OU 门控"，实际一定还带了域凭据或另一次匿名查询。
- 主机名本身是弱信号：`DESKTOP-XXXXXXX` 多为默认安装，`WIN-XXXXXXX` 多为 Server 默认安装，但企业改名策略千差万别，只能当辅助。

### 离线加域与 Entra 加入：门控的两类漏判

**离线加域机**：`NetGetJoinInformation` 返回 `3`（本地缓存），`DsGetDcName` 失败。只判前者的样本能过，判后者的样本直接放弃——而后者的比例在远程办公普及后显著上升。

**Entra 加入机**：无传统域，`NetGetJoinInformation` 通常不是 `3`；`dsregcmd /status` 显示 `AzureAdJoined : YES`、`DomainJoined : NO`。只判 `3` 的样本漏掉这类设备；反过来，把 `AzureAdJoined` 当"企业机"的样本会误伤个人设备（个人也能加入自己的租户）。

**混合加入**：同时 `DomainJoined : YES` 与 `AzureAdJoined : YES`，两条判据都能过，是这类门控最"舒服"的目标。

结论：域门控的实际语义是"筛出某类管理形态的企业终端"，不是"筛出高价值目标"。它降低噪声，同时系统性丢掉远程与云优先设备。

### 时效性：当前版本窗口与失效分层

- **依赖版本**：`NetGetJoinInformation`/`DsGetDcNameW` 在 Win10 22H2、Win11 23H2·24H2、Server 2019·2022 上接口与语义未变（可用）。
- **当前状态分层**：
  - 「判是否加入传统域」——**原语仍成立**，但适用面在缩小。
  - 「判域控可达」——**条件可用**：只在"目标在内网且域控在线"时成立，离线/远程办公场景失效。
  - 「用 `wmic computersystem get domain` 判域」——**已失效**：Win11 24H2 起 `wmic` 为按需功能、默认不装，命令失败会被误读成"非域"，与真实原因无关。
- **失效原因**：
  1. 环境层：Entra 加入与混合加入普及，传统域不再是"企业机"的同义词。
  2. 网络层：零信任/VPN 按应用分流，`DsGetDcName` 常常拿不到域控，即便主机在内网。
  3. 策略层：Windows 11 24H2 加强 NTLM 审计与限制（Kerberos 优先），依赖 NTLM 的 LDAP 简单绑定/探测路径在收紧策略的域上会直接失败。
- **近 24 个月（2024–2026）变化**：24H2 移除 `wmic`；NTLM 审计与限制策略落地，匿名/简单绑定的可用性下降；`dsregcmd` 成为主流的"设备身份"查询入口，样本开始解析它的文本输出（脆弱：字段名随构建调整）；DNS 客户端事件与 Sysmon EID 22 的默认部署率上升，使 SRV 探测更易被发现。

## 攻击链与解题流程

### Step 1：静态定位门控调用

**目的**：确定门控用的是本地状态（`NetGetJoinInformation`）、可达性（`DsGetDcName`）还是目录协议（LDAP/DNS）。

**命令**：

```powershell
dumpbin /imports .\sample.exe | findstr /i "netapi32 wldap32 dnsapi secur32"
strings -el .\sample.exe | findstr /i "LDAP:// DC= _msdcs dsregcmd nltest NetSetupDomainName"
rabin2 -zz .\sample.exe | findstr /i "contoso corp local ad\\."
```

**失败分支**：只导入 `kernel32`/`advapi32` → 走注册表或子进程；字符串全加密 → 直接进 Step 2 抓 `netapi32` 全族调用；导入 `secur32` 且有 `AcquireCredentialsHandle` → 可能在走 Negotiate 认证而非单纯探测，需要区分"探测"与"登录"（后者会产生 4624）。

### Step 2：动态取返回值

**目的**：拿到 `NETSETUP_JOIN_STATUS`、`DsGetDcName` 的错误码与耗时，确认哪一步才是否决点。

**命令**：

```text
x64dbg:
  bp netapi32!NetGetJoinInformation
    ; rdx = &name, r8 = &status
    ; 返回后: dd r8  -> 0/1/2/3
  bp netapi32!DsGetDcNameW
    ; 返回后 eax=0 则 dd [rsp+..] 取 DOMAIN_CONTROLLER_INFO*
    ; eax!=0 则看 GetLastError：1355/1311/1722
Frida:
  hook NetGetJoinInformation，打印 st 与 name
```

**失败分支**：断点不命中（动态解析或直接 syscall）→ 用 API Monitor 按 `Network` 组过滤；`DsGetDcName` 阻塞很久 → 样本可能带超时线程，先记录耗时再判断；命中即退出且没有可观察返回值 → 门控在读之前（主机名/环境变量），回到 Step 3 做环境对比。

### Step 3：三类环境建基线

**目的**：把"域加入"与"域可达"分开测量，避免把网络问题当判据。

**命令**：

```powershell
Get-CimInstance Win32_ComputerSystem | Select-Object Name,Domain,PartOfDomain,Workgroup
whoami /fqdn; whoami /upn
dsregcmd /status | Select-String -Pattern "AzureAdJoined|DomainJoined|TenantName|DeviceAuthStatus"
nltest /dsgetdc:contoso.com        # 需要域内 DNS 可达
nslookup -type=SRV _ldap._tcp.dc._msdcs.contoso.com
```

**失败分支**：`nltest`/`nslookup` 超时 → 网络隔离，改在 hosts 或本地 DNS 里造 SRV 记录做对照；`dsregcmd` 不存在（旧版/精简镜像）→ 退回注册表 `HKLM\SOFTWARE\Microsoft\Enrollments` 判断 MDM 注册；`whoami /fqdn` 报错说明机器没有主 DNS 后缀，此时 `NetGetJoinInformation` 仍可能返回 `3`。

### Step 4：伪造与二分

**目的**：确认门控只看本地状态，还是真的要求域控在线。

**命令**：

```powershell
# 伪造域名后缀（不改加入状态，只影响 GetComputerNameEx 一类判据）
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' `
  -Name 'Domain' -Value 'contoso.com' -Type String
# 回滚
Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'Domain'
```

```javascript
// Frida：只改 NetGetJoinInformation 的输出状态，验证是否还有第二道门
const f = Module.getExportByName('netapi32.dll', 'NetGetJoinInformation');
Interceptor.attach(f, {
  onLeave(ret) {
    const st = this.context.r8;               // NETSETUP_JOIN_STATUS*
    if (st && !st.isNull()) st.writeU32(3);   // 强制"已加入域"
  }
});
```

**失败分支**：改成 `3` 后仍退出 → 还有 `DsGetDcName` 或 LDAP 探测，继续在对应调用上做二分；改注册表后 `NetGetJoinInformation` 仍返回 `2`（符合预期，它读 LSA 而非注册表）→ 说明该判据无法用注册表伪造，必须改 API 返回值或进真实域；进程崩溃 → 可能同时校验 `name` 字符串，需一并伪造（指向合法域名的宽字符串缓冲）。

### Step 5：验证与收敛

**目的**：证明门控可被单一条件绕过，并确认没有后续的"目标域白名单"。

**命令**：

```powershell
# 连续三次，确认无随机化/时间窗
1..3 | ForEach-Object { (Start-Process .\sample.exe -PassThru -Wait).ExitCode }
# 换不同域名的测试域，验证是否只判"是否有域"而非"哪个域"
```

**失败分支**：不同域结果不同 → 存在域名白名单，需在 `DsGetDcName`/LDAP 查询里比对 `DomainName`/`defaultNamingContext`；三次结果不一致 → 有网络抖动参与的判据（可达性探测），需要固定网络条件复测。

## 常见变体与绕过

| 变体 | 适用条件 | 差异 | 代价与检测面 |
| --- | --- | --- | --- |
| 只判 `st == 3` | 最常见 | 任何测试域都通过，无法锁定目标域 | 无网络流量，本地 LSA 查询，几乎无遥测 |
| 判 `st == 3` 且 `name` 含 `.` | 想识别 DNS 域名 | `name` 是 NetBIOS 名，恒不含 `.`，判据常恒假 | 实现错误反而使样本"过严"；调试时极易误判为沙箱 |
| `st == 3` + `DsGetDcName` | 要求真实内网 | 排除离线/远程办公机，误伤面大 | 启动阻塞 1–15 秒，DNS 查询在 Sysmon EID 22 可见 |
| 查 `Tcpip\Parameters\Domain` | 静态免 API | 手动改过 DNS 后缀的机器上缺失或与实际不符 | 一次注册表读取，Procmon 可见 |
| 查 `Group Policy\History` | 想识别企业托管 | 覆盖 Intune/MDM 场景，误报"个人但装过策略"的机器 | 注册表路径固定，易被规则覆盖 |
| 解析 `dsregcmd /status` 文本 | 区分 Entra 加入 | 依赖外部 exe，字段名随构建变化 | 子进程创建 + 文本解析，Sysmon EID 1 直接可见 |
| LDAP rootDSE 匿名查询 | 需要证明 389 可达 | 匿名可读不等于有凭据，易被误读为"域内身份" | LDAP 流量在 Wireshark/EDR 中特征明显 |
| DNS SRV 查询 `_ldap._tcp` | 最轻量的域存在性探测 | 只证明 DNS 记录存在，不证明域控可用 | Sysmon EID 22 记录 `QueryName`，最易被抓 |
| 检查 `USERDNSDOMAIN`/`LOGONSERVER` 环境变量 | 纯用户态、零依赖 | 服务进程里可能为空，交互进程里可靠 | 无 API 调用，静态上只剩字符串 |
| 拉起 `nltest /dsgetdc:` 读退出码 | 省去自己实现 | 工具缺失时判据恒假，且命令行极显眼 | 进程创建事件 + 命令行参数，检测成本最低 |

## 工具与脚本模板

1. **dsregcmd**——`dsregcmd /status`，看 `AzureAdJoined`、`DomainJoined`、`TenantName`、`DeviceAuthStatus`，判断设备身份类型。
2. **nltest**——`nltest /dsgetdc:<domain>` 验证域控定位链路，`/sc_query`、`/trusted_domains` 看信任关系。
3. **whoami**——`whoami /fqdn`、`/upn`、`/groups`，确认当前令牌的域身份与主 DNS 后缀。
4. **Get-CimInstance Win32_ComputerSystem**——`PartOfDomain`、`Domain`、`Workgroup` 三字段一把抓，无需管理员。
5. **Get-ADComputer**（RSAT）——查目标机在 AD 里的 `distinguishedName`（即 OU），需要域凭据。
6. **ldp.exe**——图形化 LDAP 客户端，手工读 rootDSE 的 `defaultNamingContext`，确认匿名可读性。
7. **AD Explorer**（Sysinternals）——浏览目录树与属性，适合确认"样本声称的 OU 判据"是否现实可查。
8. **Wireshark**——过滤 `ldap || dns`，看 SRV 查询与绑定请求的实际报文，区分"探测"与"认证"。
9. **nslookup**——`nslookup -type=SRV _ldap._tcp.dc._msdcs.<domain>`，最快确认 DNS 侧是否通。
10. **x64dbg / API Monitor**——断 `NetGetJoinInformation`/`DsGetDcNameW`/`ldap_search_s`，取返回值与错误码。
11. **Frida**——不落盘伪造返回值，脚本见 Step 4，适合反复二分。
12. **Sysmon**——EID 22 抓 DNS 查询、EID 1 抓 `nltest` 子进程命令行，是最直接的检测面验证手段。

最小体检脚本（只读，不修改系统状态）：

```powershell
# 域与设备身份体检：判断"非域"是真实环境还是镜像/网络问题
Add-Type -Namespace Win32 -Name Net -MemberDefinition @'
[DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
public static extern int NetGetJoinInformation(IntPtr server, out IntPtr name, out int status);
[DllImport("netapi32.dll")]
public static extern int NetApiBufferFree(IntPtr buf);
[DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
public static extern bool GetComputerNameEx(int fmt, System.Text.StringBuilder buf, ref int size);
'@

$name = [IntPtr]::Zero
$status = -1
$rc = [Win32.Net]::NetGetJoinInformation([IntPtr]::Zero, [ref]$name, [ref]$status)
$joinName = if ($name -ne [IntPtr]::Zero) {
    $s = [Runtime.InteropServices.Marshal]::PtrToStringUni($name)
    [void][Win32.Net]::NetApiBufferFree($name)   # 必须释放，否则泄漏
    $s
} else { '' }

# COMPUTER_NAME_FORMAT: 1 = DnsHostname, 2 = DnsDomain, 3 = DnsFullyQualified
function Get-NameEx([int]$fmt) {
    $sb = New-Object System.Text.StringBuilder 256
    $len = 256
    if ([Win32.Net]::GetComputerNameEx($fmt, $sb, [ref]$len)) { return $sb.ToString() }
    return ''
}

$report = [ordered]@{
    NetGetJoinInformation_rc = $rc            # 0 = NERR_Success
    JoinStatus               = $status        # 0 Unknown / 1 Unjoined / 2 Workgroup / 3 Domain
    JoinName                 = $joinName
    DnsHostname              = Get-NameEx 1
    DnsDomain                = Get-NameEx 2
    DnsFullyQualified        = Get-NameEx 3
    PartOfDomain             = (Get-CimInstance Win32_ComputerSystem).PartOfDomain
    Domain                   = (Get-CimInstance Win32_ComputerSystem).Domain
    UserDnsDomain            = $env:USERDNSDOMAIN
    LogonServer              = $env:LOGONSERVER
}
$report.GetEnumerator() | ForEach-Object { "{0,-24} {1}" -f $_.Key, $_.Value }

if (Get-Command dsregcmd.exe -ErrorAction SilentlyContinue) {
    "--- dsregcmd ---"
    dsregcmd /status | Select-String 'AzureAdJoined|DomainJoined|TenantName|DeviceAuthStatus'
}
```

判读：`JoinStatus=3` 且 `DnsDomain` 为空 → 典型离线加域机（主 DNS 后缀未配或已删），`DsGetDcName` 类判据会失败；`JoinStatus=2` 但 `PartOfDomain=True` → 少见，通常是 Entra/混合加入下的字段错位，需实测；`rc != 0` 说明连 LSA 查询都失败，此时样本的任何"域判定"都不可信。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 域内主机上样本仍退出 | 样本比的是 DNS 域名，而 `NetGetJoinInformation` 返回 NetBIOS 名 | 断点打印 `name` 缓冲，与 `GetComputerNameEx(DnsDomain)` 对照 |
| `DsGetDcName` 返回 1355 但域正常 | DNS 解析不到 `_ldap._tcp.dc._msdcs`，或机器用了外部 DNS | `nslookup -type=SRV` 复现；检查网卡 DNS 顺序 |
| 启动卡十几秒才退出 | `DsGetDcName` 无超时参数，域控不可达时按 DNS 超时累计 | 用 Wireshark 看 SRV 重传，或先断网对照耗时 |
| 改成 `st=3` 后仍退出 | 还有第二道门（LDAP bind、DNS SRV、域名白名单） | 逐层 hook，观察下一次网络/注册表访问 |
| 只读 `Tcpip\Parameters\Domain` 判定失败 | 该值在手动改后缀的机器上缺失，且与加入状态不同步 | 与 `dsregcmd /status`、`Win32_ComputerSystem` 三方对照 |
| `nltest` 子进程在沙箱里报"不是内部或外部命令" | 精简镜像没装该工具，判据恒假 | `where nltest`；换 `dsregcmd` 或直接调 API |
| `dsregcmd` 输出解析失败 | 字段名/顺序随构建调整，文本解析脆弱 | 在目标构建上跑一次，比对字段是否存在 |
| LDAP 简单绑定被拒（错误码 8） | 域要求 LDAP 签名/强认证 | 用 `ldp.exe` 勾选签名复测，或改用 Negotiate |

## 进阶方向

- **Entra 加入设备上 `NetGetJoinInformation` 的确切返回值**：公开资料缺少分版本矩阵，需要 Win11 23H2/24H2 上分别实测（未验证）。
- **`DsGetDcName` 的超时分布**：不同 DNS 配置下的阻塞时长缺乏量化数据，值得用固定网络条件采样（未验证）。
- **NTLM 限制策略对 LDAP/探测路径的影响面**：24H2 的审计与限制策略在真实域中的默认值需按组织确认（未验证）。
- **OU 门控的现实可行性**：匿名可读目录的比例在下降，样本若声称按 OU 过滤，凭据来源值得单独分析（未验证）。

## 参考来源

- [NetGetJoinInformation](https://learn.microsoft.com/en-us/windows/win32/api/lmjoin/nf-lmjoin-netgetjoininformation) （访问于 2026-12-14）
- [NETSETUP_JOIN_STATUS 枚举](https://learn.microsoft.com/en-us/windows/win32/api/lmjoin/ne-lmjoin-net_join_status) （访问于 2026-12-14）
- [DsGetDcNameW](https://learn.microsoft.com/en-us/windows/win32/api/dsgetdc/nf-dsgetdc-dsgetdcnamew) （访问于 2026-12-14）
- [GetComputerNameExW](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getcomputernameexw) （访问于 2026-12-14）
- [MITRE ATT&CK T1482 Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/) （访问于 2026-12-14）
- [MITRE ATT&CK T1018 Remote System Discovery](https://attack.mitre.org/techniques/T1018/) （访问于 2026-12-14）
- [AD Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/adexplorer) （访问于 2026-12-14）
- [Sysinternals Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) （访问于 2026-12-14）
