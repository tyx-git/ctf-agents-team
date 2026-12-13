---
title: "CTF Forensics - Azure 活动日志与 Entra 登录取证"
categories: ["forensics"]
topics:
  - "Activity Log 与 Resource Graph 的查询边界"
  - "Entra ID 登录日志的字段语义与错误码"
  - "AuditLogs 操作名与权限提升路径"
  - "KQL 查询、诊断设置导出与 Storage 表布局"
  - "跨租户 guest 关联与设备/风险级别判读"
  - "UTC 时间戳与本地时区的换算陷阱"
signals:
  - "JSON 含 operationName、callerIpAddress、eventTimestamp、resourceId、correlationId"
  - "Blob 路径形如 resourceId=/SUBSCRIPTIONS/xxx/y=2026/m=12/d=13/h=10/m=00/PT1H.json"
  - "Log Analytics 表名 AzureActivity，字段带 Value 后缀"
  - "表名 SigninLogs 或 AADNonInteractiveUserSignInLogs，含 ResultType 与 ConditionalAccessStatus"
  - "AuditLogs 里 OperationName 为 Add member to role 或 Consent to application"
  - "日志中 HomeTenantId 与 ResourceTenantId 不一致，或 CrossTenantAccessType 为 b2bCollaboration"
  - "时间字段为 TimeGenerated/eventTimestamp 的 Z 结尾 ISO8601，而报告按 +08:00 叙述"
load_when: "题目给出 Azure 活动日志导出、Log Analytics 查询结果、Entra 登录/审计日志或 Storage 诊断 Blob，需要还原云上操作者与初始访问时加载本文"
---

# CTF Forensics - Azure 活动日志与 Entra 登录取证

> **适用版本**：Azure Activity Log（2015-04-01 事件 schema）、Entra ID 登录日志（interactive/non-interactive/servicePrincipal）、Log Analytics `AzureActivity`/`SigninLogs`/`AuditLogs` 表、Microsoft Graph v1.0 `auditLogs`
> **最后更新**：2026-12-13
> **覆盖**：Activity Log 与 ARG 差异、登录日志字段、AuditLogs 操作名、KQL 与诊断导出、跨租户 guest、UTC 陷阱
> **参考**：Azure Monitor Activity Log 文档、Entra ID 登录日志概念、Resource Graph 文档、Microsoft Graph signIn 资源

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

### 判读信号（看到 X 说明 Y）

- 单个 JSON 数组、元素含 `operationName`/`callerIpAddress`/`eventTimestamp`/`resourceId`/`submissionTimestamp` → Activity Log 导出，覆盖的是**控制面**（创建/删除/改配置），不含数据面读写。
- Blob 路径带 `resourceId=/SUBSCRIPTIONS/<id>/y=/m=/d=/h=` → 诊断设置写 Storage 的 Activity Log，按**小时**切片且 `h` 是 UTC 小时，一个 `PT1H.json` 就是一小时的数组。
- 表名 `AzureActivity`、列名以 `Value` 结尾（`OperationNameValue`、`CategoryValue`、`ActivityStatusValue`）→ 已进 Log Analytics，直接上 KQL，不用自己解析 JSON。
- 表名 `SigninLogs` → 交互式登录；`AADNonInteractiveUserSignInLogs` → 后台刷 token；两者靠 `UniqueTokenIdentifier` 或 `CorrelationId` 串起来，只看交互式会漏掉大半自动化行为。
- 表名 `AADServicePrincipalSignInLogs`、`AADManagedIdentitySignInLogs` → 服务主体/托管身份认证，横向移动与自动化提权的强信号。
- `ResultType`（Graph 里是 `status.errorCode`）为 0 才是成功；`50126` 账号或密码错、`50074` 需要强认证、`50076` 条件访问要求 MFA、`53003` 被条件访问阻断。
- `ConditionalAccessStatus` 为 `failure` 而 `ResultType` 仍为 0 → 策略是 report-only 或没套到该应用，不能因为「CA failure」就断定被拦。
- `DeviceDetail.isCompliant` 与 `isManaged` 都是 false 但登录成功 → 设备合规策略存在缺口；同时说明 `deviceDetail` 是客户端自报，可被 UA 伪造。
- `RiskLevelDuringSignIn` 为 `high` 且 `RiskState` 为 `atRisk` 却成功 → 风险策略未启用或未阻断，这是「已失陷」的直接判据。
- `AuditLogs` 里出现 `Add member to role`、`Consent to application`、`Add service principal` → 权限提升/持久化，`InitiatedBy` 的 `user`/`servicePrincipal`/`app` 决定是人还是自动化。
- `HomeTenantId` 与 `ResourceTenantId` 不同，或 `CrossTenantAccessType` 为 `b2bCollaboration`/`b2bDirectConnect` → 跨租户访问，操作者来自外部租户。

### 决策表（看到 X → 下一步）

| 手上的证据 | 第一个动作 | 为什么 |
| --- | --- | --- |
| 一堆 `PT1H.json` | 按路径里的 `y/m/d/h` 排序后合并，时间统一转 UTC | 路径小时就是事件小时，先定顺序再谈内容 |
| `AzureActivity` 表 | 过滤 `CategoryValue == "Administrative"` + `ActivityStatusValue == "Succeeded"` | 失败记录噪音大，先拿既遂集合 |
| `SigninLogs` 表 | 先看 `ResultType != 0` 的分布，再看过 0 的 IP/国家 | 爆破与密码喷洒在失败集合里最明显 |
| 只有 Entra `AuditLogs` | 按 `OperationName` 分组，重点看角色与同意授权 | 这两类是提权最短路径 |
| 有 `CorrelationId` | 用它在 Activity Log 与 SigninLogs 之间做 join | 同一次操作的控制面与认证面共享关联 ID |
| 有 `ResourceId` 指向 Key Vault | 先查 Key Vault 诊断日志（`AZKVAuditLogs`），再查 Activity Log 的 `VAULTS/SECRETS` | 数据面读 Secret 只落在 Key Vault 诊断日志，Activity Log 仅覆盖控制面 |

### 补测清单（按序执行，命中即止）

1. `jq -r '.[].operationName.value' *.json | sort | uniq -c | sort -rn | head -20` —— 操作名分布，删除/角色类一眼可见。
2. `jq -r '.[] | select(.operationName.value|test("delete|roleAssignments|listKeys")) | [.eventTimestamp,.caller,.callerIpAddress,.operationName.value] | @tsv'` —— 高危操作直出。
3. `jq -r '.[].callerIpAddress' *.json | sort | uniq -c | sort -rn | head` —— 来源 IP 聚类。
4. `SigninLogs | summarize count() by ResultType, bin(TimeGenerated, 1h)` —— 失败激增的窗口。
5. `SigninLogs | where ResultType == 0 | summarize dcount(IPAddress) by UserPrincipalName | where dcount_IPAddress > 3` —— 同一账号多出口，疑似共享/盗用。
6. `AuditLogs | where OperationName has "role" | project TimeGenerated, OperationName, InitiatedBy, TargetResources` —— 角色变更全量。

## 核心知识点

### Activity Log 与 Resource Graph 的边界

- Activity Log 是**订阅级控制面**日志：谁在什么时候对哪个 `resourceId` 发起了什么 `operationName`，保留 90 天（portal 内），导出后不受限。
- 它**不记录**数据面操作：读 Blob、读 Key Vault Secret、跑查询都不在 Activity Log 里，这是最常见的取证盲区。
- 类别（`category.value`）：`Administrative`、`Security`、`ServiceHealth`、`Alert`、`Recommendation`、`Policy`、`Autoscale`、`ResourceHealth`，取证主要看前两类。
- 关键字段：`eventTimestamp`（操作发生，UTC）、`submissionTimestamp`（被平台接收，UTC）、`caller`（UPN 或 appId）、`callerIpAddress`、`correlationId`、`resourceId`、`operationName.value`、`status.value`。
- `claims` 里带 JWT 声明，`http://schemas.microsoft.com/identity/claims/objectidentifier` 是对象 ID，`appid` 是客户端应用，这两个比 `caller` 字符串更可靠。
- `submissionTimestamp - eventTimestamp` 常有分钟级延迟，用它判断「日志是否被补写」；差值异常大说明事件是延迟上报而非实时。
- Resource Graph 是**当前状态**查询引擎，`Resources | where type =~ 'microsoft.keyvault/vaults'` 拿到的是现状，不是历史。
- 需要历史变更时用 ARG 的 `resourcechanges` 表：`properties.changeType` 为 `Create`/`Update`/`Delete`，`properties.changeAttributes.timestamp` 是变更时间，保留期只有最近 14 天。
- ARG 走 `az graph query` 或 portal 的 Resource Graph Explorer，跨订阅查询要显式 `--subscriptions`，默认只看当前上下文。
- ARG 结果有分页上限（单次约 1000 行），大结果集要 `--first` 配合 `skip` 翻页，别以为查到的就是全部。

```bash
# 当前仍存在的 Key Vault 与仍生效的角色分配
az graph query -q "Resources | where type =~ 'microsoft.keyvault/vaults' | project name, resourceGroup, location, id" -o table
az graph query -q "AuthorizationResources | where type =~ 'microsoft.authorization/roleassignments' | project id, properties" -o json
```

### Activity Log 的 schema 与导出落地

- 事件主体结构：`{ "authorization": {...}, "caller": "...", "category": {"value": "Administrative"}, "eventTimestamp": "...", "id": "/subscriptions/.../events/...", "operationName": {"value": "MICROSOFT.COMPUTE/VIRTUALMACHINES/DELETE"}, "resourceId": "...", "status": {"value": "Succeeded"}, "subLevel": "Subscription" }`。
- `operationName.value` 是大写路径式命名，`MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE` 就是「给人加角色」。
- 导出到 Storage 时容器名通常是 `insights-activity-logs`，路径按 `resourceId=<RID>/y=/m=/d=/h=/m=/PT1H.json` 分层，一小时一个文件。
- 导出到 Log Analytics 时表名 `AzureActivity`，动态字段落进 `Properties_d`，JWT 声明落进 `Claims_d`。
- 导出到 Event Hub 时是流式 NDJSON，没有按小时切片，消费端自己打时间窗。
- 三条导出路线可以并存，取证时要先确认手上的是哪条：看有没有 `resourceId=` 路径段（Storage）、有没有 `_d` 后缀列（LAW）、是不是逐行 NDJSON（Event Hub）。
- `status.value` 只有 `Succeeded`/`Failed`/`Started`/`Accepted` 几个值，`Started` 是长操作（如 VM 启动）的中间态，不代表完成。
- 订阅级诊断设置用 `--resource /subscriptions/<subId>`，资源级用完整 `resourceId`；同一订阅可以有多个诊断设置，漏配一类就等于漏一段历史。

```bash
# 订阅级诊断设置：把 Administrative/Security 同时送进 LAW 与 Storage
az monitor diagnostic-settings create --name ds-activity \
  --resource /subscriptions/<SUB_ID> \
  --logs '[{"category":"Administrative","enabled":true},{"category":"Security","enabled":true},{"category":"Policy","enabled":true}]' \
  --workspace /subscriptions/<SUB_ID>/resourceGroups/<RG>/providers/Microsoft.OperationalInsights/workspaces/<WS>
```

### Entra 登录日志字段与错误码

- 交互式表 `SigninLogs` 核心列：`TimeGenerated`、`UserPrincipalName`、`UserId`、`AppDisplayName`、`AppId`、`ResourceDisplayName`、`IPAddress`、`Location`、`DeviceDetail`、`ConditionalAccessStatus`、`ResultType`、`ResultDescription`、`RiskLevelDuringSignIn`、`RiskState`、`CorrelationId`、`UniqueTokenIdentifier`。
- `Location` 是 dynamic，取 `Location.countryOrRegion`、`Location.city`、`Location.geoCoordinates`；城市级定位来自 IP 库，误差可达百公里，不能当门牌号。
- `DeviceDetail` 含 `deviceId`、`displayName`、`operatingSystem`、`browser`、`isCompliant`、`isManaged`、`trustType`；`deviceId` 为空表示未注册设备。
- `ConditionalAccessStatus` 三值：`success`（策略已满足）、`failure`（策略未满足）、`notApplied`（没有策略覆盖该登录）。
- 结果码速查：`0` 成功；`50126` 用户名或密码无效；`50053` 账号被锁定；`50055` 密码过期；`50057` 账号被禁用；`50074` 需要 MFA；`50076` 因条件访问需要 MFA；`50079` 需要注册 MFA；`50158` 外部挑战未通过；`53003` 被条件访问阻断；`65001` 应用未获授权。
- `AuthenticationRequirement` 记录本次登录实际要求的强度（单因素/多因素），和 `ConditionalAccessStatus` 一起看才能判断 MFA 是否真的生效。
- 非交互表 `AADNonInteractiveUserSignInLogs` 的字段与交互式基本同构，但 `DeviceDetail` 常为空——后台刷新没有设备上下文。
- 服务主体表 `AADServicePrincipalSignInLogs` 的 `ServicePrincipalName`/`AppId` 是主体，`IPAddress` 往往就是攻击者控制的出口。
- `UniqueTokenIdentifier` 是同一 token 在交互式与非交互式两条记录间的唯一关联键，比按时间窗模糊匹配可靠。
- 登录日志的默认保留期取决于许可与导出配置，Log Analytics 里受表保留期约束（默认 30 天，可按表调），超期即不可查。

```kusto
// 失败登录的账号/IP 聚类，先看爆破面
SigninLogs
| where TimeGenerated > ago(7d) and ResultType != 0
| summarize Failures = count(), Apps = dcount(AppDisplayName), First = min(TimeGenerated), Last = max(TimeGenerated)
        by UserPrincipalName, IPAddress, ResultType
| where Failures >= 5
| order by Failures desc
```

### AuditLogs 的操作名与提权路径

- 目录审计表 `AuditLogs` 的核心列：`OperationName`、`Category`、`Result`、`ResultReason`、`InitiatedBy`、`TargetResources`、`LoggedByService`、`CorrelationId`、`ModifiedProperties`。
- `InitiatedBy` 是三选一的 dynamic：`user`（含 `userPrincipalName`、`ipAddress`）、`servicePrincipal`（含 `appId`、`displayName`）、`app`（含 `displayName`、`servicePrincipalId`）。
- 提权类操作名：`Add member to role`、`Remove member from role`、`Add eligible member to role`（PIM）、`Add owner to application`、`Add app role assignment to service principal`、`Add delegated permission grant`、`Consent to application`。
- 持久化类：`Add service principal`、`Add service principal credentials`（加证书/密码）、`Update application – Certificates and secrets management`、`Add registered owner to device`。
- 侦察/横向类：`Reset password`、`Change user password`、`Update user`、`Add member to group`、`Add group member`。
- `ModifiedProperties` 是数组，每项含 `displayName`、`oldValue`、`newValue`；**旧值常常就是被替换掉的凭证或角色**，是还原「改之前是什么」的唯一来源。
- `Result` 取 `success`/`failure`/`timeout`；失败的角色分配同样有价值——说明尝试过但被权限挡住。
- `LoggedByService` 区分来源：`Core Directory`（常规目录）、`Self-service Password Management`、`B2C`、`PIM`，不同服务的操作名集合不同。
- 登录日志回答「谁进来了」，AuditLogs 回答「进来后改了什么」，两者靠 `CorrelationId` 与时间窗对齐。
- `TargetResources` 里的 `type` 有 `User`、`Group`、`Application`、`ServicePrincipal`、`Device`、`Role`，`id` 是对象 GUID 而非 UPN，跨表 join 要用 id。

```kusto
// 角色变更与同意授权：谁在什么时候把自己提上去
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in ("Add member to role", "Add eligible member to role", "Consent to application", "Add service principal credentials")
| extend Actor = tostring(coalesce(InitiatedBy.user.userPrincipalName, InitiatedBy.servicePrincipal.displayName)),
         ActorIp = tostring(InitiatedBy.user.ipAddress)
| mv-expand Target = TargetResources
| project TimeGenerated, OperationName, Result, Actor, ActorIp, Target = tostring(Target.displayName), TargetType = tostring(Target.type)
| order by TimeGenerated asc
```

### KQL 查询范式与时间处理

- 时间字面量只认 UTC：`datetime(2026-12-13T00:00:00Z)`；`datetime("2026-12-13 00:00:00")` 会被当 UTC 解析，写成本地时间就整体偏移。
- `datetime_utc_to_local()` 只用于展示，不要拿它做过滤条件；`ago(7d)`、`bin(TimeGenerated, 1h)` 都以 UTC 为基准。
- 表名大小写不敏感，但列名敏感：`TimeGenerated` 写成 `timegenerated` 会直接报未知列。
- `has` 按词匹配、`contains` 按子串、`startswith` 按前缀；IP 与资源 ID 用 `has`/`==`，路径前缀用 `startswith`。
- dynamic 字段两种取法：点号 `Location.countryOrRegion`（快，类型需匹配）与 `tostring(Location["countryOrRegion"])`（慢，但不会因缺字段报错）。
- `mv-expand` 展开数组字段（`TargetResources`、`ModifiedProperties`），展开后行数会膨胀，聚合前先想清楚粒度。
- `join kind=inner` 默认是 inner，跨表关联时两边都要先 `project` 减列，否则容易超查询限制。
- 大表查询先 `where TimeGenerated > ago(...)` 缩小分区，再 `summarize`；直接 `count()` 全表会扫全部数据。
- `take 10` 用于探字段，`limit` 是等价写法；探查阶段永远先 `take` 再写正式查询。

```kusto
// 不可能旅行：同一账号短时间内出现在不同国家
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress,
          Country = tostring(Location.countryOrRegion), City = tostring(Location.city)
| order by UserPrincipalName asc, TimeGenerated asc
| serialize
| extend PrevUser = prev(UserPrincipalName), PrevTime = prev(TimeGenerated),
         PrevIP = prev(IPAddress), PrevCountry = prev(Country)
| where UserPrincipalName == PrevUser and Country != PrevCountry
| project UserPrincipalName, PrevTime, TimeGenerated, PrevIP, IPAddress, PrevCountry, Country
```

### 跨租户、guest 与设备/风险的联合判读

- 单租户内的取证闭环是 `SigninLogs` + `AuditLogs` + `AzureActivity`；跨租户还要加 `HomeTenantId`、`ResourceTenantId`、`CrossTenantAccessType` 三列。
- `CrossTenantAccessType` 取值含 `none`、`b2bCollaboration`、`b2bDirectConnect`、`serviceProvider`；`b2bCollaboration` 是 guest 受邀访问，`b2bDirectConnect` 是 Teams 共享通道。
- guest 的 `UserPrincipalName` 常带 `#EXT#@` 后缀，`UserId` 是**资源租户**里的影子对象 ID，不是家乡租户的对象 ID——用它 join 家乡租户日志一定失败。
- `HomeTenantId != ResourceTenantId` 是最稳的跨租户判据，比看 UPN 后缀可靠（部分配置会隐藏后缀）。
- 条件访问对 guest 的评估发生在资源租户，`ConditionalAccessStatus` 反映的是资源租户策略，不是家乡租户策略。
- `RiskLevelDuringSignIn`（`none`/`low`/`medium`/`high`）是登录时的实时风险，`RiskState`（`none`/`confirmedSafe`/`remediated`/`dismissed`/`atRisk`）是事后处置状态，两者不同步是常态。
- `AADUserRiskEvents` 表记录风险检测明细（`RiskEventType` 如 `impossibleTravel`、`leakedCredentials`、`maliciousIPAddress`），比登录表的粗粒度标记更有解释力。
- 设备维度要联合 `DeviceDetail.deviceId` 与 `AADDeviceRegistration`? 若表不可用，就用 `AuditLogs` 的 `Add registered owner to device` 反查设备归属。
- 所有时间列都是 UTC；报告里写「凌晨 3 点」时必须标 `+08:00`，否则读者会按本地时区错开 8 小时。

## 攻击链与解题流程

### Step 1 定性证据源并对齐时间基准

**目的**：确认手上是 Storage 导出、LAW 表还是 Graph API 结果，把所有时间统一成 UTC 秒级。

**命令**：`jq -r '.[].eventTimestamp' *.json | sort | head -3; az monitor activity-log list --offset 7d --query "[].{t:eventTimestamp,op:operationName.value,who:caller}" -o table`

**失败分支**：`az` 未登录或无订阅权限时改用离线文件；若时间字段是 `2026-12-13T18:00:00.1234567+08:00` 形式，先确认偏移再转 UTC，不能直接砍掉后缀。

### Step 2 从 Activity Log 抽出控制面高危操作

**目的**：锁定删除、角色分配、密钥读取（`listKeys`）、网络规则放开这四类，得到「谁动了什么」。

**命令**：`jq -r '.[] | select(.operationName.value|test("DELETE|ROLEASSIGNMENTS/WRITE|LISTKEYS|NETWORKSECURITYGROUPS")) | [.eventTimestamp,.caller,.callerIpAddress,.operationName.value,.status.value,.resourceId] | @tsv' *.json | sort`

**失败分支**：结果为空且日志确实存在时，检查 `category.value` 是否只导了 `ServiceHealth`；类别缺了就换用 ARG 的 `resourcechanges`（14 天窗口）或去 LAW 查 `AzureActivity`。

### Step 3 用 Entra 登录日志定位初始访问

**目的**：判断攻击者是拿到了密码、绕过了 MFA，还是用服务主体/托管身份直接进场。

**命令**：`SigninLogs | where ResultType == 0 | summarize count() by UserPrincipalName, IPAddress, tostring(DeviceDetail.isCompliant), AuthenticationRequirement | order by count_ desc`

**失败分支**：登录日志缺失或保留期已过时，退到 `AuditLogs` 的 `Reset password` / `Add service principal credentials` 反推凭证变更时间点；再不行就用 Activity Log 的 `callerIpAddress` 与操作时间做粗对齐。

### Step 4 用 CorrelationId 把认证面与控制面缝起来

**目的**：证明「某次登录之后紧接着发生了某次资源操作」，形成因果链而不是时间巧合。

**命令**：`AzureActivity | join kind=inner (SigninLogs | project CorrelationId, UserPrincipalName, IPAddress, TimeGenerated) on CorrelationId | project TimeGenerated, OperationNameValue, Caller, IPAddress, UserPrincipalName`

**失败分支**：两边 `CorrelationId` 体系不同（控制面与认证面不一定共享）时，改成 `TimeGenerated` ±5 分钟窗口 + `CallerIpAddress == IPAddress` 的近似关联，并在结论里标注为「时间邻近，非强关联」。

### Step 5 落到数据面取 flag 或还原被读走的机密

**目的**：控制面只说明「谁改了配置」，真正的数据在 Key Vault/Storage/SQL，需要数据面日志或资源本身。

**命令**：`az keyvault secret show --vault-name <kv> --name <name> --query value -o tsv`（需权限）；离线场景查 `AZKVAuditLogs` 或 Storage 的 `StorageBlobLogs` 中 `OperationName` 为 `GetSecret`/`GetBlob` 的记录。

**失败分支**：数据面诊断日志未开启（最常见）时，改从资源侧取证：Key Vault 的密钥版本历史、Storage 的 `$logs` 容器、SQL 的审计表；都为空则只能依靠控制面时间线给出「谁有权限」的推断结论。

## 常见变体与绕过

- **只导了 Activity Log 的 Administrative 类别**：Security/Policy 类事件全缺，判据是日志里没有 `category.value == "Security"`；此时 MFA 变更、NSG 改动这类证据整体缺失。
- **诊断设置指向已删除的 LAW**：Storage 里只剩早期切片，判据是 Blob 路径的最后时间早于资源删除时间，且没有更新的 `PT1H.json`。
- **登录日志被拆到非交互表**：攻击者用 refresh token 长时间活动，`SigninLogs` 里只有最初一次，`AADNonInteractiveUserSignInLogs` 才是主体；判据是交互记录少而资源操作多。
- **guest 的 UPN 被隐藏后缀**：`#EXT#` 不出现，只能靠 `HomeTenantId != ResourceTenantId` 识别；判据是 `UserId` 在目标租户能解析、在家乡租户查不到。
- **服务主体凭证登录无 MFA 记录**：`AADServicePrincipalSignInLogs` 里没有 `AuthenticationRequirement` 语义，`ConditionalAccessStatus` 常为 `notApplied`；判据是主体为 appId 且 IP 与人类登录 IP 重合。
- **时间戳只到分钟**：部分导出（CSV/表格）截断了秒与毫秒，`eventTimestamp` 变成 `2026-12-13T10:00:00Z`；判据是多条事件时间完全相同，此时不能做先后排序，只能做同窗口聚类。
- **Activity Log 的 `caller` 是 appId 而非 UPN**：自动化用托管身份操作，`caller` 显示 GUID；判据是 `claims` 里有 `appid` 而无 `upn`，要去 `AADManagedIdentitySignInLogs` 找对应主体。
- **日志时区被二次转换**：CSV 在 Excel 里被当本地时间再存一次，出现整体 +8 或 -8；判据是同一事件的 `eventTimestamp` 与 `submissionTimestamp` 差值恰好 8 小时。
- **报告口径与日志口径不一致**：题目给的时间是本地时间（如「12 月 13 日晚 8 点」），日志是 UTC 12:00；判据是「按给的时间查不到任何事件，偏移 8 小时后全命中」。

## 工具与脚本模板

- `az monitor activity-log list --offset 7d --query "[].{...}" -o table`：不下 portal 直接拉订阅活动日志，`--offset` 支持 `7d`/`24h`。
- `az monitor diagnostic-settings list --resource <rid>`：确认某资源到底把日志送去了哪里、开了哪些类别。
- `az graph query -q "<KQL>" --first 1000`：ARG 查询，适合批量盘点资源与角色分配现状。
- `az rest --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?..."`：直接打 Graph，需要 `AuditLog.Read.All`，支持 `$filter`/`$top`。
- `azcopy copy '<blob-url-with-SAS>' ./logs --recursive`：把整棵 `insights-activity-logs` 容器拉到本地再离线分析。
- `jq` 的 `group_by`/`@tsv`/`test()`：Activity Log JSON 数组的主力加工工具。
- `Kusto.Explorer` / `Azure Data Explorer`：本地连 LAW 跑 KQL，比 portal 编辑器好用，支持结果导出。
- `Microsoft Sentinel` 的 hunting 查询库：现成的「异常角色分配」「新应用同意」查询可直接改字段复用。
- `Azure/Azure-Sentinel` GitHub 仓库：官方检测规则集合，KQL 写法与字段名可当参考手册。
- `Get-AzActivityLog`（Az PowerShell）：在 Windows 侧批量导出，`-StartTime`/`-EndTime` 接受 `[datetime]`。
- `lnav` / `jless`：交互式浏览大 JSON，按字段过滤比 `jq` 试错快。
- `pandas` + `pyarrow`：把小时切片读成 DataFrame 做时间线与 IP 聚类。

```python
# Activity Log 小时切片 → 统一 UTC 时间线（依赖：pandas；用法 python tl.py ./logs）
import glob, json, os, sys
import pandas as pd

rows = []
for path in glob.glob(os.path.join(sys.argv[1], "**", "PT1H.json"), recursive=True):
    with open(path, encoding="utf-8") as fh:
        for e in json.load(fh):
            rows.append({
                "utc": pd.to_datetime(e.get("eventTimestamp"), utc=True),
                "op": (e.get("operationName") or {}).get("value"),
                "caller": e.get("caller"),
                "ip": e.get("callerIpAddress"),
                "status": (e.get("status") or {}).get("value"),
                "rid": e.get("resourceId"),
                "cid": e.get("correlationId"),
            })
df = pd.DataFrame(rows).sort_values("utc")
df["local"] = df["utc"].dt.tz_convert("Asia/Shanghai")
print(df.head(20).to_string(index=False))
df.to_csv("activity_timeline.csv", index=False)
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 按题目时间查不到任何事件 | 题目用本地时间，日志全是 UTC | 先按 UTC 查 ±12 小时宽窗，再锁定偏移量 |
| Activity Log 里没有读 Secret 的记录 | Activity Log 只记控制面，`GetSecret` 属数据面 | 去查 Key Vault 诊断日志（`AZKVAuditLogs`）或 Storage 的 `$logs` |
| `caller` 是 GUID 看不出是谁 | 自动化用服务主体/托管身份 | 用 `claims.appid` 反查 `AADServicePrincipalSignInLogs` |
| guest 在目标租户查不到登录 | 影子对象 ID 与家乡租户不同 | 用 `HomeTenantId`/`ResourceTenantId` 两列定位，别用 UPN 直连 |
| `ConditionalAccessStatus=failure` 却登录成功 | 策略为 report-only 或未覆盖该应用 | 结合 `ResultType` 与 `AuthenticationRequirement` 判断实际拦截效果 |
| 合并多天切片后顺序错乱 | 文件名排序不等于时间排序，`h=9` 会排在 `h=10` 后面 | 解析路径里的 `y/m/d/h` 成 datetime 再排序，别用字符串排序 |
| ARG 查询结果条数比预期少 | 单次返回有行数上限且未翻页 | 用 `--first` 配合 `skip` 分页，或把查询拆成多个 `where` |
| 时区转换后差 8 小时且方向反了 | 把 UTC 当本地再转一次，或符号写反 | 统一 `tz_localize("UTC").tz_convert("Asia/Shanghai")`，禁止 `tz_localize` 本地时区 |

- 验证：`eventTimestamp` 升序排列后无倒挂，且每条 `submissionTimestamp >= eventTimestamp`，才算时间线可用。
- 验证：`CallerIpAddress` 与 `SigninLogs.IPAddress` 能对上同一公网 IP，才算把控制面操作归因到某次登录。
- 验证：`AuditLogs.ModifiedProperties` 的 `oldValue` 与当前配置不同、`newValue` 与当前一致，才算还原出变更方向。
- 验证：guest 的 `UserId` 在 `ResourceTenantId` 对应租户能解析出对象，才算跨租户结论成立。
- 验证：数据面结论必须有 `AZKVAuditLogs`/`StorageBlobLogs` 的对应记录支撑；只有控制面时结论只能写到「有权限且时间吻合」，不能写「读到了」。

## 进阶方向

- 用 `CorrelationId` 与控制面/认证面的真实共享率做统计，给出「多大比例的登录能强关联到资源操作」，避免把时间邻近当因果。
- 研究 `Claims_d` 里的 `acrs`、`amr` 声明，验证 MFA 究竟是满足了还是被条件访问豁免，这比 `ConditionalAccessStatus` 更细。
- 对 PIM（`Add eligible member to role`）做时间线还原：从 eligible 到 active 的激活窗口，往往就是攻击者的实际作业时间。
- 验证 Storage 诊断 Blob 的写入完整性：对比 `PT1H.json` 的条数与 LAW 中同小时的 `AzureActivity` 计数，找出被删或被覆盖的切片。
- 构造服务主体凭证登录的最小复现（client credential flow），确认在 `AADServicePrincipalSignInLogs` 里留下哪些字段、哪些字段恒为空。
- 研究跨租户访问策略（`CrossTenantAccessPolicy`）变更在 `AuditLogs` 中的操作名与生效延迟，用于判断「谁打开了门」。

## 参考来源

- Azure Monitor 文档：Activity log（类别、schema、保留期与导出），https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log （访问于 2026-12-13）
- Azure Monitor 文档：Activity log event schema（`operationName`/`callerIpAddress`/`eventTimestamp` 字段），https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema （访问于 2026-12-13）
- Azure Monitor 文档：Diagnostic settings（类别与目标：LAW/Storage/Event Hub），https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings （访问于 2026-12-13）
- Azure Resource Graph 文档：Overview（跨订阅查询与 `resourcechanges`），https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview （访问于 2026-12-13）
- Entra ID 文档：Sign-in logs in Microsoft Entra ID（字段与错误码），https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins （访问于 2026-12-13）
- Entra ID 文档：Audit logs in Microsoft Entra ID（`InitiatedBy`/`TargetResources`），https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs （访问于 2026-12-13）
- Microsoft Graph 文档：signIn resource type（`conditionalAccessStatus`/`deviceDetail`/`riskLevelDuringSignIn`），https://learn.microsoft.com/en-us/graph/api/resources/signin （访问于 2026-12-13）
- Kusto 查询语言文档（`datetime`、`mv-expand`、`serialize`、`prev`），https://learn.microsoft.com/en-us/kusto/query/ （访问于 2026-12-13）
