---
title: "CTF Forensics - Azure 诊断设置关闭与保留期缩短"
categories: ["forensics"]
topics:
  - "Azure 诊断设置（diagnosticSettings）删除与类别裁剪"
  - "Activity Log 90 天窗口与三类导出出口"
  - "retentionPolicy 归零与存储生命周期清理"
  - "Azure Policy DeployIfNotExists 的补位边界"
  - "租户级事件、Defender 连续导出与旁路证据"
signals:
  - "Activity Log 出现 `Microsoft.Insights/diagnosticSettings/delete`，同一 caller 无对应 `write`"
  - "订阅诊断设置 `logs` 数组只剩 `Administrative`，`Security`/`Policy` 类别消失"
  - "存储容器 `insights-activity-logs` 最后一个 blob 的 `Last-Modified` 停在缺口起点"
  - "`AzureActivity` 表按 `bin(TimeGenerated,1h)` 统计在 T 之后归零，其他表仍有数据"
  - "`retentionPolicy.days` 由 365 改为 0，而 `storageAccountId` 仍非空"
  - "Event Hub 命名空间 `IncomingMessages` 指标断崖，但命名空间与授权规则仍存在"
  - "Policy 合规显示 `NonCompliant`，却没有任何 `Microsoft.Resources/deployments` 修复记录"
  - "存储账户新增 `managementPolicies` 规则，delete 动作阈值为 1 天"
load_when: "排查 Azure 侧日志缺口、判断诊断设置是否被人为关闭或保留期被压缩时加载本文"
---

# CTF Forensics - Azure 诊断设置关闭与保留期缩短
> **适用版本**：ARM 诊断设置（`Microsoft.Insights/diagnosticSettings`，2017 起 GA 的订阅级与资源级两套作用域）与 Activity Log 平台日志；门户、Azure CLI、REST、Bicep 均走同一控制面。
> **最后更新**：2026-12-14
> **覆盖**：删除诊断设置、裁剪日志类别、把 retentionPolicy 归零、用生命周期规则清历史 blob，以及这些动作在 Activity Log、存储 blob、Log Analytics、Event Hub 上留下的对账点。
> **参考**：文末 8 条 Microsoft Learn 文档与 REST 规范；版本行为以各订阅实际 API 版本为准。
> **边界**：与 `knowledge/forensics-cloud-azure.md` 分工——那边写 Azure 通用取证面与资源日志字段，本文只写「制造缺口」的原语和反推方法；跨云日志管线见 `knowledge/forensics-cloud.md`，GCP 侧见 `knowledge/forensics-gcp-sink-removal.md`。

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

先判断这是「平台没产生」还是「产生了但没落盘」。Azure 的平台日志与控制面事件默认就会生成，因此绝大多数缺口都落在第二条上，这也决定了补证方向：去平台侧 90 天窗口里捞，而不是去恢复被删掉的 blob。

| 观察点 | 说明 |
| --- | --- |
| `OperationNameValue` 含 `diagnosticSettings/delete`，且 caller 与五分钟前的 `write` 相同 | 人为拆除；若是资源删除导致的级联清理，`delete` 会伴随同资源 `.../delete` |
| 订阅诊断设置 `properties.logs` 只剩 `Administrative` | 定向消音：`Security`、`Policy`、`Alert` 被裁掉，仍有部分日志，最容易被误判为「日志正常」 |
| `retentionPolicy.days=0` 且 `storageAccountId` 未变 | 保留期压缩；blob 不会立刻消失，但生命周期规则或诊断设置自身的清理会在数天内抹掉历史 |
| blob 路径 `insights-activity-logs/.../PT1H.json` 最后一小时片之后无新片 | 出口断流；注意 blob 路径里的 `y=/m=/d=/h=/m=` 是写入时间而非事件时间 |
| `AzureActivity` 表在 T 处断崖，`AzureDiagnostics` 仍有其他资源记录 | 只关了订阅级出口，资源级诊断设置还活着，缺口是局部的 |
| Event Hub 的 `IncomingMessages` 归零而命名空间仍在 | 目标被摘（授权规则删除或诊断设置改目标），不是 Event Hub 本身故障 |
| 存储账户新增 `managementPolicies`，delete 阈值 1 天 | 主动清历史；生命周期策略自身是 `Microsoft.Storage/storageAccounts/managementPolicies/write` |
| Policy 合规长期 `NonCompliant` 但无 remediation 部署 | 策略处于 `DoNotEnforce`，或 assignment 的托管身份已失去 `diagnosticSettings` 写权限 |
| 同一 `correlationId` 下先删诊断设置、后删角色分配 | 先摘日志再收权限，典型的收尾顺序 |
| caller 是 `appId` 而非用户 UPN | 自动化或服务主体操作，需去 Entra 登录日志与 `servicePrincipalSignInActivities` 找来源 |

一个容易忽略的点：**诊断设置是父资源的子资源**。删除父资源（VM、Key Vault、存储账户）会连带删除其诊断设置，此时 Activity Log 里通常只有父资源的 `delete`，没有单独的 `diagnosticSettings/delete`。看到「资源没了、日志也没了」时，不能直接判定为反取证，要先确认父资源删除事件的时间与缺口起点是否重合。

## 核心知识点

### 诊断设置的对象模型：一个父资源、三种出口、两层作用域

诊断设置的 `id` 是父资源 id 加 `/providers/Microsoft.Insights/diagnosticSettings/<name>`。作用域有三层，能力完全不同：

- 订阅级：`/subscriptions/<sub>/providers/Microsoft.Insights/diagnosticSettings/<name>`，管 Activity Log 的平台类别（`Administrative`、`Security`、`Policy`、`Alert`、`ServiceHealth`、`Recommendation`、`Autoscale`、`ResourceHealth`）。
- 资源级：挂在具体 RP 下，类别由该 RP 的 `diagnosticSettingsCategories` 决定，例如 Key Vault 的 `AuditEvent`、存储的 `StorageRead`/`StorageWrite`。
- 租户/管理组级：管理组、策略、租户级资源的事件不走订阅诊断设置，删订阅设置动不到它们。

三种出口可以并存，也可以只留一种：

```json
{
  "properties": {
    "storageAccountId": "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<sa>",
    "workspaceId": "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<la>",
    "eventHubAuthorizationRuleId": "/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.EventHub/namespaces/<ns>/authorizationRules/<rule>",
    "logs": [
      { "category": "Administrative", "enabled": true },
      { "category": "Security", "enabled": false }
    ],
    "retentionPolicy": { "enabled": true, "days": 0 }
  }
}
```

`logs[].category` 与 `logs[].categoryGroup`（`audit` / `allLogs`）互斥；`retentionPolicy` 只对存储账户出口生效，对 Log Analytics 出口早已被忽略（工作区自己的保留期说了算）。这意味着「把 days 改成 0」只在存储出口上有直接效果，在 LA 出口上只是噪音，取证时不要被它误导。

### 关闭动作本身被谁记录：Activity Log 的自反性

Activity Log 是平台日志，不是「你开了诊断设置才有」的日志。订阅级 ARM 控制面操作（包括对 `diagnosticSettings` 的写和删）会以 `Administrative` 类别写入平台侧，保留 90 天，可用 `az monitor activity-log list` 或 REST `Microsoft.Insights/eventtypes/management/values` 读取。所以删除诊断设置并不能让「删除」这件事消失，只能让它的持久化副本消失。

关键字段：

- `operationName.value`：如 `Microsoft.Insights/diagnosticSettings/delete`，大小写不敏感但拼写固定。
- `caller`：UPN 或服务主体 `appId`；与 `claims` 里的 `appid`、`objectidentifier` 交叉可确认是用户还是应用。
- `callerIpAddress`：注意这是 ARM 前端看到的地址，走 Private Link 或代理时会失真。
- `correlationId`：同一次部署/脚本的多条操作共享，可用于把「删诊断设置、删角色、删策略分配」串成一条链。
- `properties.statusCode`：`OK` 之外的值说明尝试过但失败，失败尝试同样有价值。
- `userAgent`：`azure-cli`、`azsdk-python-*`、`Bicep` 等指纹，能区分手工与流水线。

自反性有个硬边界：**90 天**。如果攻击者先删持久化出口、再等 90 天，平台侧也过期，此时唯一的补证是第三方副本（SIEM、Defender 连续导出、存储不可变快照）。反过来，若缺口发生在 90 天内，优先从平台侧捞，不要先去恢复存储。

### 保留期与存储层的四个可裁剪点

「保留期」不是单一开关，至少有四处可以动手：

1. 诊断设置 `retentionPolicy.days`：只对 storage 出口生效，设为 0 表示不按设置清理（此时由生命周期规则决定），设为 1–365 表示到期删除。
2. Log Analytics 工作区 `retentionInDays`：交互式保留默认 30 天，可上调；更长的历史要靠归档层与搜索作业，改小保留期是审计事件 `Microsoft.OperationalInsights/workspaces/write`。
3. 存储生命周期 `managementPolicies`：`delete` / `tierToCold` 规则按 `daysAfterModificationGreaterThan` 计算，常被设成 1 天，比诊断设置更快。
4. Event Hub `messageRetentionInDays`：标准层 1–7 天，是三个出口里最短的一环，常被忽略。

缺口长度约等于 `min(三个出口的实际保留, 平台侧 90 天)`。判断「能不能补回来」时，先算这个最小值，再看有没有第四个副本（SIEM 冷存储、Defender 导出、客户自建转发）。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| 订阅级诊断设置（2017 GA，`Microsoft.Insights/diagnosticSettings`） | 删除即停止落盘，事件仍在平台侧 90 天 | 仍有效；删除动作本身可审计，是主要反推入口 |
| Activity Log 平台保留 90 天 | 超过 90 天只能靠导出副本 | 未变；不要假设「导出过一次就永久有」 |
| 诊断设置 `retentionPolicy` 对 LA 出口 | 早已不生效，改它不改变 LA 数据 | 仍不生效；只在 storage 出口有意义 |
| 存储生命周期 `managementPolicies` | 可把历史 blob 压到 1 天内删除 | 仍有效；策略写入是独立审计事件 |
| 旧版「Activity Log 导出」（Log Profiles） | 逐步被诊断设置取代 | 新订阅不应再依赖；老订阅若仍在用，删除路径不同，需按实际 API 验证（未验证） |
| NSG 流日志 → VNet 流日志 | 新建 NSG 流日志已受限，存量按公告退役 | 官方公告的退役时间以 2027-09-30 为节点，实际以订阅公告为准（未验证具体日期） |

这张表要反过来用：看到「老式 Log Profiles 还在」就说明该订阅的日志管线是历史遗留，删除行为可能与文档描述不一致；看到「只有 LA 出口」就说明 retentionPolicy 归零是假动作，真正要查的是工作区保留期。

### 矛盾点：删除事件、指标断崖与 blob 尾巴的三方对账

单看任何一方都能自圆其说，三方对账才会露馅：

- **删除事件时间 vs blob 最后写入时间**：正常删除后，最后一个 blob 的 `Last-Modified` 应略晚于删除事件（缓冲写入）；若 blob 尾巴明显早于删除事件，说明出口在更早就断了，删除只是补刀。
- **指标斜率 vs 事件量**：`IncomingMessages` 是分钟级指标，删除诊断设置后应阶梯下降而不是瞬间归零；瞬间归零更像授权规则被删。
- **表内自证**：如果删除前 Activity Log 已导出到 LA，那么 LA 里会有一条 `diagnosticSettings/delete` 的 `Administrative` 记录，它的 `TimeGenerated` 就是缺口起点，可直接用来切分「删之前」和「删之后」。
- **类别级缺口 vs 全量缺口**：只缺 `Security` 而 `Administrative` 完整，说明是类别裁剪；全缺才是设置删除或出口删除。

### 补洞：租户级事件、策略侧与 Defender 旁路

平台侧 90 天之外，还有几条不依赖被删出口的补证路径：

- **租户/管理组作用域**：管理组、策略分配、租户级资源的事件不在订阅诊断设置里，删订阅设置不影响它们。
- **Azure Policy**：`DeployIfNotExists` 能在资源创建/更新时自动重建诊断设置，但只在评估触发时生效；`enforcementMode: DoNotEnforce` 或托管身份失权时不修复。合规快照的保留期有限，且合规状态不等于「当时写了日志」。
- **Defender for Cloud 连续导出**：通过 `Microsoft.Security/automations` 把告警与推荐导出到 LA/Event Hub，删除 automation 本身是审计事件；它不替代 Activity Log，但能证明「某段时间有人在这个订阅里动过手」。
- **存储数据面日志**：若存储账户开了 blob 读/写诊断，能看到谁在删 `insights-activity-logs` 容器里的 blob；该日志默认不开，别假设一定有。
- **ARM 模板部署历史**：`Microsoft.Resources/deployments` 保留了部署参数与时间，能还原「哪次部署删了设置」，但部署历史同样可被清理（`deployments/delete`）。

## 攻击链与解题流程

### Step 1 固定诊断设置基线

**目的**：在动手之前先记录「正常长什么样」，否则后面无法证明缺口。

**命令**：

```bash
SUB=<subscription-id>
# 订阅级诊断设置：名称、目标、类别、保留期
az monitor diagnostic-settings subscription list --subscription "$SUB" -o json > diag_sub_before.json
# 资源级：先拿资源 id，再逐个列
az resource list --subscription "$SUB" -o tsv --query "[].id" | while read -r id; do
  az monitor diagnostic-settings list --resource "$id" -o json
done > diag_res_before.json
# 可用类别（判断有没有被裁）
az monitor diagnostic-settings categories list --resource "$id" -o table
```

**失败分支**：`AuthorizationFailed` 说明当前身份没有 `Microsoft.Insights/diagnosticSettings/read`，换身份而不是换命令；资源刚删除会返回 `ResourceNotFound`，此时应改查 Activity Log 的删除事件；`--subscription` 与登录上下文不一致时 CLI 会静默用默认订阅，务必显式传参。

### Step 2 从 Activity Log 里切出缺口窗口

**目的**：找到删除动作的精确时间与操作者，确定缺口起点。

**命令**：

```bash
az monitor activity-log list --subscription "$SUB" \
  --start-time 2026-09-01T00:00:00Z --max-events 5000 \
  --query "[?contains(operationName.value,'diagnosticSettings')].{t:eventTimestamp,op:operationName.value,caller:caller,ip:callerIpAddress,cid:correlationId,status:properties.statusCode}" \
  -o table
```

等价的 KQL（若 LA 里还有历史）：

```kusto
AzureActivity
| where TimeGenerated > ago(90d)
| where OperationNameValue has "diagnosticSettings"
| project TimeGenerated, OperationNameValue, Caller, CallerIpAddress, CorrelationId, ActivityStatusValue
| order by TimeGenerated desc
```

**失败分支**：`--start-time` 超过 90 天返回空而不是报错，容易误判「没有删除」；LA 工作区已被删时查询直接失败，此时只能走 REST 平台接口；`AzureActivity` 若只导了部分类别，看不到 `Security` 类的删除，需要用 `AzureDiagnostics` 里的 `AzureActivity` 表或 `InsightsMetrics` 交叉。

### Step 3 回溯操作者身份与工具

**目的**：把 `caller` 从字符串变成可归因的主体，区分人、脚本、流水线。

**命令**：

```bash
# 同一 correlationId 的全部操作
az monitor activity-log list --subscription "$SUB" --offset 7d \
  --query "[?correlationId=='<cid>']" -o json
# 服务主体登录（需要 Entra 日志权限）
az rest --method get --url "https://graph.microsoft.com/v1.0/auditLogs/signIns?\$filter=appId eq '<appid>'&\$top=50"
# 角色分配变更
az role assignment list --all --query "[?contains(scope,'$SUB')]" -o table
```

**失败分支**：服务主体没有交互式登录记录，`signIns` 查不到属正常，应改查 `servicePrincipalSignInActivities`；Entra 日志保留期短于 90 天时需从 SIEM 取；`az rest` 的 `$filter` 在 PowerShell 里要转义 `$`，否则被当变量展开。

### Step 4 三出口对账

**目的**：确认哪个出口先断、缺口有多长、还能不能补。

**命令**：

```bash
SA=<storage-account>; CT=insights-activity-logs
az storage blob list --account-name "$SA" --container-name "$CT" --auth-mode login \
  --query "sort_by([].{n:name,t:properties.lastModified},&t)[-5:]" -o table

az monitor metrics list --resource "$EH_ID" \
  --metric IncomingMessages --interval PT5M --aggregation Total -o table

# LA 侧按小时计数
az monitor log-analytics query -w "$WS_ID" \
  --analytics-query "AzureActivity | summarize c=count() by bin(TimeGenerated,1h) | order by TimeGenerated desc | take 48"
```

**失败分支**：`--auth-mode login` 需要存储数据面角色（如 `Storage Blob Data Reader`），只有管理面 Reader 会 403；容器不存在时 `blob list` 报 `ContainerNotFound`，这本身就是「从来没导出过」的证据；Event Hub 指标需要 `Microsoft.Insights/metrics/read`，缺失时返回空数组而非报错。

### Step 5 产出缺口报告

**目的**：把「删了」变成可复核的时间线与影响面，供后续取证或复盘。

**命令**：

```bash
cat > gap_report.md <<'EOF'
| 项 | 值 |
| --- | --- |
| 缺口起点 | <删除事件时间> |
| 缺口终点 | <最后一条持久化记录 / 仍持续> |
| 受影响类别 | Administrative, Security, Policy ... |
| 剩余出口 | storage / LA / EH / 无 |
| 平台侧可回溯至 | 删除时间 + 90 天 |
| 操作者 | caller + appId + IP |
EOF
```

**失败分支**：不要用 blob 时间当缺口起点（写入有延迟）；不要用「LA 里最后一条记录」当终点（可能只是那几类日志本来就不多）；报告里必须写「未验证」的推断，例如「疑似同一主体」需要有 correlationId 或 IP 支撑。

## 常见变体与绕过

1. **只删订阅级出口，保留资源级**：Activity Log 断了，Key Vault、存储的资源日志还在，取证时容易因为「还有日志」而误判为未动手。判据是 `AzureActivity` 断崖而 `AzureDiagnostics` 正常。
2. **保留出口、裁掉类别**：把 `Security`、`Policy` 的 `enabled` 设为 false，`Administrative` 留着。比全删隐蔽，因为日志量只下降一部分；需要拉 `diagnosticSettings` 的历史版本（部署历史或 GitOps 仓库）才能看出类别变化。
3. **retentionPolicy 归零但不删设置**：`days: 0` 让诊断设置不再主动清理，若同时没有生命周期规则，历史反而保留；这是「假动作」，不要看到 0 就断定历史被清。
4. **生命周期规则清历史**：`managementPolicies` 加一条 delete 规则，阈值 1 天，比改诊断设置更彻底，且审计事件在存储账户上而不是 Monitor 上，容易被漏查。
5. **改目标到「死」存储账户**：把 `storageAccountId` 指到一个已删除或无权写入的账户，诊断设置看起来还在，实际写入失败；Activity Log 里只有 `write`，没有错误明细，需要看存储端 `Egress`/`Ingress` 或诊断设置 `status`。
6. **删 Event Hub 授权规则**：诊断设置本身不改，但 `eventHubAuthorizationRuleId` 指向的规则被删，出口静默失效；`IncomingMessages` 归零而设置仍在，是这个变体的特征。
7. **删工作区**：`Microsoft.OperationalInsights/workspaces/delete` 会让 LA 出口整体消失，且工作区软删除窗口有限；这是「删容器」而非「删管道」，恢复成本最高。
8. **策略豁免**：给资源加 `excludedResources` 或把 assignment 设为 `DoNotEnforce`，让 `DeployIfNotExists` 不再重建诊断设置；策略侧有 `policyAssignments/write` 与 `policyExemptions/write` 记录。
9. **随资源删除级联**：直接删 VM/Key Vault，诊断设置跟着没；此时只有父资源删除事件，没有 `diagnosticSettings/delete`，需要靠资源 id 关联。
10. **跨订阅搬迁**：资源移动到另一订阅后，原订阅的诊断设置通常不会跟随（以资源移动文档为准，未验证所有 RP），形成「资源在新订阅、日志在旧订阅断掉」的错位。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 备注 |
| --- | --- | --- |
| `az monitor diagnostic-settings subscription list` | 订阅级设置清单 | `--subscription` 必显式 |
| `az monitor diagnostic-settings list --resource` | 资源级设置清单 | 需要资源 id |
| `az monitor diagnostic-settings categories list` | 该资源可用类别 | 判断类别是否被裁 |
| `az monitor activity-log list` | 平台侧 90 天事件 | 支持 `--start-time` |
| `az rest --url .../eventtypes/management/values` | 直读 Activity Log REST | 适合跨订阅批量 |
| `az monitor metrics list` | Event Hub / 存储指标 | 看断崖时间 |
| `az monitor log-analytics query` | LA 侧对账 | KQL |
| `az storage blob list` | 导出 blob 尾巴 | 需数据面角色 |
| `az policy state list` | 合规状态 | 不等于日志存在 |
| `az deployment sub list` | 部署历史 | 可还原删除动作 |
| `Get-AzDiagnosticSetting` | PowerShell 等价 | 老环境常用 |
| `az resource graph query` | 当前配置快照 | 无历史，别当时间线 |

只读巡检脚本（PowerShell，全部是 `list/show`，不写任何资源）：

```powershell
# 只读：枚举订阅内所有诊断设置，标出缺少 audit 关键类别的资源
param(
    [Parameter(Mandatory = $true)][string]$SubscriptionId
)
$ErrorActionPreference = "Stop"
az account set --subscription $SubscriptionId | Out-Null

# 1) 订阅级：打印类别与保留期
$sub = az monitor diagnostic-settings subscription list --subscription $SubscriptionId -o json | ConvertFrom-Json
foreach ($s in $sub.value) {
    $cats = ($s.properties.logs | Where-Object { $_.enabled } | ForEach-Object { $_.category }) -join ","
    "{0}`t{1}`t{2}" -f $s.name, $cats, $s.properties.retentionPolicy.days
}

# 2) 资源级：只对前 200 个资源抽样，避免打爆 ARM 限流
$ids = az resource list --subscription $SubscriptionId --query "[].id" -o tsv | Select-Object -First 200
foreach ($id in $ids) {
    $cfg = az monitor diagnostic-settings list --resource $id -o json 2>$null | ConvertFrom-Json
    if (-not $cfg.value -or $cfg.value.Count -eq 0) {
        "NO-DIAG`t$id"
        continue
    }
    foreach ($d in $cfg.value) {
        $hasAudit = ($d.properties.logs | Where-Object { $_.enabled -and ($_.category -match 'Audit|Administrative|Security') }).Count -gt 0
        if (-not $hasAudit) { "NO-AUDIT`t$id`t$($d.name)" }
    }
}
```

运行前确认 `az account show` 指向目标订阅；脚本只读，不会触发任何 `write`/`delete`，可安全用于比赛现场。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 blob 写入时间当事件时间 | 缺口起点比实际早 1 小时 | 看 blob 路径的 `h=` 与事件 `TimeGenerated` 的差值，通常 < 1 小时 |
| 认为删了诊断设置就没有记录 | 平台侧 90 天内仍可查删除事件 | `az monitor activity-log list --start-time <T-1d>` 直接验证 |
| 把 `retentionPolicy.days=0` 当「立即删除」 | 历史仍在，或由生命周期规则决定 | `az storage blob list` 看实际最后写入时间 |
| 把 LA 保留期与诊断设置保留期混为一谈 | 改诊断设置后 LA 数据没变 | 查 `retentionInDays`，不是 `retentionPolicy` |
| 只看 `Administrative` 类别就下结论 | 漏掉 `Security`/`Policy` 被裁 | 拉 `categories list` 与历史设置做差集 |
| 资源删除时找不到 `diagnosticSettings/delete` | 误判为未关闭 | 用父资源 `delete` 事件的时间与缺口对齐 |
| 用 `callerIpAddress` 定位人 | 代理/Private Link 下地址失真 | 与 `claims`、Entra 登录日志交叉 |
| 忽略 Event Hub 7 天保留 | 以为还能从 EH 补 30 天 | 查 `messageRetentionInDays` |
| 把 Policy `NonCompliant` 当「没日志」 | 合规状态与日志落盘无必然关系 | 直接查目标出口的 blob/表计数 |

## 进阶方向

- **跨订阅的缺口拼接**：同一租户下多个订阅各自删出口，平台侧事件仍在，但时间线需要按 `correlationId` 与 `caller` 合并；可写只读脚本按租户聚合。
- **诊断设置的「幽灵写入」**：目标账户存在但写入失败（权限、防火墙、已删容器），设置状态仍显示已启用；需要从目标端反查，属于未充分验证的方向。
- **Log Profiles 老管线**：老订阅若仍用旧导出，删除路径与诊断设置不同，字段也可能缺 `properties.logs`；具体行为需按订阅实际 API 验证（未验证）。
- **Defender 连续导出与 automation 的删除顺序**：先删 automation 还是先删诊断设置，会在不同日志里留下不同顺序，可作为归因特征；目前缺少公开的对照样本（未验证）。
- **存储不可变策略**：对 `insights-activity-logs` 容器加 immutability，可把「删历史」变成不可能；这是防御侧最有效的一步，值得在复盘里量化成本。

## 参考来源

- [Azure Monitor Activity log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log) （访问于 2026-12-14）
- [Diagnostic settings in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/diagnostic-settings) （访问于 2026-12-14）
- [Azure Activity log event schema](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log-schema) （访问于 2026-12-14）
- [Diagnostic Settings - REST API](https://learn.microsoft.com/en-us/rest/api/monitor/diagnostic-settings) （访问于 2026-12-14）
- [Resource logs in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/resource-logs) （访问于 2026-12-14）
- [Azure Policy DeployIfNotExists effect](https://learn.microsoft.com/en-us/azure/governance/policy/concepts/effect-deploy-if-not-exists) （访问于 2026-12-14）
- [Platform logs in Azure Monitor](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/platform-logs-overview) （访问于 2026-12-14）
- [Optimize costs by automating storage lifecycle](https://learn.microsoft.com/en-us/azure/storage/blobs/lifecycle-management-overview) （访问于 2026-12-14）
