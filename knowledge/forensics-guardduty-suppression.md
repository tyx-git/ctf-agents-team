---
title: "CTF Forensics - GuardDuty 抑制规则与自动归档"
categories: ["forensics"]
topics:
  - "GuardDuty 抑制规则与归档语义"
  - "Detector 停用与删除的差别"
  - "下游副本：Security Hub、EventBridge 与 S3 导出"
  - "组织成员与委派管理员的可见边界"
signals:
  - "事件历史出现 guardduty.amazonaws.com 的 CreateFilter 或 UpdateFilter"
  - "GetDetector 返回 Status=DISABLED 或该 region 已无 detector"
  - "EventBridge 上 GuardDuty Finding 规则的匹配数归零"
  - "Security Hub 中同一 finding type 条数与 ListFindings 不一致"
  - "S3 导出桶的 findings 对象停止增长"
  - "ListMembers 的 RelationshipStatus 出现 Removed 或 Resigned"
  - "某 finding type 在 D 日后归零但高风险 API 调用持续"
  - "CreateFilter 的 FindingCriteria 出现单一宽条件或空条件集"
load_when: "告警量突然归零但云上高危 API 仍在、需要判断是抑制规则、Detector 停用还是下游断供时加载本文"
---

# CTF Forensics - GuardDuty 抑制规则与自动归档

> **适用版本**：Amazon GuardDuty 抑制规则与 detector 生命周期，含多账号与 EventBridge 下游，2026-12 API 口径
> **最后更新**：2026-12-14
> **覆盖**：用抑制、归档、停用、删除让 finding 消失的六类原语，以及从下游副本反推被压制窗口的方法
> **参考**：GuardDuty 抑制规则文档、Stealth finding 文档、findings 导出文档（见文末）
> **边界**：与 `forensics-cloud` 分工在「云检测面的整体缺口」，与 `forensics-cloud-azure` 分工在「跨云告警抑制对照」；日志源头停用见 `forensics-cloudtrail-stoplogging`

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

GuardDuty 的「消失」有四种完全不同的形态，混淆它们会导致整条时间线错位：**被归档**（还在库里）、**被停用**（detector 还在但不产出）、**被删除**（detector 与历史 finding 一起没）、**下游断供**（GuardDuty 里还在，但没人收到）。

| 看到的 | 说明 | 落地动作 |
| --- | --- | --- |
| `GetDetector` 返回 `Status: DISABLED` | detector 被暂停，历史 finding 仍在，不再产生新的 | 用 `UpdateDetector` 的 `UpdatedAt` 定停用时刻 |
| `ListDetectors` 该 region 为空 | detector 被 `DeleteDetector` 删除，历史 finding 一并销毁 | 以事件历史里的 `DeleteDetector` 定断点 |
| 默认视图告警归零但 `ListFindings` 带 `service.archived=true` 有数据 | 抑制规则在归档，不是删除 | 读 `ListFilters` 的 `FindingCriteria` |
| Security Hub 里条数远少于 GuardDuty | 归档后的 finding 不再下发，下游被切断 | 比对同一 `finding type` 的两侧计数 |
| EventBridge 的 `GuardDuty Finding` 规则匹配数归零 | 下游副本链路断（规则被禁用或目标失效） | 查 `DisableRule` / `RemoveTargets` 事件 |
| S3 导出桶在 D 日后不再新增 `jsonl.gz` | `DeletePublishingDestination` 或桶侧被改 | 查导出目标与桶策略两处 |
| `ListMembers` 出现 `Removed` / `Resigned` | 成员被移出，中心账号失去该账号视角 | 查 `DisassociateMembers` / `DisassociateFromAdministratorAccount` |
| 同一 `type` 在 D 日前后完全断档但 CloudTrail 高危调用持续 | 检测面被单点压制，攻击未停 | 以 D 日为界重跑该 type 的 `ListFindings` |

判据的关键在「对照」：GuardDuty 归零本身不构成证据，只有**归零 与 高危行为仍在 同时成立**才说明检测被压制。反过来，如果高危 API 也一起停了，那更可能是攻击结束而非反取证。

## 核心知识点

### 抑制规则不是删除：归档、保留期与下游断供

抑制规则（suppression rule）本质是一条带 `FindingCriteria` 的过滤器，命中后把 finding 的 `service.archived` 置为 `true`：

- 归档的 finding **仍然保留 90 天**，可用 `ListFindings` 加 `findingCriteria` 精确捞回，`GetFinding` 也能单条读取。所以「抑制」不等于销毁，只是把它移出默认视图。
- 归档之后，该 finding **不再发送**到 Security Hub、S3 导出、Detective 与 EventBridge，也不会触发恶意软件扫描。这条特性是抑制规则真正的破坏力所在：它不删源数据，却让所有下游在同一时刻失明。
- 抑制规则命中是**在 finding 生成时生效**的，不是事后处理。所以一条宽条件可以同时压制未来所有同类行为。
- 条件写法用 `Criterion`，键是 finding JSON 的路径，例如 `type`、`service.action.awsApiCallAction.api`、`resource.instanceDetails.instanceId`，操作符有 `Equals` / `NotEquals` / `GreaterThan` / `LessThan` / `EqualsIgnoreCase`。
- 用 `NotEquals` 组合出来的条件往往比 `Equals` 更宽，可以一次覆盖整类 finding，而规则描述看起来只是在「排除已知的良性项」。
- `DeleteFilter` 只移除规则，**不会**把已归档的 finding 恢复为 `ACTIVE`。这条最容易误判：删掉抑制规则后告警没有回来，不代表压制没发生。

取证含义：只要 detector 还在，归档就是可逆的（把 `service.archived` 的条件反过来重新查一遍即可）。真正不可逆的只有 `DeleteDetector`。

### Detector 生命周期：停用、删除与区域边界

| 动作 | API | 对 finding 的影响 | 可逆性 |
| --- | --- | --- | --- |
| 暂停 | `UpdateDetector --enable false` | 历史 finding 保留，停止产生新 finding，不再计费 | `--enable true` 即恢复，但空窗期补不回来 |
| 删除 | `DeleteDetector` | detector 与全部 finding 一并销毁 | 不可逆，重建是全新 detector，`CreatedAt` 变新 |
| 降频 | `UpdateDetector --finding-publishing-frequency` | 该参数在新版中已不推荐，实际影响有限 | 改回即可 |
| 移出组织 | `DisassociateFromAdministratorAccount` | 该账号的 finding 不再汇总到中心账号 | 重新关联后可恢复，但断流期数据仍在本地 |

两个硬约束决定了攻击者的操作顺序：

- `DeleteDetector` 之前必须先删除 S3 导出目标（`DeletePublishingDestination`），否则调用失败。所以事件序列里常能看到 `DeletePublishingDestination` → `DeleteDetector` 这组配对。这条配对本身就是强判据。
- detector 是**按 region** 存在的。要盲掉多区域攻击面，必须逐 region 重复上述操作，于是会产生 N 条同 `eventName`、不同 `aws:RequestedRegion` 的事件。用 `aws:RequestedRegion` 聚合就能一次看全。
- 暂停与删除的区别在事后取证里非常关键：暂停只造成**空窗**（窗口内行为无告警，但窗口前后连续），删除造成**断层**（无法用同一 detector 的历史做基线对比）。

### 下游副本清单：谁在 GuardDuty 之外留了证据

GuardDuty 之外至少有五个副本，每个的留存与触发条件都不同：

| 副本 | 形成条件 | 留存 | 被切断的方式 |
| --- | --- | --- | --- |
| EventBridge 规则目标 | 事先配置了 `GuardDuty Finding` 事件模式的规则 | 取决于目标（S3 永久、日志组按保留期） | `DisableRule`、`RemoveTargets` |
| EventBridge Archive | 对规则开启归档 | 归档保留期内可 `Replay` | `DeleteArchive` |
| Security Hub | 账号接入 Security Hub | 90 天 | 解除关联、`DisableSecurityHub` |
| S3 导出 | `CreatePublishingDestination` | 由桶策略与生命周期决定 | `DeletePublishingDestination` |
| Detective | 行为图已启用 | 取决于行为图保留期 | `DeleteGraph` |

关键推论：**归档会把所有下游同时切断**，因为切断点在 finding 生成阶段而不是投递阶段。所以下游副本只有在「归档之前就已产生」的 finding 上有效——它能证明「曾经有过告警」，不能证明「归档期间发生了什么」。

相反，若攻击者用的是 `DeleteDetector`，下游副本里已经落地的数据不受影响（已经写进 S3 的对象不会消失），只有 detector 里的源数据被销毁。这让 S3 导出 + EventBridge 归档成为最有价值的两个副本。

### 组织与委派管理员：谁能看到成员的 detector

多账号环境里「我看到的是不是全部」是个独立问题：

- 委派管理员通过 `ListMembers` 看成员的 `RelationshipStatus`，常见值包括 `Enabled`、`Invited`、`Removed`、`Resigned`。出现 `Removed` 说明成员被移出，中心账号从那一刻起失去该账号的视角。
- 成员主动 `DisassociateFromAdministratorAccount` 会在成员侧留事件，中心侧只看到状态变化，不会收到告警。
- `UpdateOrganizationConfiguration` 的 `AutoEnable` 决定新账号是否自动接入。把它关掉，新账号在创建后处于「裸奔」状态，且中心账号不会有任何缺口感——因为从没期望过那里有数据。
- 成员能否自行停用 detector，取决于组织配置与是否强制接管。此点在公开文档中没有统一结论，**未验证**；检测侧应直接以 `ListMembers` 的状态字段为准，而不是假设「组织成员一定关不掉」。

这条边界对反取证者意味着：真正彻底的压制需要**两边都动**——成员侧停用 detector，中心侧不动（让中心以为成员只是没告警）。检测侧的对抗手段是建立「成员应有心跳」的判据：长时间零 finding 的成员与有 finding 的成员，本身就是异常分布。

### 缺口判据：finding 消失与攻击行为仍在的交叉验证

单看 GuardDuty 的曲线无法区分「攻击停了」与「检测停了」，必须引入第二信源：

- **CloudTrail 高危 API 仍在**：`CreateAccessKey`、`AttachUserPolicy`、`GetSecretValue`、`DeleteTrail` 的频次没有下降，但对应 finding 归零 → 检测被压制。
- **VPC Flow / DNS 异常仍在**：外联流量与罕见域名解析持续，说明攻击链还在，只是没被告警。
- **抑制规则的创建时间对齐断点**：`CreateFilter` 或 `UpdateFilter` 的 `eventTime` 与 finding 归零点相差在分钟级，基本可确认因果。
- **detector 的 `UpdatedAt` 对齐断点**：`UpdateDetector` 会把 `UpdatedAt` 刷新为操作时刻，这是停用时间的直接证据。
- **跨区域对照**：同一攻击在多 region 展开时，只有被压制 region 的 finding 归零，其他 region 仍会有同类 finding——这种「局部归零」是极强的信号。

三者对齐（规则变更时刻、finding 归零点、外部行为持续）即构成完整证据链。缺任何一环，结论都只能写到「疑似」。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| finding 保留 90 天（含归档） | 归档不是销毁，90 天内可完整捞回 | 仍为 90 天，`service.archived=true` 可查 |
| 归档 finding 不下发下游 | Security Hub / S3 / Detective / EventBridge 同时失去该条 | 仍如此，是抑制规则最实质的破坏 |
| `DeleteDetector` 前须删导出目标 | 形成 `DeletePublishingDestination` → `DeleteDetector` 配对 | 仍为硬约束，配对可作强判据 |
| `UpdateDetector --enable false` 保留历史 | 产生空窗而非断层 | 仍有效；`UpdatedAt` 是停用时刻 |
| `FindingPublishingFrequency` 参数 | 旧版用于控制下发频率 | 新版已不推荐使用，实际影响有限（以控制台为准） |
| 抑制规则条件支持 JSON 路径 | 单条宽条件可压制整类 finding | 仍支持；`NotEquals` 组合最容易被滥用 |
| EventBridge Archive 可重放 | 归档过的事件可重建时间线 | 仍有效，但必须在攻击前就配置 |

分层结论：2019 年前「删掉 GuardDuty 就没人知道」的做法如今会在 CloudTrail 留下 `DeleteDetector` 这类极醒目的管理事件；2021 年以后更有效的是**抑制规则**——它不产生任何高风险 API 调用，只在配置层加一条过滤条件，却能让整类告警与全部下游同时静默。检测侧的反制因此从「监控 detector 是否被删」转向「监控抑制规则的条件是否被放宽」。

## 攻击链与解题流程

### Step 1

**目的**：给每个 region 的 detector 与抑制规则拍基线，包括当前归档量。

**命令**：

```bash
for R in us-east-1 us-west-2 eu-west-1 ap-northeast-1; do
  echo "== $R"
  aws guardduty list-detectors --region $R --query DetectorIds --output text
  aws guardduty get-detector --region $R --detector-id <id> \
    --query "{status:Status,updated:UpdatedAt,created:CreatedAt}"
  aws guardduty list-filters --region $R --detector-id <id> --query FilterNames
done
# 归档量（默认视图看不到的那部分）
aws guardduty list-findings --detector-id <id> \
  --finding-criteria '{"Criterion":{"service.archived":{"Equals":["true"]}}}' \
  --max-results 50 --query FindingIds
```

**失败分支**：`list-detectors` 返回空 → 该 region 从未启用或已被删除，转 Step 2 判断是哪一种；`list-filters` 报 `BadRequestException` → detector id 属于其他 region，需按 region 取；归档查询返回空但告警确实归零 → 压制点可能在更下游（EventBridge 规则被禁），转 Step 4。

### Step 2

**目的**：区分「归档」「暂停」「删除」三种消失形态，这决定后续还能不能捞回数据。

**命令**：

```bash
# 事件历史里的 detector 生命周期与规则变更
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=guardduty.amazonaws.com \
  --max-results 50 --query "Events[].[EventTime,EventName,CloudTrailEvent]" --output text \
  | grep -E "CreateFilter|UpdateFilter|DeleteFilter|UpdateDetector|DeleteDetector|DeletePublishingDestination"
# 单条 finding 是否被归档
aws guardduty get-findings --detector-id <id> --finding-ids <fid> \
  --query "Findings[0].{type:Type,archived:Service.Archived,updated:UpdatedAt}"
```

**失败分支**：事件历史里只有 `CreateFilter` 没有 `UpdateFilter` → 抑制从创建起就生效，断点应取 `CreateFilter` 时刻；`get-findings` 报 `BadRequestException` → finding 已超出 90 天被过期清理，此时只剩下游副本可用。

### Step 3

**目的**：按压制强度选择原语，并预判每一步的可见面。

**命令**：

```bash
# 抑制（最隐蔽：只有一条配置事件，无高危 API）
aws guardduty create-filter --detector-id <id> --name "known-good" --action ARCHIVE \
  --finding-criteria '{"Criterion":{"type":{"Equals":["UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration"]}}}'
# 暂停（历史保留，产生空窗）
aws guardduty update-detector --detector-id <id> --no-enable
# 删除（不可逆，需先删导出目标）
aws guardduty delete-publishing-destination --detector-id <id> --destination-id <did>
aws guardduty delete-detector --detector-id <id>
```

**失败分支**：`create-filter` 报 `BadRequestException: The request is rejected because the input is invalid` → 条件键路径写错，finding 里不存在的路径会导致规则永不命中（攻击者常在此翻车）；`delete-detector` 报依赖错误 → 还有 publishing destination 或成员关联未清理；`update-detector` 在成员账号被组织强制接管时报权限错误。

### Step 4

**目的**：切断下游副本，让「GuardDuty 里其实还有」这件事不被任何人看到。

**命令**：

```bash
# 禁掉 EventBridge 上的 finding 转发规则
aws events disable-rule --name guardduty-to-s3
# 删除 S3 导出目标（也会阻断 DeleteDetector 之外的下游）
aws guardduty delete-publishing-destination --detector-id <id> --destination-id <did>
# 把成员移出，中心账号失去该账号视角
aws guardduty disassociate-members --detector-id <id> --account-ids 444455556666
```

**失败分支**：`disable-rule` 后 EventBridge 仍会记录事件，只是无目标——如果事先配了 Archive，`Replay` 仍能还原；`delete-publishing-destination` 只删配置，已导出的对象仍在桶里，必须另行处理（那属于对象存储取证范畴）；`disassociate-members` 在成员侧会留下 `DisassociateFromAdministratorAccount` 事件，反而暴露。

### Step 5

**目的**：用下游副本与跨区域对照重建被压制窗口，并验证补洞是否生效。

**命令**：

```bash
# 1) S3 导出桶：按日期前缀看连续性
aws s3api list-objects-v2 --bucket gd-exports-1111 \
  --prefix "111122223333/us-east-1/" --query "Contents[-10:].[Key,LastModified]"
# 2) EventBridge 归档重放（若事先配置）
aws events list-archives --query "Archives[].[ArchiveName,State,RetentionDays]"
aws events start-replay --replay-name rebuild --event-source-arn <archive-arn> \
  --event-start-time 2026-12-10T00:00:00Z --event-end-time 2026-12-11T00:00:00Z \
  --destination '{"Arn":"<archive-arn>"}'
# 3) 跨区域对照：同一个 finding type 在其他 region 是否还在产生
for R in us-east-1 us-west-2; do
  aws guardduty list-findings --region $R --detector-id <id-$R> \
    --finding-criteria '{"Criterion":{"type":{"Equals":["Stealth:IAMUser/CloudTrailLoggingDisabled"]}}}' \
    --query "FindingIds" --output json
done
```

**失败分支**：`list-objects-v2` 目标前缀为空且导出目标已被删 → 只能靠 Security Hub 的 90 天窗口；`start-replay` 报归档已过期 → 归档保留期通常短于 finding 保留期，需尽早操作；跨区域对照发现所有 region 都归零 → 压制发生在组织层（`UpdateOrganizationConfiguration`），需回到中心账号取事件。

## 常见变体与绕过

1. **只压制单一 finding type**：例如只归档 `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration`，其他类型照常告警，整体告警量看起来正常。
2. **用 `NotEquals` 构造宽条件**：一条规则覆盖多类 finding，规则描述写着「排除已知良性项」，实际几乎压制全部。
3. **`UpdateDetector --enable false`**：保留历史 finding、停止检测，产生的是空窗而非断层，事后基线对比仍然可用。
4. **`DeleteDetector`**：唯一真删路径，必须先删 publishing destination，事件序列因此高度可识别。
5. **成员侧 `DisassociateFromAdministratorAccount`**：中心账号视角消失，成员本地仍照常运行——两边各看一半。
6. **只删 S3 导出目标**：detector 完好、告警仍在，但唯一可长期留存的副本断了。
7. **`DisableRule` 禁掉 EventBridge 转发**：GuardDuty 与下游之间被切断，管控台看起来一切正常。
8. **关掉 `AutoEnable`**：新账号从创建起就没有 detector，中心账号不会有任何缺口感。
9. **跨区域只压制一个 region**：攻击集中在被压制的 region 展开，其他 region 的 finding 反而更少，看起来像「攻击者只在别处活动」。
10. **先归档再删规则**：`DeleteFilter` 后告警不会回来（已归档的不会自动恢复），制造「规则删了但问题依旧不存在」的错觉。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `aws guardduty list-detectors` | 枚举各 region detector | 是 |
| `aws guardduty get-detector` | 状态与 `UpdatedAt` | 是 |
| `aws guardduty list-filters` / `get-filter` | 抑制规则与条件 | 是 |
| `aws guardduty list-findings` | 默认视图与归档视图分别统计 | 是 |
| `aws guardduty get-findings` | 单条 finding 详情 | 是 |
| `aws guardduty list-members` | 成员状态字段 | 是 |
| `aws guardduty list-publishing-destinations` | 导出目标是否存在 | 是 |
| `aws events list-rules` / `list-archives` | 下游副本链路 | 是 |
| `aws securityhub get-findings` | 跨服务对照 | 是 |
| `aws cloudtrail lookup-events` | guardduty 管理事件时间线 | 是 |
| `aws guardduty create-filter` | 建抑制规则 | 否（写入） |
| `aws guardduty update-detector` | 暂停/恢复 | 否（写入） |
| `aws guardduty delete-detector` | 删除 detector | 否（写入） |
| `aws events disable-rule` | 断下游转发 | 否（写入） |

只读脚本：逐 region 汇总 detector 状态、抑制规则数与归档量，输出一张可直接贴进报告的对照表。

```python
#!/usr/bin/env python3
# 只读：跨 region 盘点 GuardDuty 的 detector、抑制规则与归档 finding
# 仅调用 list_*/get_* 接口，不创建、不修改、不删除任何资源
import boto3
from botocore.exceptions import ClientError

REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-northeast-1"]


def count_findings(gd, detector: str, archived: bool) -> int:
    """分页统计指定 archived 状态的 finding 数量"""
    total, token = 0, None
    criteria = {"Criterion": {"service.archived": {"Equals": ["true" if archived else "false"]}}}
    while True:
        kw = {"DetectorId": detector, "FindingCriteria": criteria, "MaxResults": 50}
        if token:
            kw["NextToken"] = token
        page = gd.list_findings(**kw)
        total += len(page.get("FindingIds", []))
        token = page.get("NextToken")
        if not token:
            return total


def main() -> None:
    header = f"{'region':<16}{'detector':<14}{'status':<10}{'filters':>8}{'active':>8}{'archived':>10}"
    print(header)
    print("-" * len(header))
    for region in REGIONS:
        gd = boto3.client("guardduty", region_name=region)
        try:
            ids = gd.list_detectors().get("DetectorIds", [])
        except ClientError as e:
            print(f"{region:<16}调用失败: {e.response['Error']['Code']}")
            continue
        if not ids:
            print(f"{region:<16}{'-':<14}{'ABSENT':<10}{0:>8}{0:>8}{0:>10}")
            continue
        for did in ids:
            det = gd.get_detector(DetectorId=did)
            filters = gd.list_filters(DetectorId=did).get("FilterNames", [])
            act = count_findings(gd, did, archived=False)
            arc = count_findings(gd, did, archived=True)
            print(f"{region:<16}{did[:12]:<14}{det.get('Status', '?'):<10}"
                  f"{len(filters):>8}{act:>8}{arc:>10}")


if __name__ == "__main__":
    main()
```

输出里最该盯的两列是 `filters` 与 `archived`：抑制规则数量突增、归档量远大于活跃量，这两者叠加基本可以确认存在压制，而 `status` 仍可能是 `ENABLED`。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 认为删掉抑制规则告警就会恢复 | 已归档 finding 不会自动变回 `ACTIVE` | 用 `service.archived=true` 反查，确认数据仍在 |
| 把 `DISABLED` 当成「数据被删了」 | detector 与 finding 其实都还在 | `list-findings` 能查到即说明只是暂停 |
| 只看默认视图就断定没有告警 | 归档项全部隐藏 | 带 `findingCriteria` 单独统计归档量 |
| 忽略下游断供 | GuardDuty 侧数据完好，事件却没人收到 | 比对 EventBridge 规则状态与 S3 导出前缀连续性 |
| 假设组织成员无法自行停用 | 实际行为依组织配置而变 | 以 `list-members` 状态字段为准，不做假设 |
| 用 finding 数量下降作为「攻击结束」的证据 | 无法区分停止与压制 | 必须叠加 CloudTrail 高危 API 频次 |
| 忽略 `aws:RequestedRegion` 聚合 | 多区域压制被看成多次独立变更 | 按 region 分组统计同 `eventName` 事件 |
| 以为 `DeleteDetector` 不影响下游 | 已导出的对象不会消失 | 分开核对 detector 与导出桶两侧 |

## 进阶方向

- **抑制条件的语义等价性**：`NotEquals` 组合能表达出与「全归档」等价的条件，目前没有工具做条件覆盖面的静态分析，值得自建。
- **EventBridge Archive 的重放边界**：归档保留期一般短于 finding 90 天，能否在删除 detector 后重放重建完整时间线取决于归档配置，未验证具体上限。
- **跨账号 finding 汇总的完整性证明**：中心账号如何证明「成员没有静默离线」，需要心跳式判据，公开方案尚不成熟。
- **Detective 行为图作为第三副本**：它保存的是行为关系而非 finding，压制 finding 不影响它，但删除行为图同样在某些版本中受限，具体保留期未验证。
- **Security Hub 与 GuardDuty 的计数偏差**：两者的聚合口径不同，偏差本身可以作为「下游被切断」的检测特征。
- **自动归档与 Security Incident Response 的联动**：AWS 侧自动归档流程也会创建抑制规则，需与攻击者的抑制规则区分来源（`CreateFilter` 的 `userIdentity` 是判据）。

## 参考来源

- [Suppression rules in GuardDuty](https://docs.aws.amazon.com/guardduty/latest/ug/findings_suppression-rule.html) （访问于 2026-12-14）
- [GuardDuty Stealth finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_stealth.html) （访问于 2026-12-14）
- [GuardDuty findings and severity](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_findings.html) （访问于 2026-12-14）
- [Exporting GuardDuty findings to S3](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_exportfindings.html) （访问于 2026-12-14）
- [Managing GuardDuty accounts with AWS Organizations](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_accounts.html) （访问于 2026-12-14）
- [DeleteDetector API reference](https://docs.aws.amazon.com/guardduty/latest/APIReference/API_DeleteDetector.html) （访问于 2026-12-14）
- [EventBridge archive and replay](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-archive.html) （访问于 2026-12-14）
- [AWS Security Hub findings retention](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-findings.html) （访问于 2026-12-14）
