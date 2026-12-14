---
title: "CTF Forensics - CloudTrail StopLogging 与 DeleteTrail"
categories: ["forensics"]
topics:
  - "CloudTrail 管理事件的三条投递路径"
  - "StopLogging 与 DeleteTrail 的留痕差异"
  - "GetTrailStatus 字段与缺口时间窗计算"
  - "组织级跟踪与成员账号权限边界"
signals:
  - "事件历史出现 StopLogging，但同一 trail 的 S3 前缀整点目录缺失"
  - "GetTrailStatus 返回 IsLogging=false 且 LatestDeliveryTime 停在某一分钟"
  - "S3 对象键 AWSLogs/<acct>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/ 出现整日断档"
  - "同一 principal 在数分钟内连续 StopLogging、PutEventSelectors、UpdateTrail"
  - "GuardDuty 上报 Stealth:IAMUser/CloudTrailLoggingDisabled"
  - "CloudTrail-Digest 目录最后对象时间停止增长而 json.gz 仍在增长"
  - "组织 trail 在成员账号侧 StopLogging 返回 AccessDenied"
  - "StopLogging 事件的 requestParameters.name 指向 ARN 而非裸名字"
load_when: "目标出现日志整段断档、事件历史与 S3 投递互相矛盾、需要区分 StopLogging、DeleteTrail 与权限故障时加载本文"
---

# CTF Forensics - CloudTrail StopLogging 与 DeleteTrail

> **适用版本**：AWS CloudTrail 控制面（Event history 90 天窗口口径），2026-12 的控制台与 API 字段
> **最后更新**：2026-12-14
> **覆盖**：StopLogging / DeleteTrail / UpdateTrail 降级 / PutEventSelectors 收窄的留痕面，以及从独立副本反推缺口边界
> **参考**：AWS CloudTrail 用户指南与 API 参考、GuardDuty Stealth finding 文档（见文末）
> **边界**：与 `forensics-cloud` 分工在「云日志缺口的通用采集面与跨云对照」，与 `misc-object-storage-forensics` 分工在「对象层残留与桶配置取证」；桶策略、对象锁与 KMS 侧的篡改见 `forensics-cloudtrail-bucket-policy`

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

先分清三件容易被混为一谈的事：日志「停了」、「被删了」、「从来没进过桶」。三者的证据形态完全不同。

| 看到的 | 说明 | 落地动作 |
| --- | --- | --- |
| 事件历史里 `StopLogging` 存在，但 S3 前缀在 `eventTime` 之后无对象 | 停用成功，且停用事件本身未被该 trail 投递（投递路径随停用一起断） | 以事件历史为准定缺口下界，不要以 S3 最后对象时间为准 |
| `GetTrailStatus` 的 `IsLogging=false`、`LatestDeliveryTime` 停留在某分钟 | 该分钟是最后一次**成功投递**时间，不是最后一条事件时间 | 两者差值 ≤ 一个投递批次（通常 5 分钟，最长约 15 分钟） |
| `LatestDeliveryError` 非空且为 `AccessDenied` / KMS 类错误 | 不是主动停用，是投递被拒；`IsLogging` 仍为 `true` | 转桶策略/KMS 方向排查，见同批的 bucket policy 篇 |
| `DeleteTrail` 后 `DescribeTrails` 返回空，但事件历史里同名 trail 的旧事件仍在 | 配置被销毁，历史对象未被销毁 | 缺口下界 = `DeleteTrail` 的 `eventTime` |
| 同一 principal 数分钟内 `PutEventSelectors` → `StopLogging` | 先收窄可见面再关灯，属于两步反取证 | 比对 selectors 前后 JSON，读操作缺失面往往比停用窗口更早出现 |
| `CloudTrail-Digest/` 停止增长而日志目录照常 | 日志文件有效性校验被关（`EnableLogFileValidation=false`） | 完整性链已断，所有后续对象都失去可自证性 |
| 组织 trail 在成员账号执行 `StopLogging` 返回 `AccessDenied` | 权限被组织收走，但这次**尝试**仍被记录 | 看 `errorCode`/`errorMessage`，失败的翻墙尝试同样是攻击证据 |
| GuardDuty 出现 `Stealth:IAMUser/CloudTrailLoggingDisabled` | GuardDuty 不依赖客户自建 trail 的投递路径 | 用该 finding 的 `service.eventFirstSeen` 校准缺口起点 |
| `LookupEvents` 能查到 `StopLogging` 但该 region 没有任何 trail | 账号侧 trail 被删或从未在该 region 建过 | 加 `--include-shadow-trails` 重查，排除多区域 trail 的影子记录 |

只看到「日志断了一截」时，先回答两个问题：断口是**主动动作**还是**投递故障**；断口之外还有哪些副本没断。这两问决定后面所有推断的方向。

## 核心知识点

### 三条投递路径与关不掉的那一条

CloudTrail 的管理事件在 API 调用发生时由服务端生成一条 event record，随后有四个落点，各自独立：

- **Event history（事件历史）**：按 region 分片，保留 90 天，通过 `LookupEvents` 读取。客户侧没有删除接口，`StopLogging`、`DeleteTrail` 都不会让它停止记录。这是反取证者最容易漏算、取证方最该先抓的那一条。
- **trail → S3**：对象键形如 `AWSLogs/<account-id>/CloudTrail/<region>/<yyyy>/<mm>/<dd>/<account-id>_CloudTrail_<region>_<yyyyMMddTHHmmZ>_<随机串>.json.gz`，一批约 5 分钟。
- **trail → CloudWatch Logs**：需要 `UpdateTrail` 同时设置 `CloudWatchLogsLogGroupArn` 与 `CloudWatchLogsRoleArn`，日志组通常是 `/aws/cloudtrail/<trail-name>`。
- **EventBridge**：规则以 `AWS API Call via CloudTrail` 为事件模式匹配，事件来自 CloudTrail 的服务端事件流。关掉自己的 trail 并不会让这条流消失（此点建议在靶场实测确认，不同账号配置下有差异）。

反取证的实际效果是「切断 B、C 的写入」，而不是「让事件不存在」。所以检测侧的第一补洞动作永远是：拿 Event history 与 EventBridge 侧的独立副本，去对齐被切断的 S3 前缀。

### StopLogging 的前置条件与调用链形状

`StopLogging` 本身是一个普通的控制面调用，事件里能读到的东西很有限但很关键：

- `eventSource`：`cloudtrail.amazonaws.com`；`eventName`：`StopLogging`。
- `requestParameters`：`{"name": "<trail ARN 或名字>"}`——这是定位「停的是哪条 trail」的唯一字段。
- `responseElements`：通常为空。所以事件只能证明「调用发生」，不能从事件本身证明「状态已变更」。
- 失败尝试会在 `errorCode` / `errorMessage` 留下 `AccessDenied`、`InsufficientPermissions`、`TrailNotFoundException`。
- 权限面：`cloudtrail:StopLogging`，常见于 `AWSCloudTrailFullAccess` 之类过宽托管策略的附着角色。
- 幂等语义：对已停用的 trail 再调一次仍返回成功，所以同一 trail 可能出现多条 `StopLogging` 而只有第一条改变了状态。

它有几个前置条件，构成了「看起来能停但没停成」的失败分支：

1. trail 必须属于当前账号且在当前 region 可见；多区域 trail 虽然覆盖所有 region，但状态修改要在 home region 做。
2. 组织 trail 的成员账号没有权限，只有管理账号或被委派的 CloudTrail 委派管理员可以。
3. 已删除的 trail 再 `StopLogging` 会得到 `TrailNotFoundException`——说明攻击者先删后停，顺序反了。
4. 若账号被 SCP 显式 Deny `cloudtrail:StopLogging`，调用失败但事件照记。

这条调用链的价值在于：**任何「关灯」动作都会在关灯之前留一条记录**，区别只是这条记录落到哪个副本里。

### DeleteTrail 与 UpdateTrail：销毁资源 vs 降级参数

三种动作的破坏力与可见性完全不同：

| 动作 | 破坏的东西 | 留下的痕迹 | 可逆性 |
| --- | --- | --- | --- |
| `StopLogging` | 只改状态位，trail 配置完好 | `StopLogging` 事件 + `GetTrailStatus.IsLogging=false` | 一条 `StartLogging` 即恢复 |
| `DeleteTrail` | 删配置（桶、KMS key、selectors、日志组绑定） | `DeleteTrail` 事件；S3 历史对象仍在；`HomeRegion` 信息丢失 | 重建同名 trail 也无法复原 `HomeRegion` 与历史连续性 |
| `UpdateTrail` | 只改某个字段，最隐蔽 | `UpdateTrail` 事件的 `requestParameters` 会带上被改的字段 | 改回即可，但期间的空洞补不回来 |

`UpdateTrail` 的降级手法值得单独记：

- `--enable-log-file-validation false`：digest 链停止生成，后续所有日志失去完整性自证能力。
- `--kms-key-id` 换成一个不含 `cloudtrail.amazonaws.com` 授权的 key：投递立刻失败，`LatestDeliveryError` 出现 KMS 类报错，但 `IsLogging` 仍是 `true`——从「日志是否开启」的巡检看完全正常。
- `--s3-bucket-name` 换成另一个桶：旧桶停止增长，新桶开始有对象。巡检脚本如果只看「今天有没有对象」，会认为一切正常。
- `--cloud-watch-logs-log-group-arn ""`：S3 侧连续，只有 CloudWatch Logs 侧断流，适合只盯日志组的检测体系。

### PutEventSelectors：没有缺口的最坏情况

关灯会留下明显的空白，而收窄 selector 不会。把 `managementEvents` 的 `ReadWriteType` 从 `All` 改成 `WriteOnly` 之后：

- 日志继续以 5 分钟一批稳定写入，对象数量、体积、时间戳全部正常。
- 所有读操作（`GetSecretValue`、`DescribeInstances`、`ListBuckets`、`GetObject` 的 API 侧记录）从事件流里消失。
- 侦察阶段的行为被抹掉，但写操作（创建用户、改策略、删快照）仍然可见。

检测侧的判据是「语义缺口」而非「时间缺口」：比较 selectors 变更前后的 `eventName` 分布，看 `ReadWriteType` 是否为 `All`，看是否存在只写不读的异常形态。真正的攻防要点是——**收窄 selector 之后攻击者必须只做读操作**，一旦落盘就会自证。

### GetTrailStatus 字段与缺口时间窗计算

`GetTrailStatus` 是唯一能直接读取「投递健康度」的接口，字段不多但要读对：

| 字段 | 含义 | 用法 |
| --- | --- | --- |
| `IsLogging` | 当前是否记录 | 只看它会被 `UpdateTrail` 降级骗过 |
| `LatestDeliveryTime` | 最后一次成功投递到 S3 的时间 | 缺口上界的近似值 |
| `LatestDeliveryError` | 最近一次投递错误字符串 | `AccessDenied` / KMS / 桶不存在 三类要分开 |
| `LatestDigestDeliveryTime` | 最后一次 digest 投递时间 | 与 `LatestDeliveryTime` 的偏离说明完整性链异常 |
| `LatestCloudWatchLogsDeliveryTime` | 日志组侧最后投递时间 | 与 S3 侧比对可定位断在哪一跳 |
| `StartLoggingTime` / `StopLoggingTime` | 状态切换的绝对时刻 | 缺口下界的最准值，精确到秒 |

计算缺口闭区间：下界取 `StopLoggingTime`，上界取下一次 `StartLoggingTime`。如果 trail 已被删除，`GetTrailStatus` 会报 `TrailNotFoundException`，此时下界退回 `DeleteTrail` 事件的 `eventTime`，上界取重建 trail 后第一个对象键里的时间戳。

注意粒度错位：对象键里的 `yyyyMMddTHHmmZ` 是**批次截断时间**（UTC，分钟精度），事件里的 `eventTime` 是毫秒精度 UTC。用对象键时间去对齐事件时间最多会引入一个批次的误差，做时间线时必须以事件内 `eventTime` 为准。

### 组织级跟踪的权限边界

组织 trail（`--is-organization-trail`）把「谁能关灯」这件事从成员账号手里拿走了，这对双方都是硬约束：

- 创建与管理必须在 management account，或由 CloudTrail 委派管理员执行。
- 成员账号调用 `StopLogging` / `DeleteTrail` 会失败，失败事件带 `AccessDenied`。
- 成员账号的 `DescribeTrails` 对组织 trail 只暴露部分字段，`S3BucketName` 可能读不到——这会让「日志为什么没来」的排查停在半路。
- 真正的断流原因可能不在 CloudTrail：management account 改了桶、改了 KMS key、把账号移出 OU 导致组织 trail 不再覆盖，都会表现为成员侧断档但成员侧无任何 `StopLogging`。

所以成员账号看到断档时的正确推断顺序是：先查 management account 的 `UpdateTrail`、再查 `organizations.amazonaws.com` 的 `MoveAccount` / `RemoveAccountFromOrganization`、最后才怀疑 StopLogging。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Event history 固定 90 天（2018 年前为 7 天） | 缺口超过 90 天即无法从事件历史回捞 | 仍是 90 天，按 region 分片，`LookupEvents` 读取 |
| `LookupEvents` 单页上限 50 条且有 TPS 限流 | 全量导出必须分页 + 退避 | 仍有限流，大批量导出应走 S3 而非事件历史 |
| 组织 trail（2018 GA） | 成员账号无法停用 | 仍有效，前提是账号真在组织内且未被移出 OU |
| CloudTrail Lake（2023 GA） | event data store 保留期可配至 7 年 | 已有 data store 的账号需单独审计其 `RetentionPeriod`；该产品 2026 年的具体可用形态以控制台为准（未验证迁移公告） |
| `Stealth:IAMUser/CloudTrailLoggingDisabled` | 覆盖停用、删除、改配置、删桶四类动作 | 仍在 GuardDuty 的 Stealth finding 族内 |
| `PutEventSelectors` 收窄 | 不产生时间缺口，只产生语义缺口 | 无法靠「有没有日志」发现，只能比对 selector 快照 |
| `--include-shadow-trails` | 多区域 trail 在其他 region 只以影子形式存在 | 仍需要该参数才能在非 home region 看到 |

分层结论：**2015 年那套「删掉日志文件就干净了」已经完全失效**，2020 年以后的所有「关灯」动作都会在至少两个独立副本里留痕；真正还成立的反取证只剩「语义收窄」与「延迟不可逆化」（KMS 排期删除，见姊妹篇）。

## 攻击链与解题流程

### Step 1

**目的**：建立投递基线，判断「有没有可制造的缺口」以及缺口会被谁看见。

**命令**：

```bash
# 全量 trailer（含影子）与状态
aws cloudtrail describe-trails --include-shadow-trails --region us-east-1
aws cloudtrail get-trail-status --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail
# S3 前缀最近对象（确认投递是否真的在跑）
aws s3api list-objects-v2 --bucket log-archive-1111 \
  --prefix "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/13/" \
  --query "reverse(sort_by(Contents,&LastModified))[:5].[Key,LastModified]" --output table
```

**失败分支**：`describe-trails` 返回空但事件历史有数据 → trail 被删或不在当前 region，补 `--include-shadow-trails` 并逐 region 扫；`list-objects-v2` 报 `AccessDenied` → 无 `s3:ListBucket`，改用已知键模式做 `head-object` 探测；`get-trail-status` 报 `TrailNotFoundException` → 已删除，直接跳到 Step 4 的重建路径。

### Step 2

**目的**：确认关灯之后还剩哪些副本，避免把「S3 空」误判成「没有证据」。

**命令**：

```bash
# 事件历史侧的 StopLogging / DeleteTrail / UpdateTrail
aws cloudtrail lookup-events --region us-east-1 \
  --lookup-attributes AttributeKey=EventName,AttributeValue=StopLogging \
  --max-results 50 --query "Events[].[EventTime,CloudTrailEvent]"
# EventBridge 侧是否有独立规则在抄事件
aws events list-rules --query "Rules[?State=='ENABLED'].[Name,EventPattern]" --output json
# CloudWatch Logs 侧日志组的最后事件时间
aws logs describe-log-streams --log-group-name /aws/cloudtrail/org-trail \
  --order-by LastEventTime --descending --max-items 1
```

**失败分支**：`lookup-events` 只覆盖 90 天且单页 50 条 → 必须循环 `NextToken`，否则会得出「只有一条 StopLogging」的错结论；日志组不存在 → `CloudWatchLogsLogGroupArn` 从未配置或已被 `UpdateTrail` 清空，此时唯一的 S3 侧副本也断了，只剩事件历史。

### Step 3

**目的**：以原语为单位制造时间窗，并明确每一步会留下什么。

**命令**：

```bash
# 完整关灯（最响，一定留 StopLogging）
aws cloudtrail stop-logging --name arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail
# 静默降级：只留写事件，读操作全部消失（无时间缺口）
aws cloudtrail put-event-selectors --trail-name org-trail \
  --advanced-event-selectors '[{"Name":"Management","FieldSelectors":[
     {"Field":"eventCategory","Equals":["Management"]},
     {"Field":"readOnly","Equals":["false"]}]}]'
# 删配置（历史对象不动）
aws cloudtrail delete-trail --name org-trail
```

**失败分支**：成员账号 + 组织 trail → `AccessDenied`，但这次尝试会作为失败事件留下；`InsufficientS3BucketPolicyException` → 实际是投递被拒而非停用，转姊妹篇；`InvalidTrailNameException` → 名字里含非法字符，改用 ARN。

### Step 4

**目的**：把「主动关灯」伪装成「配置故障」，让缺口在事后看起来像运维事故。

**命令**：

```bash
# 制造持续投递错误（IsLogging 仍为 true，巡检看不出来）
aws cloudtrail update-trail --name org-trail --s3-bucket-name typo-bucket-9999
# 或直接回收 KMS 授权，让日志变成不可解密字节
aws kms schedule-key-deletion --key-id <key-id> --pending-window-in-days 30
```

**失败分支**：改桶名后 CloudTrail 控制台会在 Trails 页直接标红「bucket policy 有问题」并给出一键修复，伪装成本反而升高；`schedule-key-deletion` 期间 `CancelKeyDeletion` 可撤销，且有 7 天最短等待期，想「立刻不可读」只能用 `DisableKey`（可逆）。

### Step 5

**目的**：取证侧用独立副本重建缺口边界，并验证补洞是否真的补齐。

**命令**：

```bash
# 1) 用 digest 与日志文件的配对关系验证完整性链
aws cloudtrail validate-logs --trail-arn arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail \
  --start-time 2026-12-01T00:00:00Z --end-time 2026-12-14T00:00:00Z --verbose
# 2) 跨账号/跨区域 trail 的同一时段对象
aws s3api list-objects-v2 --bucket log-archive-2222 \
  --prefix "AWSLogs/111122223333/CloudTrail/" --query "Contents[].Key" | head -50
# 3) 把三段证据按 eventTime 合并成一条时间线
aws cloudtrail lookup-events --start-time 2026-12-10T00:00:00Z --end-time 2026-12-11T00:00:00Z \
  --query "Events[].[EventTime,EventName,Username]" --output text | sort -k1
```

**失败分支**：`validate-logs` 报 `Digest file not found` → 完整性链断在 digest 侧（攻击者只删了 digest 保留日志）；报 `File not found` → 日志文件被删但 digest 还在，缺口位置由 digest 里的清单直接给出；三条源都为空 → 该账号从未配置第二副本，只能退回 CloudTrail Lake 或第三方 SIEM 的留存。

## 常见变体与绕过

1. **只停非多区域 trail 的一个 region**：其余 region 继续记录，攻击面集中到未覆盖区域；检测侧必须逐 region 比对 `IsLogging`。
2. **`PutEventSelectors` 降级为 `WriteOnly`**：完全没有时间缺口，只有事件类型分布的变化，靠 selector 快照比对才能发现。
3. **`UpdateTrail` 清空 `CloudWatchLogsLogGroupArn`**：S3 侧照常，只让日志组断流，专门规避「只监控日志组」的检测体系。
4. **`EnableLogFileValidation=false`**：不做任何删除，只让后续所有对象失去可自证性，事后无法证明「日志没被动过」。
5. **`DeleteTrail` 后重建同名 trail**：名字一样、桶一样，但 `HomeRegion` 与 KMS key 已变，历史连续性出现无法解释的断层。
6. **先收窄再停用**：`PutEventSelectors` 之后若干小时才 `StopLogging`，让缺口看起来是「两次独立变更」而非一次预谋。
7. **利用 OU 变更把账号移出组织覆盖**：断流原因在 `organizations.amazonaws.com` 侧，成员账号自己完全无感。
8. **跨账号投递 + 删目标桶策略**：断的是别人账号里的桶，主账号的 `GetTrailStatus` 只会给出 `AccessDenied`，看起来像权限抖动。
9. **KMS 排期删除（30 天窗口）**：日志对象一直都在、体积正常，只是解不开，取证的最后一公里被切断。
10. **`StopLogging` 与 `StartLogging` 之间只做读操作**：窗口内不落盘，即使窗口被发现也没有可追溯的写行为。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `aws cloudtrail describe-trails --include-shadow-trails` | 枚举 trail 与 home region | 是 |
| `aws cloudtrail get-trail-status` | 投递健康度与缺口边界 | 是 |
| `aws cloudtrail validate-logs` | digest / 日志文件配对校验 | 是 |
| `aws cloudtrail lookup-events` | 90 天事件历史检索 | 是 |
| `aws cloudtrail put-event-selectors` | 收窄/恢复事件选择器 | 否（写入） |
| `aws s3api list-objects-v2` | 对象键连续性统计 | 是 |
| `aws s3api list-object-versions` | 删除标记与历史版本 | 是 |
| `aws events list-rules` / `test-event-pattern` | 独立副本规则核对 | 是 |
| `aws logs describe-log-streams` | 日志组侧最后事件时间 | 是 |
| `aws config select-resource-config` | `AWS::CloudTrail::Trail` 属性快照 | 是 |
| `aws guardduty list-findings` | `Stealth:*` 类 finding 校准 | 是 |
| `jq` + `sort` | 多源事件时间线合并 | 是 |

只读脚本：把 S3 前缀按 5 分钟切片还原成「批次存在性」曲线，直接打印缺口区间。

```python
#!/usr/bin/env python3
# 只读：统计 CloudTrail S3 前缀的批次连续性，输出疑似缺口
# 仅调用 ListObjectsV2，不写任何对象；bucket/prefix/day 由命令行给出
import datetime as dt
import re
import sys
from collections import Counter

import boto3

# 对象键形如 ..._CloudTrail_us-east-1_20261213T1015Z_abcd1234.json.gz
KEY_RE = re.compile(r"_CloudTrail_[\w-]+_(\d{8}T\d{4})Z")


def scan(bucket: str, prefix: str, day: str) -> None:
    s3 = boto3.client("s3")
    seen: Counter[str] = Counter()
    token = None
    while True:
        kw = {"Bucket": bucket, "Prefix": f"{prefix.rstrip('/')}/{day}", "MaxKeys": 1000}
        if token:
            kw["ContinuationToken"] = token
        page = s3.list_objects_v2(**kw)
        for obj in page.get("Contents", []):
            m = KEY_RE.search(obj["Key"])
            if m:
                seen[m.group(1)] += 1
        if not page.get("IsTruncated"):
            break
        token = page["NextContinuationToken"]

    slots = sorted(seen)
    if not slots:
        print(f"{day}: 无任何批次对象，疑为整段缺失")
        return
    print(f"{day}: 批次 {len(slots)} 个，首 {slots[0]} 末 {slots[-1]}")
    for prev, cur in zip(slots, slots[1:]):
        gap = dt.datetime.strptime(cur, "%Y%m%dT%H%M") - dt.datetime.strptime(prev, "%Y%m%dT%H%M")
        if gap > dt.timedelta(minutes=15):
            print(f"  缺口 {prev} -> {cur}，约 {int(gap.total_seconds() // 60)} 分钟")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("用法: python ct_gap_scan.py <bucket> <prefix> <yyyy/mm/dd>")
    scan(sys.argv[1], sys.argv[2], sys.argv[3])
```

脚本输出的是「批次是否存在」，不是「事件是否缺失」——一个批次里可能有零条事件，所以缺口判定必须再与事件历史、digest 清单三向对齐。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `LatestDeliveryTime` 当最后事件时间 | 缺口被人为放大一个批次以上 | 打开该时刻的对象，读内部 `eventTime` 最大值对齐 |
| 以为关掉 trail 就不记录 StopLogging | 报告里写「无任何痕迹」 | `lookup-events` 查 `EventName=StopLogging`，它必然存在 |
| 只按对象数量判断完整性 | 对象数正常但内容空洞（selector 收窄） | 统计 `eventName` 分布并与 selector 变更时间对齐 |
| 忽略 digest 与日志文件的 1:1 关系 | 认定「日志都在」 | `validate-logs --verbose` 跑一遍配对 |
| 把失败的 `AccessDenied` 当成成功停用 | 时间线下界算错 | 看事件里是否有 `errorCode` 字段 |
| 在非 home region 调用 `StopLogging` | 报错但事件已记，攻击者以为成功 | 比对 `GetTrailStatus` 是否真的 `false` |
| `describe-trails` 看不到多区域 trail | 误判「没有 trail」 | 加 `--include-shadow-trails` 重查 |
| 以为 `DeleteTrail` 删了历史对象 | 报告称「证据已销毁」 | `list-objects-v2` 查同前缀旧日期目录 |

## 进阶方向

- **CloudTrail Lake 的保留期对抗**：event data store 的 `RetentionPeriod` 可被改短，且删除 data store 后不可恢复；其 2026 年的产品形态与迁移路径未验证，需以控制台为准。
- **EventBridge Archive + Replay**：若规则事先配置了归档，可在缺口发生后重放事件重建时间线；关键前提是归档必须在攻击前就存在。
- **跨账号日志归档账号（Log Archive）模式**：把投递桶放在独立账号并加 Object Lock COMPLIANCE，攻击者拿到业务账号全部权限也删不掉日志。
- **`userIdentity.accessKeyId` 回溯**：用缺口当天仍在活动的临时凭证追到 `AssumeRole` 链的起点，属于「日志断了但凭证没换」的常见破绽。
- **Control Tower 的 drift detection**：组织级 trail 被改会触发 drift，但检测项覆盖面随版本变化，具体清单未验证。
- **无 trail 账号的事件历史取证**：从未建过 trail 的账号只剩 90 天 Event history，取证窗口极窄，值得单独建模。

## 参考来源

- [Stopping and starting CloudTrail logging](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/stop-start-trail-logging.html) （访问于 2026-12-14）
- [Validating CloudTrail log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) （访问于 2026-12-14）
- [Creating a bucket policy for CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html) （访问于 2026-12-14）
- [Creating a trail for an organization](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/creating-trail-organization.html) （访问于 2026-12-14）
- [GetTrailStatus API reference](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html) （访问于 2026-12-14）
- [LookupEvents API reference](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html) （访问于 2026-12-14）
- [GuardDuty Stealth finding types](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_stealth.html) （访问于 2026-12-14）
- [EventBridge archive and replay](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-archive.html) （访问于 2026-12-14）
