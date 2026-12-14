---
title: "CTF Forensics - CloudTrail S3 bucket policy 篡改"
categories: ["forensics"]
topics:
  - "CloudTrail 投递所需的桶策略与 KMS 授权"
  - "桶策略、ACL、版本化与对象锁的篡改面"
  - "生命周期规则造成的静默过期"
  - "投递错误、对象连续性与 digest 配对判据"
signals:
  - "桶策略中出现 Principal 为 cloudtrail.amazonaws.com 的显式 Deny"
  - "GetTrailStatus 的 LatestDeliveryError 含 AccessDenied 或 KMS 类错误"
  - "桶版本化状态为 Suspended 且 CloudTrail 目录出现大量删除标记"
  - "对象锁配置由 COMPLIANCE 降为 GOVERNANCE，或桶被同名重建"
  - "PutBucketPolicy、PutBucketAcl 出现在事件历史，但该时段桶内无日志对象"
  - "桶生命周期规则出现 1 天过期且当前版本与非当前版本策略不一致"
  - "KMS key 状态为 PendingDeletion 且别名指向日志桶"
  - "CloudTrail-Digest 目录停止增长而 json.gz 仍在增长"
load_when: "日志对象整段消失或停止增长但 IsLogging 仍为 true、需要判断是桶策略、版本化、对象锁、生命周期还是 KMS 造成缺口时加载本文"
---

# CTF Forensics - CloudTrail S3 bucket policy 篡改

> **适用版本**：AWS S3 与 CloudTrail 投递握手口径，含 Object Lock 与 SSE-KMS 场景，2026-12 控制台字段
> **最后更新**：2026-12-14
> **覆盖**：通过破坏投递链路让日志「不落到桶里」的六类原语，以及从桶侧与 KMS 侧反推缺口的手法
> **参考**：AWS CloudTrail 桶策略文档、S3 Object Lock 与生命周期文档、KMS 密钥删除文档（见文末）
> **边界**：与 `forensics-cloud` 分工在「云侧日志缺口的通用建模」，与 `misc-object-storage-forensics` 分工在「对象层与存储服务本身的取证」；trail 状态位与 DeleteTrail 见 `forensics-cloudtrail-stoplogging`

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

这一类缺口的最大特征是**状态位正常、对象不增长**。`IsLogging` 一直是 `true`，巡检脚本看到「trail 已启用」就放行，直到需要日志时才发现桶里是空的。

| 看到的 | 说明 | 落地动作 |
| --- | --- | --- |
| 桶策略里有 `Effect: Deny` 且 `Principal` 命中 `cloudtrail.amazonaws.com` | 显式拒绝优先于任何 Allow，投递必然失败 | 读 `LatestDeliveryError` 拿报错原文定时间点 |
| `LatestDeliveryError` 为 `AccessDenied` 且 `IsLogging=true` | 是投递被拒，不是停用，别去看 `StopLogging` | 直接转向桶策略 / ACL / KMS 三选一 |
| `LatestDeliveryError` 含 `KMS` 字样 | 加密侧授权被撤，日志写不进去 | 查 key policy 与 key 的 `KeyState` |
| 版本化为 `Suspended` 且当日出现删除标记 | 先关版本化再删，删除变成物理删除 | `list-object-versions` 看是否已无历史版本 |
| `GetObjectLockConfiguration` 返回 `Governance` 而基线是 `Compliance` | 保护级别被降，之后可用 `BypassGovernanceRetention` 删 | 查 `PutObjectLockConfiguration` 事件时刻 |
| 桶的生命周期规则把 `Expiration.Days` 设为 1 | 24 小时后对象自动消失，且不产生 `DeleteObject` 调用 | 查 `PutBucketLifecycleConfiguration` 事件 |
| 桶名相同但 `CreationDate` 是近期 | 桶被删除后同名重建，历史对象彻底没了 | 用 `HeadBucket` 的创建时间对齐时间线 |
| `CloudTrail-Digest` 停止而 `CloudTrail` 目录还在 | 日志文件有效性校验被关，完整性链已断 | `validate-logs` 会直接报 digest 缺失 |
| 桶对象数正常但 `HeadObject` 取回体积骤降 | 对象被替换为零字节占位（ACL 或生命周期误配） | 抽样比对 ETag 与 `Content-Length` |
| 日志归档桶位于另一个账号且该账号无 trail | 主账号只能看到 `AccessDenied`，断因在对方账号 | 要求归档账号侧提供 `PutBucketPolicy` 事件 |

判断顺序建议固定为：先确认「投递是否真的失败」（`LatestDeliveryError`），再确认「失败是从哪一刻开始的」（策略/配置变更事件的 `eventTime`），最后确认「历史对象还在不在」（`list-object-versions` + 对象锁状态）。这三步走反了，很容易把「从没配好」误判成「事后被篡改」。

## 核心知识点

### 投递握手：CloudTrail 在桶上到底需要哪几条权限

CloudTrail 用服务主体 `cloudtrail.amazonaws.com` 往桶里写对象，握手要求是固定的几条，缺一条就投递失败：

- 桶级：`s3:GetBucketAcl`，CloudTrail 用它确认桶的归属与区域。
- 对象级：`s3:PutObject`，资源必须是 `arn:aws:s3:::<bucket>/<prefix>/AWSLogs/<account-id>/*`，前缀写错等于没授权。
- 条件：`StringEquals: {"s3:x-amz-acl": "bucket-owner-full-control"}`。CloudTrail 写对象时带的 ACL 就是这个值，策略里的条件必须与之一致，否则条件不成立即拒绝。
- 来源约束（推荐但非强制）：`ArnLike: {"aws:SourceArn": "arn:aws:cloudtrail:<region>:<account>:trail/<name>"}`。加上它之后，**换一个 trail 名字就写不进来**——这既是安全加固，也是攻击者可以利用的「改名即断流」点。
- 跨账号投递时，对象 ACL 需要显式给桶所有者 FULL_CONTROL，桶策略通常还要补一条 `s3:PutObjectAcl`。
- 使用 SSE-KMS 时另需 KMS key policy 授予 `cloudtrail.amazonaws.com` 的 `kms:GenerateDataKey*`，且 key 必须与桶在同一 region。

控制台新建桶会自动把上面这套策略拼好；用 `--s3-bucket-name` 指向一个已存在的桶时**不会**自动补策略，这是「配了但不投递」最常见的原因，也是事后最容易被伪装成「一开始就没配好」的形态。

### 桶策略篡改的四种写法与各自的可检测面

| 写法 | 具体做法 | 投递表现 | 检测面 |
| --- | --- | --- | --- |
| 显式 Deny | 加一条 `Deny` + `Principal: {"Service": "cloudtrail.amazonaws.com"}` | 立刻 `AccessDenied` | `PutBucketPolicy` 事件 + `LatestDeliveryError` 原文 |
| 条件错配 | 把 `aws:SourceArn` 改成旧 trail 的 ARN | 现有 trail 被拒，改名重建后恢复 | 比对策略 JSON 的 `Condition` 段前后差异 |
| ACL 破坏 | `PutBucketAcl` 移除 `bucket-owner-full-control` 依赖 | `s3:PutObject` 因 ACL 条件不成立而失败 | `PutBucketAcl` 事件的 `AccessControlPolicy` |
| 删策略换公有访问块 | `DeleteBucketPolicy` 后开全量 Block Public Access | 跨账号投递直接失效（跨账号必须靠桶策略） | `DeleteBucketPolicy` + `PutPublicAccessBlock` 成对出现 |

关键矛盾点在于：**这些事件本身也要走同一条投递链路**。把桶策略改坏之后，那条 `PutBucketPolicy` 事件大概率不会落到被改坏的桶里，只存在于 Event history、另一条 trail、或日志归档账号侧。所以「桶里没有 `PutBucketPolicy` 记录」不能推出「没人改过策略」。

四种写法里破坏力排序：显式 Deny 最响（`LatestDeliveryError` 立刻变），条件错配最隐蔽（改名重建即恢复，像一次正常的 trail 迁移），ACL 破坏最容易被误判为权限抖动，删策略换访问块最适合跨账号场景。

### 版本化、删除标记与对象锁的真实边界

S3 的版本化语义决定了「删日志」这件事到底有多难：

- 版本化 `Enabled` 时，`DeleteObject` 只加一个删除标记，历史版本仍在，`list-object-versions` 可见。
- 版本化 `Suspended` 时，不带 versionId 的 `DeleteObject` 会**永久删除 null 版本**，没有删除标记，没有恢复路径。
- 所以组合拳是：`PutBucketVersioning` 设为 `Suspended` → 批量 `DeleteObject` → 对象真的没了。恢复版本化也救不回已删的 null 版本。
- 要清空一个曾经开过版本化的桶，必须逐版本 `DeleteObject`，这会产生海量数据事件——而 **S3 数据事件默认不开**，所以这批删除在 CloudTrail 里可能是空白的。这是全篇最容易被忽略的检测缺口。
- Object Lock 依赖版本化，只能在开启版本化的桶上配置；`COMPLIANCE` 模式下任何主体（含 root）在保留期内都不能删除或覆盖对象，保留期只能延长不能缩短；`GOVERNANCE` 模式可被持有 `s3:BypassGovernanceRetention` 的主体绕过。
- Object Lock 保护的是**对象版本**，不保护桶策略、不保护生命周期配置、更不保护 KMS key。攻击者完全可以保留所有日志对象，只把 key 废掉。

检测侧因此要分开看三件事：对象在不在（`list-object-versions`）、对象可不可读（KMS 解密）、桶配置是否还是基线（策略/锁/生命周期快照）。

### 生命周期规则：不产生 DeleteObject 的删除

这是「慢速删除」的典型形态，也是最像运维配置的一种：

- `PutBucketLifecycleConfiguration` 设置 `Expiration.Days: 1`，24 小时后 S3 后台异步删除对象。
- 该删除**不产生 CloudTrail 数据事件里的 `DeleteObject` 调用**（数据事件默认也不开），在 S3 服务器访问日志里以生命周期过期操作出现，请求方是 S3 自身。
- 对开启了 Object Lock 且仍在保留期内的对象，生命周期过期不会生效——这是对象锁唯一的实战价值所在。
- 只设 `Expiration` 而不设 `NoncurrentVersionExpiration`，会留下全部旧版本：攻击者以为删干净了，取证方一条 `list-object-versions` 就还原了历史。
- 反向手法也存在：把保留期从 1 天改回 365 天，让「过期删除」这件事在事后不可复现。

时间线判据很硬：缺口的起点不在某个删除事件上，而在 `PutBucketLifecycleConfiguration` 的 `eventTime` + `Days × 86400`。取整日对齐后，往往能精确到小时。

### KMS 密钥废弃：比删对象更彻底的不可读化

当桶使用 SSE-KMS 加密时，日志对象本身就是密文，**删密钥比删对象更彻底**：

- `DisableKey`：立即不可用，但可 `EnableKey` 恢复，属于可逆操作，通常用于测试或临时阻断。
- `ScheduleKeyDeletion`：进入 `PendingDeletion`，等待期 7–30 天（默认 30），到期后密钥材料被销毁，所有历史密文永久不可解。
- `CancelKeyDeletion` 可在等待期内撤销——所以「排期删除」这个动作本身是可逆的，不可逆的是等待期结束那一刻。
- 现象极具欺骗性：对象数量、体积、`LastModified` 全部正常，`validate-logs` 也能通过（digest 校验只看文件字节，不看能否解密），只有真正取回明文时才失败。
- 检测面：`ScheduleKeyDeletion` / `DisableKey` / `PutKeyPolicy` 三类 KMS 管理事件；key 的 `KeyState` 与 `DeletionDate`；桶加密配置里的 `KMSKeyId` 指向。

这条原语的取证含义是：**日志「存在」与日志「可用」是两个独立命题**，任何只统计对象数量的巡检都会漏掉这一类。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| 桶策略条件 `s3:x-amz-acl` 校验（长期存在） | 条件不匹配即拒绝，无任何兼容模式 | 仍强制；改 ACL 语义必然断投递 |
| S3 Object Lock（2018 GA） | COMPLIANCE 不可绕过，GOVERNANCE 可用 `BypassGovernanceRetention` 绕过 | 仍有效；对已有桶开启能力随版本变化，以控制台为准（未验证具体开放范围） |
| 版本化 `Suspended` 后物理删除 | 无删除标记、不可恢复 | 语义未变，是最稳定的删除路径 |
| 生命周期过期不产生 CloudTrail 数据事件 | 删除动作在 CloudTrail 侧不可见 | 仍如此；只能靠服务器访问日志或桶指标发现 |
| digest 文件约每小时投递一次 | 完整性校验的最小粒度是小时 | 仍为小时级，`LatestDigestDeliveryTime` 可读 |
| SSE-KMS 的 key 必须与桶同 region | 跨区域 key 直接导致投递失败 | 仍为硬约束 |
| `ScheduleKeyDeletion` 最短 7 天 | 无法「立刻」销毁密钥材料 | 仍为 7 天下限，`DisableKey` 是唯一的即时手段 |

分层结论：**「删桶」在 2018 年之后就基本不可行了**（清空版本化桶的成本与可见性都太高），2020 年以后真正有效的反取证是三条——破坏投递握手的条件（完全不落盘）、用生命周期做延迟删除（落盘后自然消失）、废掉 KMS key（落盘但不可读）。三者留下的痕迹形态完全不同，取证时必须先分类再谈时间线。

## 攻击链与解题流程

### Step 1

**目的**：给日志桶拍一份配置基线快照，作为后续所有「变了没有」的比较基准。

**命令**：

```bash
B=log-archive-1111
aws s3api get-bucket-policy --bucket $B --query Policy --output text | jq . > policy.json
aws s3api get-bucket-acl --bucket $B --query Grants
aws s3api get-bucket-versioning --bucket $B
aws s3api get-object-lock-configuration --bucket $B
aws s3api get-bucket-lifecycle-configuration --bucket $B
aws s3api get-bucket-encryption --bucket $B --query "ServerSideEncryptionConfiguration.Rules[].ApplyServerSideEncryptionByDefault"
```

**失败分支**：`NoSuchBucketPolicy` → 桶靠 ACL 授权，跨账号投递必然已失效；`ObjectLockConfigurationNotFoundError` → 从未开启对象锁，说明该桶不具备抗删能力；`AccessDenied` → 需要 `s3:GetBucketPolicy` 等独立权限，缺权时改用控制台截图或 `config select-resource-config`。

### Step 2

**目的**：确认「投递失败」还是「投递正常但对象被删」，这两类的证据完全相反。

**命令**：

```bash
aws cloudtrail get-trail-status --name org-trail --query "{log:IsLogging,last:LatestDeliveryTime,err:LatestDeliveryError,dig:LatestDigestDeliveryTime}"
aws s3api list-objects-v2 --bucket $B --prefix "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/13/" \
  --query "length(Contents)" --output text
aws s3api list-object-versions --bucket $B --prefix "AWSLogs/111122223333/CloudTrail/us-east-1/2026/12/13/" \
  --query "DeleteMarkers[].VersionId" --output json | head -20
```

**失败分支**：`LatestDeliveryError` 为空但对象也不增长 → 不是投递失败，是 trail 未覆盖该 region 或 selector 收窄（回到姊妹篇）；`list-object-versions` 返回大量 `DeleteMarkers` → 走「删除标记 + 版本化」路径；无任何版本记录且对象确实不存在 → 版本化大概率曾在 `Suspended` 状态。

### Step 3

**目的**：选择会造成「不落盘」的原语，并明确每种原语留下的最小证据面。

**命令**：

```bash
# 写法一：显式 Deny 服务主体（最响）
cat > deny.json <<'EOF'
{"Version":"2012-10-17","Statement":[
 {"Sid":"kill-delivery","Effect":"Deny",
  "Principal":{"Service":"cloudtrail.amazonaws.com"},
  "Action":"s3:PutObject","Resource":"arn:aws:s3:::log-archive-1111/AWSLogs/*"}]}
EOF
aws s3api put-bucket-policy --bucket log-archive-1111 --policy file://deny.json
# 写法二：只改 SourceArn 条件（最隐蔽，换名重建 trail 即恢复）
aws kms disable-key --key-id <key-id>
```

**失败分支**：桶策略被 SCP 或 `s3:PutBucketPolicy` 限制 → 调用失败但事件记录，攻击者会改用 ACL 路径；`disable-key` 后 CloudTrail 立刻报 KMS 错误，但 `DisableKey` 事件本身已落库，且可在数秒内被 `EnableKey` 撤销。

### Step 4

**目的**：把「主动破坏」伪装成「配置漂移」，让缺口在事后复盘时看起来像一次运维失误。

**命令**：

```bash
# 换一个 trail 名字重指同一个桶，使 SourceArn 条件自然失配
aws cloudtrail update-trail --name org-trail --s3-bucket-name $B --s3-bucket-prefix awslogs-v2
# 加一条 1 天过期的生命周期规则，让对象自然消失
aws s3api put-bucket-lifecycle-configuration --bucket $B --lifecycle-configuration \
  '{"Rules":[{"ID":"cleanup","Status":"Enabled","Filter":{"Prefix":"AWSLogs/"},
   "Expiration":{"Days":1}}]}'
```

**失败分支**：改 prefix 后新前缀下立刻出现对象、旧前缀静止 → 反而形成清晰的断点，检测方只需比对 prefix 变更时间；生命周期规则命中 Object Lock 保护对象时静默不生效，攻击者会误以为删成功。

### Step 5

**目的**：从桶侧、密钥侧、独立副本三向反推，重建被隐藏的时间段。

**命令**：

```bash
# 1) 完整性链：digest 与日志文件配对
aws cloudtrail validate-logs --trail-arn arn:aws:cloudtrail:us-east-1:111122223333:trail/org-trail \
  --start-time 2026-12-01T00:00:00Z --end-time 2026-12-14T00:00:00Z --verbose
# 2) 配置变更事件（这些事件本身可能没进桶，改从事件历史取）
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=s3.amazonaws.com \
  --max-results 50 --query "Events[?contains(CloudTrailEvent,'PutBucket')].[EventTime,EventName]" --output text
# 3) KMS 侧时间线
aws kms describe-key --key-id <key-id> --query "KeyMetadata.[KeyState,DeletionDate,CreationDate]"
aws kms list-key-policies --key-id <key-id>
```

**失败分支**：`validate-logs` 报 `Digest file not found` → 只删了 digest 保留日志，缺口位置由 digest 清单反推；KMS 侧 `describe-key` 已查不到 → 密钥材料已销毁，只能靠 `CloudTrail` 侧的对象存在性写「存在但不可读」；所有副本都缺 → 该账号从未配置第二副本，属于设计缺陷而非攻击成功。

## 常见变体与绕过

1. **只 Deny 某个前缀而非整个桶**：保留部分投递，制造「部分日期缺失」的错觉，比整段空白更难被判为攻击。
2. **用 `NotPrincipal` + `Deny`**：把除了自己之外的所有主体（含服务主体）一并拒绝，效果等同于全断但策略文本看起来是「限制访问」。
3. **改 `aws:SourceArn` 为旧 trail ARN**：现有 trail 写不进来，攻击者随后用新名字重建 trail，日志恢复流动，断点被伪装成 trail 迁移。
4. **`PutBucketAcl` 破坏 `bucket-owner-full-control` 依赖**：不碰策略文本，只改 ACL 语义，`LatestDeliveryError` 报的是权限而非策略。
5. **`Suspended` 版本化后批量 `DeleteObject`**：物理删除，无删除标记，恢复版本化也无法还原。
6. **只配 `Expiration` 不配 `NoncurrentVersionExpiration`**：当前版本被清、历史版本全留，攻击者以为删干净了。
7. **KMS `ScheduleKeyDeletion` 30 天**：对象全在、校验全过、只有解密失败，属于延迟不可逆。
8. **跨账号投递后删目标账号的桶策略**：主账号 `GetTrailStatus` 只给 `AccessDenied`，断因在别人账号里。
9. **S3 Batch Operations 批量删除**：删除动作以服务身份执行，只留一条 `CreateJob` 管理事件。
10. **只删 digest 保留日志**：让「完整性」先崩，干扰取证方对「日志是否被篡改」的判断，属于误导而非隐匿。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `aws s3api get-bucket-policy` | 读桶策略 JSON | 是 |
| `aws s3api get-bucket-acl` | ACL 授权面 | 是 |
| `aws s3api get-bucket-versioning` | 版本化状态 | 是 |
| `aws s3api get-object-lock-configuration` | 对象锁模式与保留期 | 是 |
| `aws s3api get-bucket-lifecycle-configuration` | 过期规则 | 是 |
| `aws s3api list-object-versions` | 删除标记与历史版本 | 是 |
| `aws cloudtrail validate-logs` | digest / 日志配对校验 | 是 |
| `aws kms describe-key` / `get-key-policy` | 密钥状态与授权 | 是 |
| `aws cloudtrail lookup-events` | 配置变更事件回捞 | 是 |
| `aws s3api head-object` | 抽样验证可读性 | 是 |
| `aws s3api put-bucket-policy` | 篡改桶策略 | 否（写入） |
| `aws s3api put-bucket-lifecycle-configuration` | 设置过期规则 | 否（写入） |
| `s3cmd` / `mc` | 跨账号对象枚举对照 | 是 |

只读脚本：一次读完桶的五项配置并给出「投递握手是否完好」的结论，不写任何东西。

```python
#!/usr/bin/env python3
# 只读：检查 CloudTrail 日志桶的投递握手与抗删能力
# 仅调用 get_* 接口；输出为文本结论，不修改任何配置
import json
import sys

import boto3
from botocore.exceptions import ClientError

SVC = "cloudtrail.amazonaws.com"


def safe(fn, **kw):
    try:
        return fn(**kw)
    except ClientError as e:
        return {"__error__": e.response["Error"]["Code"]}


def main(bucket: str) -> None:
    s3 = boto3.client("s3")
    pol_raw = safe(s3.get_bucket_policy, Bucket=bucket)
    if "__error__" in pol_raw:
        print(f"[!] 无桶策略: {pol_raw['__error__']} —— 跨账号投递必然失效")
        pol = {"Statement": []}
    else:
        pol = json.loads(pol_raw["Policy"])
    pol["Statement"] = pol.get("Statement", []) or []

    allow = deny = False
    for st in pol["Statement"]:
        blob = json.dumps(st)
        if SVC not in blob:
            continue
        acts = st.get("Action")
        acts = acts if isinstance(acts, list) else [acts]
        if not any(a in ("s3:PutObject", "s3:*", "*") for a in acts):
            continue
        if st.get("Effect") == "Deny":
            deny = True
        elif st.get("Effect") == "Allow":
            # 条件里的 acl 必须与 CloudTrail 写入时带的值一致
            cond = json.dumps(st.get("Condition", {}))
            allow = "bucket-owner-full-control" in cond or "Condition" not in st

    ver = safe(s3.get_bucket_versioning, Bucket=bucket).get("Status", "None")
    lock = safe(s3.get_object_lock_configuration, Bucket=bucket)
    mode = (lock.get("ObjectLockConfiguration", {})
                .get("Rule", {}).get("DefaultRetention", {}).get("Mode", "None"))
    lc = safe(s3.get_bucket_lifecycle_configuration, Bucket=bucket)
    short = []
    for rule in lc.get("Rules", []) if "Rules" in lc else []:
        days = (rule.get("Expiration") or {}).get("Days")
        if days is not None and days <= 7 and rule.get("Status") == "Enabled":
            short.append(f"{rule.get('ID', '-')}:{days}d")

    print(f"桶 {bucket}")
    print(f"  Deny 服务主体        : {deny}")
    print(f"  Allow PutObject 条件 : {allow}")
    print(f"  版本化               : {ver}")
    print(f"  对象锁模式           : {mode}")
    print(f"  短周期过期规则       : {short or '无'}")
    if deny or not allow:
        print("  => 投递握手已破，日志不会落盘")
    elif mode != "Compliance" or ver != "Enabled":
        print("  => 可投递，但抗删能力不足（建议 COMPLIANCE + 版本化）")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("用法: python ct_bucket_audit.py <bucket>")
    main(sys.argv[1])
```

脚本只做「静态配置是否有洞」的判断，判断不了「过去是否被改过」——那部分必须靠事件历史里的 `PutBucketPolicy` / `PutBucketVersioning` / `PutObjectLockConfiguration` 时间戳。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `AccessDenied` 的投递错误当成停用 | 去查 `StopLogging` 一无所获 | 看 `IsLogging` 是否仍为 `true`，为真则是投递侧问题 |
| 认为「桶里没有 `PutBucketPolicy`」就没人改过策略 | 结论与 `LatestDeliveryError` 时间矛盾 | 改从 Event history 或归档账号侧取同一事件 |
| 只看对象数量判断日志完整 | 删除标记与零字节对象都能让数量看起来正常 | 抽样 `head-object` 看体积与可解密性 |
| 忽略 S3 数据事件默认不开 | 批量删对象在 CloudTrail 里是空白 | 查该桶是否配置了 data event selector；否则转服务器访问日志 |
| 以为对象锁能保护一切 | KMS key 被删后日志全不可读 | 单独核对 key 的 `KeyState` 与 key policy |
| 把 `Suspended` 当成「暂停但仍保护」 | 实际是物理删除的入口 | `list-object-versions` 看是否存在 null 版本 |
| 用 1 天生命周期删除时没考虑对象锁 | 对象没被删但攻击者以为已删 | `head-object` 查 `x-amz-object-lock-mode` |
| 假设 digest 与日志同时被删 | 只删 digest 时日志仍可读但无法自证 | `validate-logs` 的报错类型区分得很清楚 |

## 进阶方向

- **跨账号日志归档 + Object Lock COMPLIANCE**：把「删日志」的权限从业务账号物理剥离，是当前唯一被验证有效的架构级防护。
- **S3 服务器访问日志作为第二证据源**：它能记录对象级删除与生命周期过期，但自身也需要独立桶与独立权限，双桶同时失守才彻底失明。
- **S3 Inventory 的日增量对照**：用每日清单比对对象集合差异，可发现「数量正常但对象被替换」的形态；清单本身的生成延迟与保留策略未验证。
- **KMS 多区域密钥与密钥轮换的取证影响**：轮换不会让旧密文不可读，但会让「哪把 key 加密了哪个对象」的追溯变复杂。
- **CloudTrail Lake 中的 S3 管理事件查询**：当 S3 侧证据全失时，Lake 的独立存储是最后一道；其 2026 年产品形态未验证。
- **S3 Access Grants / Access Points 引入的新授权路径**：新授权层可能绕过桶策略审计，具体事件字段未验证。

## 参考来源

- [Creating a bucket policy for CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html) （访问于 2026-12-14）
- [Amazon S3 Object Lock overview](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html) （访问于 2026-12-14）
- [Managing Object Lock retention](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html) （访问于 2026-12-14）
- [Object lifecycle management](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lifecycle-mgmt.html) （访问于 2026-12-14）
- [Using versioning in S3 buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/Versioning.html) （访问于 2026-12-14）
- [Amazon S3 server access logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/ServerLogs.html) （访问于 2026-12-14）
- [Scheduling the deletion of a KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/scheduling-key-deletion.html) （访问于 2026-12-14）
- [Validating CloudTrail log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) （访问于 2026-12-14）
