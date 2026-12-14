---
title: "CTF Forensics - CloudWatch/Firehose 日志管道丢事件"
categories: ["forensics"]
topics:
  - "CloudWatch Logs 订阅过滤器与投递语义"
  - "Firehose 缓冲、重试与失败备份桶"
  - "源侧计数与目标侧计数的对账方法"
  - "保留期与转发函数造成的静默丢失"
signals:
  - "日志组 IncomingLogEvents 稳定而 ForwardedLogEvents 归零"
  - "Firehose 的 DeliveryToS3.DataFreshness 持续上升不回落"
  - "S3 目标前缀下出现 errors/ 目录且对象数骤增"
  - "日志组 retentionInDays 从 365 变为 1"
  - "PutSubscriptionFilter 或 DeleteSubscriptionFilter 紧贴缺口起点"
  - "投递流的 RoleARN 被换成不含 s3:PutObject 的角色"
  - "Kinesis 流 RetentionPeriodHours 被下调且分片数变化"
  - "Lambda 转发函数的 ReservedConcurrentExecutions 被设为 0"
load_when: "日志在源端有量、目标端缺段，需要判断断在订阅、Firehose、保留期还是转发函数时加载本文"
---

# CTF Forensics - CloudWatch/Firehose 日志管道丢事件

> **适用版本**：CloudWatch Logs 订阅过滤器、Kinesis Data Firehose 投递语义、Lambda/Kinesis 转发链，2026-12 指标口径
> **最后更新**：2026-12-14
> **覆盖**：从源日志组到目标桶之间每一跳的丢事件原语，以及用三层计数对账定位缺口的方法
> **参考**：CloudWatch Logs 订阅过滤器文档、Firehose 投递与监控文档、Kinesis 保留期 API（见文末）
> **边界**：与 `forensics-cloud` 分工在「云侧日志链路的整体缺口建模」，与 `misc-log2timeline` 分工在「多源日志合并成时间线之后的分析」；trail 侧停用见 `forensics-cloudtrail-stoplogging`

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

日志管道的特殊性在于：**源端永远是"有量"的**。攻击者不需要让日志消失，只需要让它在某一跳之后不再前进。所以判据的核心不是「有没有日志」，而是「两端的计数对不对得上」。

| 看到的 | 说明 | 落地动作 |
| --- | --- | --- |
| 日志组 `IncomingLogEvents` 平稳，`ForwardedLogEvents` 掉到 0 | 断在订阅过滤器这一跳 | 查 `PutSubscriptionFilter` / `DeleteSubscriptionFilter` 时间点 |
| `ForwardedLogEvents` 非零但明显低于 `IncomingLogEvents` | 过滤模式被收窄，只转发了一部分 | 读订阅的 `filterPattern`，空串才是全量 |
| Firehose `DeliveryToS3.DataFreshness` 单调上升 | 目标侧写不进去，记录在缓冲里堆积 | 查 `RoleARN` 与目标桶策略 |
| 目标前缀出现 `errors/` 且体积增长 | 投递失败被转存到失败备份，不是丢失 | 从 `errors/` 里捞原始记录，可能带 `errortype` |
| `retentionInDays` 被改成 1 | 24 小时后历史滚掉，且不产生删除事件 | 以 `PutRetentionPolicy` 时间为缺口起点 |
| `ReservedConcurrentExecutions=0` | 转发函数完全停摆，触发器仍在但无处执行 | 看 Lambda 的 `Throttles` 指标是否同时上升 |
| `DeleteEventSourceMapping` 出现在事件历史 | 触发器被摘掉，流继续积压直到过期 | 以 `eventTime` 为断点，配合流保留期算丢失范围 |
| Kinesis 的 `RetentionPeriodHours` 从 168 变 24 | 落后的消费者直接丢历史，且不可恢复 | `describe-stream` 的 `RetentionPeriodHours` 与 `MillisBehindLatest` |
| 目标桶对象数正常但每对象行数骤降 | 记录被 `ProcessingConfiguration` 里的 Lambda 转换吞掉 | 抽样解压比对单对象记录条数 |

这一类的攻击价值在于「延迟」：只要日志在源端保留期内没被转发出去，等保留期一过，源端也自动消失，形成**双端同时归零**的假象。所以取证的第一步永远是拿到源端保留期，算出「最晚还能捞回的时间点」。

## 核心知识点

### 三种管道拓扑与各自的单点

同一批日志可能有三种走向，每种的中断点不同：

- **CloudTrail → CloudWatch Logs → 订阅过滤器 → Firehose → S3**：断点最多。CloudTrail 侧靠 `CloudWatchLogsRoleArn` 假定角色后调 `CreateLogStream` / `PutLogEvents`；这一段断掉时 S3 侧完全正常，只有日志组停更。
- **应用 → CloudWatch Logs → 订阅过滤器 → Lambda / Kinesis → 下游**：断点在订阅或消费者。Lambda 的并发上限、超时、`EventSourceMapping` 三者任一变化都会静默停摆。
- **VPC Flow Logs → S3 或 CloudWatch Logs**：由 flow log 自身配置控制，`LogDestinationType` 可被改，`DeleteFlowLogs` 直接停采；S3 侧历史对象不受影响。

三种拓扑的共同点：**上游不会因为下游失败而停止写入**。这正是「源端有量、目标端无段」这种矛盾形态的成因，也是所有对账判据的基础。

### 订阅过滤器：模式收窄与「两条上限」的约束

CloudWatch Logs 的订阅过滤器是整条链路上最容易被静默篡改的一环：

- 每个日志组**最多两个**订阅过滤器。这意味着「换一个目标」必须先删旧的，`DeleteSubscriptionFilter` 一定会留痕——这是攻击者绕不过去的一步。
- `filterPattern` 为空字符串表示全量匹配；改成 `?"ERROR"` 之类的模式后，只有匹配行被转发。指标上 `ForwardedLogEvents` 仍非零，只是远低于 `IncomingLogEvents`，非常容易被当成「应用日志变少了」。
- `PutSubscriptionFilter` 对同名过滤器是覆盖语义，不报错。所以「改了模式」与「重建过滤器」在事件里长得一样，必须比对 `requestParameters` 里的 `filterPattern`。
- `destinationArn` 指向已删除的 Firehose 流时，投递进入持续错误，指标 `DeliveryErrors` 上升，但日志组本身毫无异常。
- 若订阅目标是 Firehose，还需要 CloudWatch Logs 的信任角色持有 `firehose:PutRecord` / `firehose:PutRecordBatch`。改这个角色的内联策略即可断流，而 CloudTrail 里只留一条 `PutRolePolicy`。

两个上限带来一个副作用：攻击者若想「先建新目标再删旧目标」，在已有两个过滤器时无法操作，只能先删后建，于是**必然出现一段没有任何转发的窗口**——这段窗口就是最硬的判据。

### Firehose 的缓冲、重试与失败备份

Firehose 是「丢事件」最容易发生的一跳，因为它有三层缓冲：

- **缓冲提示**：`SizeInMBs`（S3 目标下 1–128）与 `IntervalInSeconds`（60–900）。缓冲没填满也没到时间，记录就一直等着，看起来像「没投递」但其实是正常延迟。
- **重试**：`RetryOptions.DurationInSeconds` 可配 0–7200。超过重试时长仍未成功的记录，按 `S3BackupMode` 处理——`FailedDataOnly` 只备份失败记录，`AllData` 备份全部。
- **失败备份**：失败记录被写到目标桶的 `<prefix>/errors/` 下，记录里带投递流 ARN、错误类型、重试次数等元数据。**这是取证方的救命稻草**：主前缀断了，`errors/` 里往往还留着原始记录与失败原因。
- 把 `S3BackupMode` 从 `AllData` 改成 `FailedDataOnly` 是一种隐蔽降级：表面上投递正常，但一旦失败就只剩错误副本，而错误副本的保留往往没人管。
- `UpdateDestination` 可以整体替换目标桶、前缀、角色。`DescribeDeliveryStream` 的 `LastUpdateTimestamp` 是这一跳唯一的时间锚点。

矛盾点：Firehose 的 `DeliveryToS3.Success` 是 0/1 的成功率指标，长期为 1 也可能代表「没有数据要投」。所以判断断流不能只看成功率，必须同时看 `IncomingRecords`（有没有进来）与 `DeliveryToS3.Records`（有没有出去）。

### 源侧与目标侧计数对账

三层计数是这一篇最核心的方法论，缺一层就只能猜：

| 层 | 指标 / 数据 | 维度 | 含义 |
| --- | --- | --- | --- |
| 源 | `IncomingLogEvents`、`IncomingBytes` | `LogGroupName` | 日志组实际收到的量 |
| 中 | `ForwardedLogEvents`、`ForwardedBytes`、`DeliveryErrors` | `LogGroupName` + `DestinationType` | 订阅过滤器实际转发的量 |
| 目标 | S3 对象数 × 单对象记录条数 | 前缀 + 日期分区 | 最终落盘的量 |

对账顺序：源 − 中 = 订阅层丢失；中 − 目标 = Firehose 或目标侧丢失。两层差值同时非零说明断在两处，通常是「先改订阅、后发现目标也坏了」。以 5 分钟为粒度画累计曲线，会出现清晰的台阶：台阶起点就是某个配置变更事件的 `eventTime`。

目标侧的行数不能靠对象数替代：一个 `.gz` 里可能有上万条记录，单对象条数的骤降同样意味着丢失。抽样解压并统计行数是最省事的目标侧校验。

### 保留期与转发函数：把日志「饿死」

不删日志、只缩短它活着的时间，是这一类里最"干净"的手法：

- CloudWatch Logs 的 `PutRetentionPolicy` 只影响此后的过期行为。设为 1 天后，24 小时一过历史被服务端滚动清除，**不产生 `DeleteLogStream` 之类的管理事件**，CloudTrail 里只留一条 `PutRetentionPolicy`。
- 缩短保留期与删除订阅可以组合：先断转发，等源端保留期到期自动清空，再恢复转发。此时源端无历史、目标端无对象，两端都"正常"。
- Kinesis 侧同理：`DecreaseStreamRetentionPeriod` 最短可到 24 小时。若消费者（Lambda）落后超过保留期，积压数据直接过期丢弃，且不产生任何删除事件。
- Lambda 转发函数有三种「饿死」方式：`PutFunctionConcurrency` 把预留并发设为 0（函数彻底不执行）、把 `Timeout` 改到 1 秒（全部超时）、`DeleteEventSourceMapping`（触发器消失）。三者都只在配置事件里留痕，运行指标上表现为 `Throttles` 飙升或 `Invocations` 归零。
- 这些手法的共同后果是**双端同时缺失**：源端被保留期清掉、目标端从未写入。取证时如果只查一边，会得出「本来就没有日志」的错误结论。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| 每日志组最多两个订阅过滤器 | 换目标必须先删，必留 `DeleteSubscriptionFilter` | 仍为 2，配额未变 |
| 订阅指标 `ForwardedLogEvents` / `DeliveryErrors` | 断流可从指标侧发现 | 仍在 `AWS/Logs` 命名空间（指标名以控制台为准） |
| Firehose 重试时长上限 7200 秒 | 超过后按 `S3BackupMode` 处理，不再重试 | 参数未变，范围 0–7200 |
| Firehose 失败备份到 `errors/` 前缀 | 主路径失败仍有原始记录副本 | 仍有效，是最重要的恢复点 |
| CloudWatch Logs 保留期到期由服务端滚动删除 | 不产生 CloudTrail 管理事件 | 仍如此；只能靠 `PutRetentionPolicy` 事件定位 |
| Kinesis 最短保留期 24 小时 | 落后超过即丢数据，无可恢复路径 | 仍为 24 小时下限 |
| Lambda `ReservedConcurrentExecutions=0` | 函数停止执行，仍显示为「已配置」 | 仍有效，控制台不会标红 |
| Firehose 不支持「暂停」 | 只能靠改目标/改角色间接停投 | 仍无暂停开关，故停投动作必然表现为配置变更 |

分层结论：2018 年前常用的「直接删日志组」在开启 CloudTrail 管理事件之后必然留痕，2020 年以后更现实的路径是**改配置而非删数据**——收窄过滤模式、缩短保留期、把转发函数饿死、把目标角色换成缺权限的角色。四者都不删除任何历史对象，只在配置层留一条可被忽略的事件。

## 攻击链与解题流程

### Step 1

**目的**：画出完整拓扑，确认每一跳的实际目标与角色，避免对账时算错层。

**命令**：

```bash
# 日志组与其订阅过滤器
aws logs describe-log-groups --query "logGroups[].[logGroupName,retentionInDays,storedBytes]" --output table
aws logs describe-subscription-filters --log-group-name /aws/cloudtrail/org-trail \
  --query "subscriptionFilters[].[filterName,filterPattern,destinationArn,roleArn]"
# Firehose 投递流的目标与最近更新时间
aws firehose describe-delivery-stream --delivery-stream-name cw-to-s3 \
  --query "DeliveryStreamDescription.{status:DeliveryStreamStatus,upd:LastUpdateTimestamp,dest:Destinations[0].S3DestinationDescription}"
# 若是 Kinesis → Lambda，看触发器
aws lambda list-event-source-mappings --function-name log-shipper --query "EventSourceMappings[].[UUID,State,StartingPosition]"
```

**失败分支**：`describe-subscription-filters` 返回空但确有日志流出 → 走了 Kinesis 或 Lambda 直连，改查 `list-event-source-mappings`；`describe-delivery-stream` 报 `ResourceNotFoundException` → 投递流已被删，目标端永久断流，缺口上界即删除时刻。

### Step 2

**目的**：用三层计数算出缺口的起止点，并确认是「没转发」还是「转发了但没落盘」。

**命令**：

```bash
# 源侧与中侧同窗口对比（5 分钟粒度，取最近 6 小时）
aws cloudwatch get-metric-data --metric-data-queries '[
 {"Id":"in","MetricStat":{"Metric":{"Namespace":"AWS/Logs","MetricName":"IncomingLogEvents",
   "Dimensions":[{"Name":"LogGroupName","Value":"/aws/cloudtrail/org-trail"}]},"Period":300,"Stat":"Sum"}},
 {"Id":"fw","MetricStat":{"Metric":{"Namespace":"AWS/Logs","MetricName":"ForwardedLogEvents",
   "Dimensions":[{"Name":"LogGroupName","Value":"/aws/cloudtrail/org-trail"},
                 {"Name":"DestinationType","Value":"Firehose"}]},"Period":300,"Stat":"Sum"}}]' \
 --start-time 2026-12-14T00:00:00Z --end-time 2026-12-14T06:00:00Z
# 目标侧：某小时的对象数与总字节
aws s3api list-objects-v2 --bucket log-archive-1111 \
  --prefix "cwlogs/2026/12/14/05/" --query "Contents[].[Key,Size]"
```

**失败分支**：`ForwardedLogEvents` 指标不存在 → 该日志组从未配置过订阅，或指标随过滤器删除而消失（历史数据仍保留一段时间，需把窗口前移）；目标前缀为空但 `DeliveryToS3.DataFreshness` 很高 → 记录还压在 Firehose 缓冲里，尚未丢失，应立即抓取。

### Step 3

**目的**：按「留痕最少」原则选择丢事件的层，并预判每层的可见证据。

**命令**：

```bash
# 收窄过滤模式（留 PutSubscriptionFilter，但指标仍非零）
aws logs put-subscription-filter --log-group-name /aws/cloudtrail/org-trail \
  --filter-name to-firehose --filter-pattern '?"ERROR"' \
  --destination-arn arn:aws:firehose:us-east-1:111122223333:deliverystream/cw-to-s3 \
  --role-arn arn:aws:iam::111122223333:role/CWLtoFirehose
# 或直接把转发函数饿死（配置看起来完全正常）
aws lambda put-function-concurrency --function-name log-shipper --reserved-concurrent-executions 0
# 或缩短源端保留期，让历史自然消失
aws logs put-retention-policy --log-group-name /aws/cloudtrail/org-trail --retention-in-days 1
```

**失败分支**：日志组已有两个订阅过滤器 → `put-subscription-filter` 报 `LimitExceededException`，必须先删一个，于是留下 `DeleteSubscriptionFilter` 这条硬证据；`put-function-concurrency` 与已有预留并发冲突时是覆盖语义，不会报错，但 `PutFunctionConcurrency` 事件仍会记录新旧值。

### Step 4

**目的**：把主动断流伪装成技术故障，让缺口在复盘时归因到「角色权限过期」或「目标不存在」。

**命令**：

```bash
# 把投递角色换成缺 s3:PutObject 的角色，制造持续投递失败
aws firehose update-destination --delivery-stream-name cw-to-s3 \
  --current-delivery-stream-version-id <ver> \
  --s3-destination-update '{"RoleARN":"arn:aws:iam::111122223333:role/BrokenRole",
    "BucketARN":"arn:aws:s3:::log-archive-1111","Prefix":"cwlogs/","S3BackupMode":"FailedDataOnly"}'
# 或改 CloudTrail 的日志组角色，只断 CloudWatch Logs 这一路
aws cloudtrail update-trail --name org-trail --cloud-watch-logs-role-arn arn:aws:iam::111122223333:role/BrokenCWL
```

**失败分支**：`update-destination` 版本号不匹配会报 `InvalidArgumentException`，需先 `describe-delivery-stream` 取 `DeliveryStreamVersionId`；角色缺权限后 Firehose 会在 `errors/` 里堆积失败记录，反而给取证方留下带 `errortype` 的原始数据。

### Step 5

**目的**：从失败备份、源端指标、配置事件三向反推，确认丢失范围与是否可恢复。

**命令**：

```bash
# 1) 失败备份里捞原始记录
aws s3api list-objects-v2 --bucket log-archive-1111 --prefix "cwlogs/errors/" --query "Contents[-5:].[Key,Size]"
aws s3 cp s3://log-archive-1111/cwlogs/errors/<key> - | gunzip | head -5
# 2) 配置变更时间线（订阅 / 保留期 / 角色 / 目标）
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventSource,AttributeValue=logs.amazonaws.com \
  --max-results 50 --query "Events[].[EventTime,EventName,Username]" --output text | sort -k1
# 3) 消费者滞后与限流
aws cloudwatch get-metric-statistics --namespace AWS/Kinesis --metric-name MillisBehindLatest \
  --dimensions Name=StreamName,Value=log-stream --start-time 2026-12-13T00:00:00Z \
  --end-time 2026-12-14T00:00:00Z --period 300 --statistics Maximum
```

**失败分支**：`errors/` 为空但目标仍无对象 → 记录在重试期内被丢弃或写入前就被过滤，转查 `IncomingRecords` 与 `DeliveryToS3.Records` 的差值；`lookup-events` 只能覆盖 90 天且不含数据平面调用（如 `PutLogEvents`），后者需要日志组自身的指标补位。

## 常见变体与绕过

1. **收窄 `filterPattern` 而非删除过滤器**：`ForwardedLogEvents` 仍非零，看起来只是「日志变少了」，最难被判为攻击。
2. **先删后建造成的空窗**：受「每组两个过滤器」限制，换目标必然产生一段零转发窗口，攻击者会尽量把窗口压到一次配置变更之间。
3. **`UpdateDestination` 改前缀**：旧前缀静止、新前缀开始增长，巡检脚本若只看桶总量会认为正常。
4. **`S3BackupMode` 降级为 `FailedDataOnly`**：成功路径的备份语义消失，一旦后续失败连错误副本都没有。
5. **缩短日志组保留期**：不产生删除事件，24 小时后源端历史自然清零，双端归零。
6. **缩短 Kinesis 保留期**：`DecreaseStreamRetentionPeriod` 到 24 小时，落后的消费者直接丢积压。
7. **Lambda 预留并发设为 0**：函数不执行但配置合法，控制台不标红，只能从 `Invocations` 归零发现。
8. **`DeleteEventSourceMapping`**：触发器被摘掉，流继续积压直到过期，链路看起来「还在」。
9. **改 `ProcessingConfiguration` 的转换 Lambda**：让它在转换阶段丢字段或直接返回空，记录被静默吞掉。
10. **改 flow log 的 `LogDestinationType` 或 `TrafficType`**：只采部分流量，或直接 `DeleteFlowLogs` 停采，S3 历史对象不动。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 只读 |
| --- | --- | --- |
| `aws logs describe-log-groups` | 保留期与存储量基线 | 是 |
| `aws logs describe-subscription-filters` | 过滤模式与目标 ARN | 是 |
| `aws firehose describe-delivery-stream` | 目标、角色、版本号 | 是 |
| `aws firehose list-delivery-streams` | 枚举管道 | 是 |
| `aws cloudwatch get-metric-data` | 源/中两侧计数对账 | 是 |
| `aws cloudwatch get-metric-statistics` | 滞后与限流 | 是 |
| `aws lambda list-event-source-mappings` | 触发器是否存在 | 是 |
| `aws kinesis describe-stream` | 保留期与分片数 | 是 |
| `aws s3api list-objects-v2` | 目标前缀连续性 | 是 |
| `aws s3api get-object` | 抽样解压验证记录条数 | 是 |
| `aws logs put-subscription-filter` | 改过滤模式或目标 | 否（写入） |
| `aws logs put-retention-policy` | 改保留期 | 否（写入） |
| `aws firehose update-destination` | 改目标与备份模式 | 否（写入） |
| `zcat` / `jq` | 逐行展开 gz 并计数 | 是 |

只读脚本：把源侧与中侧指标拉成 5 分钟对齐的两列，直接打印转发率跌破阈值的时间窗。

```python
#!/usr/bin/env python3
# 只读：对比日志组 IncomingLogEvents 与 ForwardedLogEvents，定位转发缺口
# 仅调用 GetMetricData，不修改任何配置；指标名以账号实际控制台为准
import datetime as dt
import sys

import boto3

GROUP = sys.argv[1] if len(sys.argv) > 1 else "/aws/cloudtrail/org-trail"
HOURS = int(sys.argv[2]) if len(sys.argv) > 2 else 12
THRESHOLD = 0.5  # 转发率低于此值即视为异常窗口


def series(cw, metric: str, dims: list[dict], start: dt.datetime, end: dt.datetime) -> dict:
    resp = cw.get_metric_data(
        MetricDataQueries=[{
            "Id": "m",
            "MetricStat": {
                "Metric": {"Namespace": "AWS/Logs", "MetricName": metric, "Dimensions": dims},
                "Period": 300,
                "Stat": "Sum",
            },
        }],
        StartTime=start,
        EndTime=end,
    )
    r = resp["MetricDataResults"][0]
    # 时间戳对齐到 5 分钟槽，便于两列相减
    return {
        ts.replace(second=0, microsecond=0) - dt.timedelta(minutes=ts.minute % 5): v
        for ts, v in zip(r["Timestamps"], r["Values"])
    }


def main() -> None:
    cw = boto3.client("cloudwatch")
    end = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    start = end - dt.timedelta(hours=HOURS)
    base = [{"Name": "LogGroupName", "Value": GROUP}]
    incoming = series(cw, "IncomingLogEvents", base, start, end)
    forward = series(cw, "ForwardedLogEvents",
                     base + [{"Name": "DestinationType", "Value": "Firehose"}], start, end)

    slots = sorted(set(incoming) | set(forward))
    print(f"窗口 {start:%Y-%m-%dT%H:%MZ} ~ {end:%Y-%m-%dT%H:%MZ} 共 {len(slots)} 个 5 分钟槽")
    print(f"{'时间(UTC)':<20}{'收到':>10}{'转发':>10}{'转发率':>10}")
    bad = []
    for ts in slots:
        i, f = incoming.get(ts, 0.0), forward.get(ts, 0.0)
        rate = (f / i) if i else 0.0
        flag = ""
        if i > 0 and rate < THRESHOLD:
            flag = "  <== 缺口"
            bad.append(ts)
        print(f"{ts:%Y-%m-%dT%H:%M}  {i:>10.0f}{f:>10.0f}{rate:>10.2%}{flag}")

    if bad:
        print(f"\n疑似缺口 {len(bad)} 个槽，起点 {min(bad):%Y-%m-%dT%H:%MZ}")
    else:
        print("\n窗口内转发率正常；若目标侧仍缺对象，问题在 Firehose 之后")


if __name__ == "__main__":
    main()
```

脚本只回答「断没断」，不回答「为什么断」——后者必须把输出与 `PutSubscriptionFilter` / `PutRetentionPolicy` / `PutRolePolicy` 的 `eventTime` 叠在一起看。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `DeliveryToS3.Success=1` 当成投递正常 | 没有数据要投时该指标也常为 1 | 同时看 `IncomingRecords` 与 `DeliveryToS3.Records` |
| 用对象数代替记录数做目标侧校验 | 对象数正常但单对象条数缩水 | 解压抽样统计行数，比对历史均值 |
| 忽略 `errors/` 前缀 | 误判为「记录已丢失」 | `list-objects-v2 --prefix .../errors/` 后抽样解压 |
| 认为删除日志组才有事件 | 保留期到期不产生任何管理事件 | 只能靠 `PutRetentionPolicy` 的时间戳定位 |
| 把 Firehose 缓冲延迟当丢事件 | 短时间内目标为空但随后补齐 | 看 `DataFreshness` 是否回落，未回落才是真断 |
| 忘了订阅过滤器上限是 2 | 解释不了为何出现「先删后建」的空窗 | 数该日志组当前的订阅数量 |
| 把 `PutLogEvents` 当管理事件去查 | 查不到，误判链路正常 | 数据平面调用不进管理事件，改用指标 |
| Kinesis 消费者滞后未验证 | 缩短保留期后才发现丢数据 | `MillisBehindLatest` 与保留期做交叉判断 |

## 进阶方向

- **多层同时断流的归因顺序**：当源端保留期、中端订阅、目标端角色三处同时变化时，如何用事件时间戳排出操作顺序，尚未有通用工具。
- **`errors/` 前缀的保留策略**：多数团队从未给失败备份配生命周期与访问控制，它可能是唯一长期留存的原始日志副本。
- **Firehose 动态分区与记录级错误**：动态分区开启后失败会以记录粒度重试，缺口形态与批次级不同，具体行为随版本变化未验证。
- **CloudWatch Logs Insights 的边界**：它只能查还在保留期内的数据，对被缩短保留期的日志组无能为力，可作为「保留期是否异常」的间接佐证。
- **跨账号集中日志（Log Archive）模式**：把订阅目标放在独立账号，断流需要跨账号改角色，可见性显著提升。
- **VPC Flow Logs 与 CloudTrail 的互证**：日志管道缺失时的替代证据源，但两者的时间基准与采样口径不同，对齐方式未验证。

## 参考来源

- [Real-time log processing with subscription filters](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/SubscriptionFilters.html) （访问于 2026-12-14）
- [DeleteSubscriptionFilter API reference](https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_DeleteSubscriptionFilter.html) （访问于 2026-12-14）
- [Changing log retention in CloudWatch Logs](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/Working-with-log-groups-and-streams.html) （访问于 2026-12-14）
- [Sending data to Amazon S3 with Firehose](https://docs.aws.amazon.com/firehose/latest/dev/basic-deliver.html) （访问于 2026-12-14）
- [Monitoring Firehose with CloudWatch metrics](https://docs.aws.amazon.com/firehose/latest/dev/monitoring-with-cloudwatch-metrics.html) （访问于 2026-12-14）
- [DecreaseStreamRetentionPeriod API reference](https://docs.aws.amazon.com/kinesis/latest/APIReference/API_DecreaseStreamRetentionPeriod.html) （访问于 2026-12-14）
- [PutFunctionConcurrency API reference](https://docs.aws.amazon.com/lambda/latest/api/API_PutFunctionConcurrency.html) （访问于 2026-12-14）
- [VPC Flow Logs record fields and destination options](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs.html) （访问于 2026-12-14）
