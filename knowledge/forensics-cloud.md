---
title: CTF Forensics - 云日志取证
categories:
  - forensics
topics:
  - CloudTrail
  - S3 访问日志
  - CloudFront
  - VPC Flow Logs
  - Azure/GCP 审计
  - jq
signals:
  - CloudTrail
  - AWS
  - S3
  - 云日志
  - access log
load_when: 题目给云服务日志（CloudTrail/S3/CloudFront/Azure/GCP），需要还原攻击者行为或找泄露数据。
---

# CTF Forensics - 云日志取证

> **适用版本**: AWS CloudTrail/S3/CloudFront/VPC Flow、Azure Activity、GCP Audit Logs
> **最后更新**: 2026-12-14
> **覆盖**: 日志格式、关键字段、攻击行为识别、jq/Athena 查询、时间线、凭据泄露
> **参考**: AWS 日志文档、CloudTrail 事件参考、Azure/GCP 审计文档

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- JSON 含 `eventVersion`、`eventTime`、`eventName`、`userIdentity`。
- S3 访问日志：空格分隔、`bucket owner`、`requester`。
- CloudFront：`date time x-edge-location` 制表符分隔。
- VPC Flow：`version account-id interface-id srcaddr dstaddr`。
- Azure：`operationName`、`callerIpAddress`。

### 5 分钟检查清单

```bash
file *.log
head -1 trail.json | jq .
head -5 s3_access.log
awk '{print $1}' cloudfront.log | head
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `eventName` 大量 `GetSecretValue` | 凭据窃取 |
| `CreateAccessKey` | 持久化 |
| `PutBucketAcl` 公开 | 数据泄露 |
| S3 `REST.GET.OBJECT` 大量 403 | 枚举 |
| 异常 `sourceIPAddress` | 攻击者 |

## 核心知识点

### 1. CloudTrail 事件结构与 userIdentity 四类

```json
{
  "eventVersion": "1.09",
  "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123:user/alice"},
  "eventTime": "2024-05-01T12:00:00Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "GetObject",
  "awsRegion": "us-east-1",
  "sourceIPAddress": "203.0.113.5",
  "requestParameters": {"bucketName": "flag-bucket", "key": "flag.txt"},
  "responseElements": null,
  "errorCode": "AccessDenied"
}
```

| `userIdentity.type` | 判定标志 | 常见来源 |
| --- | --- | --- |
| `IAMUser` | 有 `userName`、`arn` 指向 IAM 用户 | 人手上的长期密钥 |
| `AssumedRole` | 有 `sessionContext.sessionIssuer`，`arn` 含 `assumed-role/<Role>/<Session>` | 角色临时凭据、STS 调用 |
| `Root` | `arn` 以 `:root` 结尾 | 失陷的主账号密钥 |
| `AWSService` | 有 `invokedBy` 字段，无 `arn` | 服务代调用（非自然人） |

**为什么这么排**：这张表按「凭据的持久性从长到短」排序——`IAMUser` 是最容易外泄且不会自动过期的长期密钥，`AssumedRole` 有时效但会暴露横向跳转路径，`Root` 只能是人为误用，`AWSService` 通常是无辜背景噪声。相邻两行的差异在于是否可信：`AssumedRole` 与 `AWSService` 的 ARN 长得很像，前者一定有 `sessionContext.sessionIssuer`、且 `sessionName` 往往是攻击者自定义的（例如 `aws-cli-xxxx`），后者一定有 `invokedBy` 且没有会话上下文——做题时先用这两个字段把噪声摘掉，剩下两类才是重点嫌疑人；若题目问「谁」，答案优先取 `userIdentity.arn`；若问「通过什么隔离环境」，答案要取 `sessionContext.sessionIssuer.arn`（被冒用的角色），而不是账号 key。

`errorCode` 缺省表示成功；出现 `AccessDenied`、`InvalidClientTokenId`、`UnauthorizedOperation` 时说明是一次失败尝试，攻击者枚举会留下大量此类事件。`eventSource` 是服务名（`s3.amazonaws.com`、`iam.amazonaws.com`），`requestParameters` 才是具体资源。

### 2. 常见攻击行为

| 行为 | 事件 |
| --- | --- |
| 枚举 | `ListBuckets`、`DescribeInstances` |
| 提权 | `AttachUserPolicy`、`CreatePolicyVersion` |
| 持久化 | `CreateAccessKey`、`CreateUser` |
| 窃取 | `GetSecretValue`、`GetObject` |
| 公开数据 | `PutBucketAcl`、`PutBucketPolicy` |
| 销毁 | `DeleteTrail`、`StopLogging` |

**为什么这么排**：按 MITRE ATT&CK 的战术阶段排列——先是侦察（枚举），再是提权（改权限策略），然后持久化、凭据访问、数据外泄，最后是防御绕过与销毁。相邻行的区别是「留下的是配置还是动作」：提权的 `AttachUserPolicy` 只改 IAM 元数据、不产生数据访问日志，持久化的 `CreateAccessKey` 之后才会有数据面日志，所以时间线上如果看到「某 key 在 `CreateAccessKey` 之后突然开始 `GetObject`」，基本可以锁定这条链路。做题顺序：先搜 `DeleteTrail`/`StopLogging` 判断日志被关的时间点，再按这张表从后往前找，被截断的那一段就是题目主战场。

### 3. S3 访问日志

```text
bucket_owner bucket [time] remote_ip requester request_id operation key "request_uri" status error bytes object_size total_time turn_around "referer" "user-agent" ...
```

关键列：`remote_ip`（请求来源）、`operation`（`REST.GET.OBJECT` 等）、`status`（HTTP 状态码）、`turn_around`（服务端处理耗时）、`total_time`（端到端耗时）。

```bash
awk '$8=="REST.GET.OBJECT" && $9=="flag.txt" {print $4, $10, $13}' s3_access.log
```

`Turn-Around-Time` 是 S3 内部处理时间，`Time-To-First-Byte` 才是客户端感知延迟；异常大的 `total_time` 伴随小 `object_size` 往往是冷启动或桶策略拒绝，不是正常的下载。

### 4. CloudFront / VPC Flow

- CloudFront：`date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status`，再看 `x-edge-result-type`（`Hit`/`Miss`/`Error`/`RefreshHit`）与 `cs-protocol`。
- VPC Flow：`srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`。
- `log-status` 三态：`OK` 表示正常采样、`NODATA` 表示窗口内没有流量（仍有意付费的 ENI 但无包）、`SKIPDATA` 表示采样前就丢了（高负载）。把 `NODATA` 当成「无攻击」是最常见的误判。

### 5. Azure / GCP

| 云 | 身份字段 | 操作字段 | 结果字段 |
| --- | --- | --- | --- |
| AWS | `userIdentity.arn` | `eventName` | `errorCode` |
| Azure | `caller` / `identity.claims` | `operationName` | `resultType` |
| GCP | `protoPayload.authenticationInfo.principalEmail` | `protoPayload.methodName` | `protoPayload.status.code` |

**为什么这么排**：三行顺序对应「做题最常见的云厂商顺序」——AWS 题占多数，Azure 次之，GCP 最少。相邻行的差异在于字段是「一个字符串还是一个嵌套对象」：AWS 身份是扁平字符串，Azure 的 `operationName` 带完整资源路径（`/subscriptions/<id>/resourceGroups/<rg>/providers/<ns>/<type>/<name>/<action>`）需要 `split('/')` 取动作名，GCP 则把身份和方法名都埋在 `protoPayload` 里。做多云混题时先按这张表把三类日志映射到统一三元组（谁、做什么、成败），再排序时间线。

### 6. 时间线与「日志被关」的旁证

云日志统一 UTC（`Z`）。按 `eventTime` 排序，结合 IP 与资源。日志被关闭时，真正的证据不在被关之后的空白，而在关闭动作本身前后的事件：

```bash
jq -r 'select(.eventName|test("StopLogging|DeleteTrail|PutEventSelectors|PutBucketPolicy")) | [.eventTime,.eventName,.userIdentity.arn,.sourceIPAddress] | @tsv' trail.json | sort
```

`StopLogging` 之后仍可能有短暂的延迟事件；`PutBucketPolicy` 拒绝日志投递角色写目标桶，会让目标账号的日志看起来「自然中断」。把这两类事件当作时间线断点的锚，再拿 S3 访问日志或 CloudFront 日志（它们通常落在另一个桶）反推断点之后的访问。

### 7. 查询模板：Athena 与 Logs Insights

Athena 的价值是在 S3 上直接对 TB 级 CloudTrail 做 SQL，前提是建好带分区投影的外部表；不加分区会把整桶扫一遍。

```sql
-- 一次性建表（分区投影，事件结构取 CloudTrail 官方 DDL）
CREATE EXTERNAL TABLE cloudtrail_logs (
  eventversion STRING, eventtime STRING, eventsource STRING, eventname STRING,
  awsregion STRING, sourceipaddress STRING, useragent STRING, errorcode STRING,
  useridentity STRUCT<type:STRING, arn:STRING, sessioncontext:STRUCT<sessionissuer:STRUCT<arn:STRING>>>,
  requestparameters STRING, resources ARRAY<STRUCT<ARN:STRING, type:STRING>>)
ROW FORMAT SERDE 'org.apache.hive.hcatalog.data.JsonSerDe'
LOCATION 's3://trail-bucket/AWSLogs/123456789012/CloudTrail/'
TBLPROPERTIES ('projection.enabled'='true',
  'projection.region.type'='enum','projection.region.values'='us-east-1,us-west-2',
  'projection.date.type'='date','projection.date.range'='2024/01/01,2026/12/31',
  'projection.date.format'='yyyy/MM/dd','storage.location.template'='s3://trail-bucket/AWSLogs/123456789012/CloudTrail/${region}/${date}/');
```

```sql
-- 查某个 IP 的写操作时间线，按分钟打点
SELECT date_trunc('minute', from_iso8601_timestamp(eventtime)) AS t,
       eventname, useridentity.arn, errorcode
FROM cloudtrail_logs
WHERE sourceipaddress = '203.0.113.5'
  AND eventname NOT IN ('DescribeInstances','ListBuckets','GetObject')
ORDER BY t;
```

`resource.type` 与 `resources[].ARN` 在 Athena 里是数组，需要 `CROSS JOIN UNNEST(resources) AS r (res)`，不要把数组直接放进 `WHERE` 等值比较，否则永远返回空。

CloudWatch Logs Insights 更适合 VPC Flow 这类字符串密集的日志，语法是管道式的：

```text
fields @timestamp, srcaddr, dstaddr, dstport, bytes, log-status
| filter log-status != "OK" or dstport in [22, 3389, 5985]
| stats sum(bytes) as out_bytes by srcaddr, dstaddr
| sort out_bytes desc
| limit 20
```

注意 Insights 的 `stats` 只能对数值列求和，`log-status` 是字符串，过滤可以、聚合不行；先把 `NODATA`/`SKIPDATA` 剔掉再看流量排名，否则会被空记录拉偏。

### 8. 「日志被关」的证据链

单纯看到一段空白说明不了什么，云环境里更常见的是**日志投递路径被改**而不是 trail 被删。可核对的五类事件：

```bash
jq -r '.Records[]
  | select(.eventName|test("^(StopLogging|DeleteTrail|UpdateTrail|PutEventSelectors|PutBucketPolicy|PutBucketAcl|DeleteBucketPolicy)$"))
  | [.eventTime, .eventName, .userIdentity.arn, .sourceIPAddress, (.requestParameters|tostring)]
  | @tsv' trail.json | sort
```

- `StopLogging` / `DeleteTrail`：最直接，但会在事件历史里留下记录，攻击者往往先提权再关。
- `UpdateTrail`：把 `S3BucketName` 或 `CloudWatchLogsLogGroupArn` 换成空值或攻击者控制的桶，表面上 trail 还在。
- `PutEventSelectors`：把 `DataResources` 缩小或改成 `ReadWriteType=ReadOnly`，之后的 `GetObject` 不再记录。
- `PutBucketPolicy` / `DeleteBucketPolicy`：改日志桶策略，投递角色写不进去，日志静默中断。
- `PutBucketAcl` 设为 `public-read`：不是关日志，而是把日志（可能含密钥）暴露出去，属于另一类泄露。

五类里前两类是「明关」，后三类是「暗改」；做题时先扫这张清单拿到断点时间，再去 S3/CloudFront 的独立日志里找断点之后的数据面活动，两边对不上就是题目想让你发现的那段「消失的时间」。

## 攻击链与解题流程

### Step 1：确认日志类型与时间范围

**前置条件**：拿到一份或几份日志文件，知道题目是哪个云/哪个服务；如果只有一份 JSON，先确认是不是 CloudTrail 的 `Records` 数组。

**命令**：

```bash
head -c 300 trail.json; echo
jq '.Records | length' trail.json 2>/dev/null || jq 'length' trail.json
jq -r '.Records[0] | keys' trail.json 2>/dev/null | head -20
```

**预期输出**：`Records` 数组长度、首条事件的字段集合。若是 CloudTrail，必然出现 `eventVersion`、`eventTime`、`eventName`、`userIdentity`、`sourceIPAddress`；S3 访问日志首行是空格分隔的 `bucket_owner bucket [time] remote_ip ...`；CloudFront 是制表符分隔且第 1、2 列是 `date time`。

**失败分支**：
- 输出 `parse error` 且首字符是 `{` 但不是数组 → 可能是单对象或 gzip：`zcat trail.json.gz | jq '.Records | length'`。
- `jq '.Records'` 返回 `null` → 是 S3/CloudFront 文本日志，改用 `head -3` 与 `awk '{print NF}'` 判断列数。
- 时间字段不是 `Z` 结尾 → 有本地时区污染，先统一成 UTC 再排序（见易错点）。

### Step 2：摘出身份与来源 IP 的候选集

**前置条件**：Step 1 确认了日志类型；需要回答「谁在操作」「从哪来」。

**命令**：

```bash
jq -r '.Records[] | select(.userIdentity.type!="AWSService") | [.userIdentity.type, (.userIdentity.arn // .userIdentity.userName), .sourceIPAddress] | @tsv' trail.json | sort | uniq -c | sort -rn | head -20
```

**预期输出**：形如 `42 AssumedRole arn:aws:sts::123:assumed-role/Admin/aws-cli-1700000000 203.0.113.5` 的行。成功判据：候选 IP 数量收敛到 1–3 个，且其中一个在攻击时间窗内首次出现。

**失败分支**：
- 输出为空且全部是 `AWSService` → 这是服务内部调用，转去看 `invokedBy` 与 `requestParameters`，攻击者可能在 S3 侧。
- `arn` 全是 `null` → 事件是失败的匿名请求，用 `errorCode` 过滤：`jq -r '.Records[] | select(.errorCode) | [.errorCode,.sourceIPAddress]' | sort | uniq -c`。
- 同一 IP 大量出现但都在时间窗外 → 是 CDN 回源或健康检查，用 `userAgent` 交叉过滤（`aws-internal/3` 之类）。

### Step 3：按攻击阶段重建动作序列

**前置条件**：已锁定 1–3 个可疑身份/IP；需要排出「枚举→提权→窃取→持久化」的顺序。

**命令**：

```bash
jq -r --arg ip "203.0.113.5" '.Records[] | select(.sourceIPAddress==$ip) | [.eventTime,.eventName,(.requestParameters|tostring)] | @tsv' trail.json | sort | head -50
```

**预期输出**：按时间递增的事件行，前几条通常是 `ListBuckets`/`DescribeInstances` 这类只读枚举，中间出现 `AttachUserPolicy` 或 `CreatePolicyVersion`，末尾出现 `GetObject`/`GetSecretValue`。成功判据：能在这条序列里看到「权限变化事件」前后各至少一个动作，形成完整的因果链。

**失败分支**：
- 序列里只有读操作、没有写 → 攻击者用的是既有权限，直接跳到 Step 5 找数据面证据（S3 日志里的 `REST.GET.OBJECT`）。
- 出现 `AssumeRole` 断点、之后 IP 全变 → 存在角色切换，用 `sessionContext.sessionIssuer.arn` 把前后两段串起来，而不是按 IP 硬连。
- 事件时间乱序严重 → 部分日志是延迟投递（CloudTrail 通常 5–15 分钟），按 `eventTime` 排序后仍跳变说明混入了别的账号/区域，先 `group_by(.recipientAccountId)` 拆开。

### Step 4：用 S3/CloudFront 数据面日志补时间线

**前置条件**：Step 3 发现数据访问，但 CloudTrail 只记录了 API 调用、没有记录对象大小与传输量。

**命令**：

```bash
awk '$8 ~ /REST.GET.OBJECT/ && $10=="200" {print $4, $9, $13, $16}' s3_access.log | sort -k1,1 | head -30
awk -F'\t' '$8=="Hit" && $9==200 {print $1" "$2, $4, $5, $6, $7}' cloudfront.log | head -30
```

**预期输出**：`remote_ip key status bytes` 四列；命中 flag 对象的那一行 `key` 就是答案线索，`bytes` 与题目给的下载大小对得上。成功判据：S3 日志里的 `remote_ip` 与 Step 2 的候选 IP 一致、时间在 Step 3 的窗口内。

**失败分支**：
- `awk` 列对不上（`$16` 空） → S3 日志有带引号的 `request-uri` 导致列偏移，改用 `awk -F' ' '{for(i=1;i<=NF;i++) if($i ~ /flag/) print i}'` 先定位列号。
- CloudFront 全部 `Miss` 且状态 200 → 是缓存穿透后的正常回源，要看 `x-edge-result-type` 与 `cs-uri-stem` 组合，而不是只数次数。
- 没有 S3 日志 → 题目可能只给了 CloudTrail，回到 Step 3 用 `GetObject` 的 `requestParameters.key` 代替。

### Step 5：定位 flag 并做一致性校验

**前置条件**：已经有候选对象名/桶名/密钥名，或候选事件序列。

**命令**：

```bash
jq -r '.Records[] | select(.eventName=="GetSecretValue" or .eventName=="GetObject") | [.eventTime,.requestParameters,(.responseElements|tostring)] | @tsv' trail.json | grep -i -E 'flag|secret'
grep -oE '[A-Za-z0-9_]{4,}\{[^}]{4,}\}' s3_access.log cloudfront.log trail.json
```

**预期输出**：含 `flag` 字样的对象名/密钥名，或直接匹配到 `flag{...}` 形态的字符串。成功判据：对象名与题目提示的资源名一致，且至少两条日志（API 面 + 数据面）指向同一时间窗。

**失败分支**：
- grep 不到 flag 形态 → flag 可能被拆分在多条事件里（如分块上传 `UploadPart`），按 `requestParameters.uploadId` 聚合后再看。
- 只匹配到桶名 → 检查 `PutBucketAcl`/`PutBucketPolicy` 事件，flag 可能在公开桶里等你去取（题目要求给出 URL）。
- 时间窗对不上 → 回到 Step 1 重算时区，UTC 与本地时间差 8 小时是这类题最常见的丢分点。

## 常见变体与绕过

- **日志被删**：找 `DeleteTrail`/`StopLogging` 之前的事件。
- **多区域**：CloudTrail 多 region trail，需要合并所有 `awsRegion`。
- **AssumeRole**：看 `userIdentity.sessionContext.sessionIssuer`，角色链可能跨账号。
- **服务角色**：`invokedBy` 指向服务，通常不是人。
- **日志投递桶**：S3 日志本身在另一个桶，主桶被清不影响它。
- **CloudTrail Digest**：`CloudTrail-Digest/` 前缀下的摘要文件可校验日志完整性。
- **组织级 Trail**：`recipientAccountId` 与 `sharedEventID` 区分成员账号。
- **VPC Flow 采样**：`NODATA` 不等于无流量，可能是采样窗口内无包。
- **Athena 分区**：按 `region/year/month/day` 分区投影，否则全表扫描会超时。

## 工具与脚本模板

- `jq` — JSON 切片与统计
- `aws cli` — `aws cloudtrail lookup-events`
- `gzip`/`zcat` — 处理 `.json.gz`
- `awk` — S3/CloudFront 空格/制表符日志
- `Athena` — SQL 查 CloudTrail
- `CloudWatch Logs Insights` — 查 VPC Flow / 应用日志
- `Splunk`/`ELK` — 多源关联
- `prowler`/`ScoutSuite` — 配置面复核
- `pacumen`/`cloudtrail-partitioner` — 日志整理
- `CyberChef` — 时间戳/编码转换

```python
# 只读脚本：汇总 CloudTrail 中每个身份的首末事件与来源 IP
import json
import sys
from collections import defaultdict

path = sys.argv[1] if len(sys.argv) > 1 else 'trail.json'
with open(path, encoding='utf-8') as fh:
    data = json.load(fh)
records = data['Records'] if isinstance(data, dict) and 'Records' in data else data

agg = defaultdict(lambda: {'first': None, 'last': None, 'ips': set(), 'names': defaultdict(int)})
for r in records:
    ident = r.get('userIdentity', {})
    arn = ident.get('arn') or ident.get('userName') or ident.get('type', 'unknown')
    item = agg[arn]
    ts = r.get('eventTime', '')
    if item['first'] is None or ts < item['first']:
        item['first'] = ts
    if item['last'] is None or ts > item['last']:
        item['last'] = ts
    ip = r.get('sourceIPAddress', '?')
    item['ips'].add(ip)
    item['names'][r.get('eventName', '?')] += 1

for arn, item in sorted(agg.items(), key=lambda kv: kv[1]['first'] or ''):
    top = sorted(item['names'].items(), key=lambda kv: -kv[1])[:3]
    print(f"{item['first']} -> {item['last']}  {arn}\n    ips={sorted(item['ips'])}\n    top={top}")
```

这段脚本只读文件、不写盘，用于快速把「谁在什么时间窗做了什么」压成几行，便于手工比对时间线。

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 时区混淆 | 时间线错 | 统一 UTC，`2024-05-01T12:00:00Z` 不带偏移 |
| 压缩日志 | 读不了 | `gunzip`/`zcat` |
| 字段名不同 | jq 为空 | 先 `keys` |
| 多行 JSON | jq 失败 | `jq -c` 逐行 |
| 忽略错误码 | 漏攻击 | 同时看 `errorCode` |
| 只看一个区域 | 漏事件 | 合并多 region |
| 把 NODATA 当无流量 | 误判 | 区分 NODATA/SKIPDATA/OK |
| 角色链断裂 | 追丢攻击者 | 按 `sessionIssuer.arn` 串接 |

## 进阶方向

- GuardDuty 发现项关联。
- 云原生攻击链（IMDS→STS→横向）。
- 日志完整性（CloudTrail Digest、S3 Object Lock）。
- 多云关联分析。

## 参考来源

- [AWS CloudTrail 事件参考](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html) — 访问于 2026-12-14
- [AWS 日志策略](https://aws.amazon.com/blogs/security/logging-strategies-for-security-incident-response/) — 访问于 2026-12-14
- [CloudFront + CloudTrail](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html) — 访问于 2026-12-14
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log) — 访问于 2026-12-14
- [GCP Audit Logs](https://cloud.google.com/logging/docs/audit) — 访问于 2026-12-14
- [S3 访问日志格式](https://docs.aws.amazon.com/AmazonS3/latest/userguide/LogFormat.html) — 访问于 2026-12-14
- [VPC Flow Logs 记录字段](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html) — 访问于 2026-12-14
