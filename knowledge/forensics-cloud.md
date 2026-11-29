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
> **最后更新**: 2026-11-29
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

### 1. CloudTrail 事件结构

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

关键：`userIdentity`（谁）、`eventName`（做什么）、`sourceIPAddress`（从哪）、`requestParameters`（对象）。

### 2. 常见攻击行为

| 行为 | 事件 |
| --- | --- |
| 枚举 | `ListBuckets`、`DescribeInstances` |
| 提权 | `AttachUserPolicy`、`CreatePolicyVersion` |
| 持久化 | `CreateAccessKey`、`CreateUser` |
| 窃取 | `GetSecretValue`、`GetObject` |
| 公开数据 | `PutBucketAcl`、`PutBucketPolicy` |
| 销毁 | `DeleteTrail`、`StopLogging` |

### 3. S3 访问日志

```text
bucket_owner bucket [time] remote_ip requester request_id operation key "request_uri" status error bytes object_size total_time turn_around "referer" "user-agent" ...
```

查询：

```bash
awk '$8=="REST.GET.OBJECT" && $9=="flag.txt" {print $4, $10, $13}' s3_access.log
```

### 4. CloudFront / VPC Flow

- CloudFront：`date time x-edge-location sc-bytes c-ip cs-method cs(Host) cs-uri-stem sc-status`。
- VPC Flow：`srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status`。
- 关注异常目的端口/大流量外传。

### 5. Azure / GCP

- Azure Activity：`operationName`、`caller`、`resourceId`、`properties.statusCode`。
- GCP Audit：`protoPayload.methodName`、`authenticationInfo.principalEmail`、`resourceName`。

### 6. 时间线

云日志统一 UTC（`Z`）。按 `eventTime` 排序，结合 IP 与资源。

## 攻击链与解题流程

### Step 1：识别日志类型

JSON/TSV/空格分隔，字段名。

### Step 2：提取关键事件

```bash
jq -r 'select(.eventName=="GetObject") | [.eventTime,.sourceIPAddress,.requestParameters.bucketName,.requestParameters.key] | @tsv' trail.json
```

### Step 3：找攻击者 IP / 身份

统计 `sourceIPAddress`、`userIdentity.arn`。

### Step 4：重建行为

按时间排序，标出枚举→提权→窃取→持久化。

### Step 5：找 flag

被访问的对象名/桶名、日志中的密钥、下载内容。

## 常见变体与绕过

- **日志被删**：找 `DeleteTrail`/`StopLogging` 之前的事件。
- **多区域**：CloudTrail 多 region trail。
- **AssumeRole**：看 `userIdentity.sessionContext`。
- **服务角色**：`invokedBy` 指向服务。
- **日志投递桶**：S3 日志本身在另一个桶。

## 工具与脚本模板

### jq 过滤

```bash
# 所有写操作
jq -r 'select(.eventName|test("Create|Put|Attach|Delete")) | [.eventTime,.eventName,.userIdentity.arn,.sourceIPAddress] | @tsv' trail.json

# 失败事件
jq -r 'select(.errorCode) | [.eventTime,.eventName,.errorCode,.sourceIPAddress] | @tsv' trail.json
```

### 统计 IP

```bash
jq -r '.sourceIPAddress' trail.json | sort | uniq -c | sort -rn | head
```

### S3 日志

```bash
awk '$8 ~ /REST.GET.OBJECT/ {print $4, $9, $13}' access.log | sort | uniq -c
```

### Athena 查询（示意）

```sql
SELECT eventtime, eventname, useridentity.arn, sourceipaddress
FROM cloudtrail_logs
WHERE eventname = 'GetSecretValue'
ORDER BY eventtime;
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 时区混淆 | 时间线错 | 统一 UTC |
| 压缩日志 | 读不了 | `gunzip`/`zcat` |
| 字段名不同 | jq 为空 | 先 `keys` |
| 多行 JSON | jq 失败 | `jq -c` 逐行 |
| 忽略错误码 | 漏攻击 | 同时看 `errorCode` |
| 只看一个区域 | 漏事件 | 合并多 region |

## 进阶方向

- GuardDuty 发现项关联。
- 云原生攻击链（IMDS→STS→横向）。
- 日志完整性（CloudTrail digest）。
- 多云关联分析。

## 参考来源

- [AWS CloudTrail 事件参考](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference.html) — 访问于 2026-11-29
- [AWS 日志策略](https://aws.amazon.com/blogs/security/logging-strategies-for-security-incident-response/) — 访问于 2026-11-29
- [CloudFront + CloudTrail](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/logging_using_cloudtrail.html) — 访问于 2026-11-29
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/essentials/activity-log) — 访问于 2026-11-29
- [GCP Audit Logs](https://cloud.google.com/logging/docs/audit) — 访问于 2026-11-29
