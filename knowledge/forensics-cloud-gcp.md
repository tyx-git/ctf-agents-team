---
title: "CTF Forensics - GCP Cloud Audit Logs 取证"
categories: ["forensics"]
topics:
  - "Admin Activity / Data Access / System Event / Policy Denied 四类日志"
  - "protoPayload 的 authenticationInfo、requestMetadata、resourceName、status"
  - "Access Transparency 与 VPC Flow Logs 五元组"
  - "Cloud Storage 数据访问日志与 DATA_READ 开启条件"
  - "Logs Explorer 与 LQL 查询范式"
  - "日志路由 sink、保留期与审计被关闭的判据"
signals:
  - "logName 以 cloudaudit.googleapis.com%2Factivity 或 %2Fdata_access 结尾"
  - "protoPayload 的 @type 为 type.googleapis.com/google.cloud.audit.AuditLog"
  - "出现 protoPayload.authenticationInfo.principalEmail 与 requestMetadata.callerIp"
  - "jsonPayload.connection 含 src_ip/dest_ip/src_port/dest_port/protocol 四元组"
  - "logName 以 compute.googleapis.com%2Fvpc_flows 或 %2Faccess_transparency 结尾"
  - "resource.type 为 gcs_bucket 且 methodName 为 storage.objects.get"
  - "审计日志里 timestamp 与 receiveTimestamp 相差数分钟，或 insertId 重复"
load_when: "题目给出 GCP 审计日志导出、Logs Explorer 查询结果、VPC Flow 日志或 Storage 访问记录，需要还原谁在 GCP 上做了什么时加载本文"
---

# CTF Forensics - GCP Cloud Audit Logs 取证

> **适用版本**：Cloud Audit Logs（AuditLog proto，`protoPayload.@type` 为 `google.cloud.audit.AuditLog`）、Logging API v2 LogEntry、VPC Flow Logs（5 秒聚合）、GCS 与 BigQuery 的 Data Access 审计
> **最后更新**：2026-12-13
> **覆盖**：四类审计日志的开启与保留差异、protoPayload 字段判读、LQL 查询、sink 与保留期、VPC Flow 五元组、GCS/BigQuery 数据访问
> **参考**：Google Cloud Audit Logs 文档、Logging 查询语言文档、VPC Flow Logs 文档、Cloud Storage 审计日志文档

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

- `logName` 以 `cloudaudit.googleapis.com%2Factivity` 结尾 → Admin Activity（管理写操作），**永远开启**、不计费，是最可靠的证据底座。
- `logName` 以 `%2Fdata_access` 结尾 → Data Access（读与部分写），**默认关闭**，只有显式开启的服务才有；没有这类日志不等于没人读过数据。
- `logName` 以 `%2Fsystem_event` 结尾 → System Event（GCP 自动运维，如热迁移、自动重启），用来把「平台动作」从「人为动作」里剔除。
- `logName` 以 `%2Fpolicy` 结尾 → Policy Denied（被组织策略拒绝的请求），默认记录，是「尝试但被挡」的直接证据。
- 每条记录的 `protoPayload["@type"]` 是 `type.googleapis.com/google.cloud.audit.AuditLog` → 审计事件；若是 `AccessTransparencyLog` 或其他类型，字段结构完全不同，别按审计字段硬解。
- `protoPayload.status.code` 非 0 → 失败；`7` 是 `PERMISSION_DENIED`，`16` 是 `UNAUTHENTICATED`，`5` 是 `NOT_FOUND`，密集出现即为权限探测。
- `protoPayload.authenticationInfo.principalEmail` 以 `service-` 或 `@gcp-sa-` 结尾 → 服务账号/服务代理，自动化痕迹；人类账号一般是 `user@domain`。
- `protoPayload.authenticationInfo.serviceAccountDelegationInfo` 非空 → 存在账号模拟（impersonation）链，真实调用者是 `principalSubject`，不是 `principalEmail`。
- `jsonPayload.connection` 同时有 `src_ip`/`dest_ip`/`src_port`/`dest_port`/`protocol` → VPC Flow Logs，`logName` 一定含 `compute.googleapis.com%2Fvpc_flows`。
- `logName` 以 `%2Faccess_transparency` 结尾 → Access Transparency，记录 Google 人员访问客户数据，`principalEmail` 是谷歌内部账号。
- `resource.type` 为 `gcs_bucket` 且 `methodName` 是 `storage.objects.get` → 有人读了对象；`storage.objects.list` 是列举桶内对象，常出现在批量搜集前。
- `timestamp` 与 `receiveTimestamp` 相差数分钟 → 客户端延迟上报或时间被改写，做时间线时必须用 `timestamp` 并标注不确定性。

### 决策表（看到 X → 下一步）

| 手上的证据 | 第一个动作 | 为什么 |
| --- | --- | --- |
| 只有 `%2Factivity` 日志 | 先按 `methodName` 聚合，找 `SetIamPolicy`/`Delete` | 管理写操作才是「改变环境」的部分 |
| 有 `%2Fdata_access` 日志 | 直接过滤 `storage.objects.get` 与 `jobservice.jobcompleted` | 数据面读取就是「拿走了什么」 |
| 有 VPC Flow 日志 | 先抽五元组，再按 `bytes_sent` 排序 | 外传看的是出向字节数，不是连接数 |
| 有 `%2Fpolicy` 日志 | 按 `principalEmail` 与 `methodName` 聚合 | 被拒请求暴露攻击者意图与探测范围 |
| 有 sink 配置 | `gcloud logging sinks describe` 看 `exclusions` 与目标 | 排除规则是「日志被过滤」的证据 |
| 时间窗内完全无日志 | 查 `disableDefaultSink` 与 `_Default` 桶保留期 | 审计被关闭或日志已过期，先证明「缺失」再谈内容 |

### 补测清单（按序执行，命中即止）

1. `jq -r '.protoPayload.methodName' *.json | sort | uniq -c | sort -rn | head -30` —— 方法名分布直接给出行为画像。
2. `jq -r 'select(.protoPayload.status.code != 0) | [.timestamp,.protoPayload.authenticationInfo.principalEmail,.protoPayload.methodName,.protoPayload.status.code] | @tsv'` —— 失败请求与探测。
3. `jq -r 'select(.protoPayload.authenticationInfo.serviceAccountDelegationInfo) | .protoPayload.authenticationInfo' *.json` —— 找模拟链。
4. `jq -r 'select(.jsonPayload.connection) | [.jsonPayload.connection.src_ip,.jsonPayload.connection.dest_ip,.jsonPayload.bytes_sent] | @tsv'` —— 出向流量排序。
5. `gcloud logging sinks list --project=<P>` —— 是否还有 sink 在收日志、目标是否已删。
6. `gcloud logging buckets list --location=global --project=<P>` —— `_Default`/`_Required` 的 `retentionDays` 是否被改小。

## 核心知识点

### 四类审计日志的开启状态与保留差异

- **Admin Activity**：记录创建/更新/删除等写操作，永远开启、不额外计费，落在 `_Required` 桶（400 天保留，锁定不可改）。这是任何 GCP 取证的起点。
- **Data Access**：记录读操作与部分写操作（`DATA_READ`/`DATA_WRITE`），默认**关闭**，必须在 IAM & Admin 的 Audit Logs 页面按服务勾选；默认保留 30 天（`_Default` 桶）。
- 例外是 BigQuery：其 Data Access 审计默认开启，`jobservice.jobcompleted` 这类查询记录常常现成就有。
- **System Event**：GCP 自身动作（`compute.instances.migrateOnHostMaintenance`、自动重启），同样在 `_Required`，用于排除平台噪音。
- **Policy Denied**：组织策略（如 `constraints/iam.disableServiceAccountKeyCreation`）拒绝请求时写入，记录的是「尝试」，不改变任何资源。
- 判定某服务是否开了 Data Access，看 `gcloud projects get-iam-policy P --format=json | jq '.auditConfigs'`，里面按 `service` 列 `logTypes`（`ADMIN_READ`/`DATA_READ`/`DATA_WRITE`）。
- Data Access 只在**指定服务**的配置里开启，其他服务照旧不记；这就是「同一个桶有人读过但日志里没有」的根因。
- 四类日志共用 `LogEntry` 外壳，差别在 `logName` 后缀与 `protoPayload` 内容；解析器要按后缀分流而不是按 `resource.type`。
- 保留期是桶级属性，改小立即生效且不可逆（`_Required` 除外），所以「历史日志消失」本身就是一条线索。

### protoPayload 字段全解

| 字段 | 含义 | 取证价值 |
| --- | --- | --- |
| `serviceName` | 被调用的 API 服务，如 `compute.googleapis.com` | 行为归属到产品，决定后续看哪个资源 |
| `methodName` | 具体方法，如 `v1.compute.instances.delete` | 最细的行为标识，聚合的首选维度 |
| `resourceName` | 目标资源全名，如 `projects/p/zones/z/instances/i` | 定位对象；GCS 是 `projects/_/buckets/b/objects/o` |
| `authenticationInfo.principalEmail` | 认证主体 | 人类账号 vs 服务账号，判自动化 |
| `authenticationInfo.principalSubject` | 被模拟的主体 | 与 delegation 链配合，找真实调用者 |
| `authenticationInfo.serviceAccountDelegationInfo` | 模拟链数组 | 提权路径：谁借了谁的身份 |
| `requestMetadata.callerIp` | 调用来源 IP | 与 VPC Flow、登录日志对齐 |
| `requestMetadata.callerSuppliedUserAgent` | 客户端 UA | `gcloud`/`terraform`/`google-api-python-client` 能区分工具链 |
| `authorizationInfo[].granted` | 权限检查结果 | `false` 是权限探测的直接证据 |
| `status.code` / `status.message` | gRPC 状态码与消息 | 0 成功，7 拒绝，16 未认证 |
| `request` / `response` | 请求与响应体 | Admin Activity 通常完整，Data Access 常被裁剪 |
| `resourceLocation.currentLocations` | 资源所在地域 | 判断跨境/跨区访问是否合理 |

```json
{
  "logName": "projects/demo/logs/cloudaudit.googleapis.com%2Factivity",
  "protoPayload": {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    "serviceName": "iam.googleapis.com",
    "methodName": "SetIamPolicy",
    "resourceName": "projects/demo/serviceAccounts/sa@demo.iam.gserviceaccount.com",
    "authenticationInfo": {"principalEmail": "attacker@evil.tld"},
    "requestMetadata": {"callerIp": "203.0.113.9", "callerSuppliedUserAgent": "google-api-python-client"},
    "status": {"code": 0}
  },
  "resource": {"type": "service_account", "labels": {"project_id": "demo"}},
  "timestamp": "2026-12-13T10:00:00.123456Z",
  "receiveTimestamp": "2026-12-13T10:00:02.456789Z",
  "severity": "NOTICE"
}
```

- `request`/`response` 是可裁剪字段：Data Access 为了成本常只留元数据，此时只能靠 `methodName` + `resourceName` 推断访问内容。
- `insertId` 是同一日志条目的去重键，跨导出源合并时必须去重，否则计数翻倍。
- `operation` 字段（含 `id`、`producer`、`first`、`last`）用于长操作：`first` 与 `last` 之间可能跨多条记录，`last: true` 才是结束。
- `severity` 在 Admin Activity 是 `NOTICE`、Data Access 是 `INFO`，用 `severity>=ERROR` 当筛子会漏掉几乎所有审计事件（Policy Denied 另行判断）。
- `trace`/`spanId` 只在有 OpenTelemetry 上下文时出现，跨服务关联时比时间窗可靠。

### Logs Explorer 与 LQL 查询范式

- `logName` 必须写全并做 URL 编码：`logName="projects/<P>/logs/cloudaudit.googleapis.com%2Factivity"`，写成 `/` 会查不到。
- 子串匹配用冒号：`protoPayload.methodName:"SetIamPolicy"`；精确匹配用 `=`；否定用 `NOT` 或前缀 `-`。
- 时间过滤写法 `timestamp>="2026-12-13T00:00:00Z"`，末尾必须有 `Z`（UTC）；带偏移的写法不被 LQL 接受。
- `resource.type` 是资源维度：`gce_instance`、`gcs_bucket`、`gke_cluster`、`bigquery_dataset`、`service_account`。
- `severity` 与 `httpRequest.status` 只在平台日志里有意义，审计日志请用 `protoPayload.status.code`。
- 查阅 Data Access 时同时限定 `logName` 与 `resource.type`，否则同一方法名可能来自多个产品。
- `gcloud logging read` 的过滤器就是一个 LQL 字符串，`--freshness=7d`、`--limit`、`--order=desc`、`--format=json` 是常用组合。
- Logs Explorer 的直方图能一眼看出「某分钟日志量归零」，这是审计被暂停/排除的视觉判据。
- 查询结果默认有时间上限（单次查询受限于保留期与桶范围），跨桶查询要分别写 `logName` 或指定 `bucket`。

```bash
# 一周内所有 IAM 变更，以及被拒绝的请求
gcloud logging read 'logName="projects/PROJECT/logs/cloudaudit.googleapis.com%2Factivity"
  AND protoPayload.methodName=("SetIamPolicy" OR "google.iam.admin.v1.CreateServiceAccountKey")
  AND timestamp>="2026-12-07T00:00:00Z"' --limit=200 --format=json --order=desc | jq -r '.[] | [.timestamp, .protoPayload.authenticationInfo.principalEmail, .protoPayload.methodName, .protoPayload.status.code] | @tsv'
```

### sink 路由、保留期与「审计被关闭」判据

- 日志默认进 `_Default` 桶（30 天）与 `_Required` 桶（400 天，Admin Activity/System Event/Access Transparency），两个 `_Default` sink 由系统维护。
- `sink` 是路由规则：`gcloud logging sinks create NAME DEST --log-filter='...'`，目标支持 Cloud Storage、BigQuery、Pub/Sub、另一个项目日志桶。
- sink 有 `writerIdentity`（形如 `serviceAccount:service-<num>@gcp-sa-logging.iam.gserviceaccount.com`），对目标没有写权限时 sink 静默失败——这会造成「配置看起来正常但日志没落地」。
- `exclusions` 是 sink 级过滤器，命中的日志**不投递**；`gcloud logging sinks describe NAME` 里非空即说明有人在排除日志。
- 桶保留期：`gcloud logging buckets update _Default --location=global --retention-days=30`；`_Required` 桶不可修改、不可删除。
- `gcloud logging settings describe --project=P` 的 `disableDefaultSink` 为 true → `_Default` sink 被关闭，绝大多数日志不再入桶，这是最强关闭判据。
- 组织级策略也可能限制：`gcloud logging sinks list --organization=<ORG>` 能查到组织级的强制路由。
- 被删除的 sink 在 Logging 的 `AuditLogs`（`logging.googleapis.com` 的 Admin Activity）里留下 `google.logging.v2.ConfigServiceV2.DeleteSink` 记录，可以反查「谁关的」。
- 判断「审计被关」的证据链：`auditConfigs` 被删 + sink 被删/排除 + `disableDefaultSink` + 桶保留期缩短，四者任意两条同时出现即可下结论。

```bash
# 三条最常用的配置侧核查
gcloud logging sinks list --project=P --format="table(name,destination,filter,disabled)"
gcloud logging buckets list --location=global --project=P --format="table(name,retentionDays,lifecycleState)"
gcloud logging settings describe --project=P --format=json | jq '{kmsKeyName,storageLocation,disableDefaultSink}'
```

### VPC Flow Logs 的五元组与判读

- 流日志写在 `logName="projects/<P>/logs/compute.googleapis.com%2Fvpc_flows"`，`resource.type` 是 `gce_subnetwork`。
- 五元组在 `jsonPayload.connection`：`src_ip`、`dest_ip`、`src_port`、`dest_port`、`protocol`（`6`=TCP、`17`=UDP、`1`=ICMP）。
- 字节与包计数：`jsonPayload.bytes_sent`、`bytes_received`、`packets_sent`、`packets_received`，外传判定看出向 `bytes_sent`。
- 时间窗：`jsonPayload.start_time`、`jsonPayload.end_time`，聚合间隔默认 5 秒（`INTERVAL_5_SEC`）。
- 端点身份：`jsonPayload.src_instance`/`dest_instance` 含 `project_id`、`vm_name`、`region`、`zone`；`src_vpc`/`dest_vpc` 含 `subnetwork_name`。
- `jsonPayload.reporter` 为 `SRC` 或 `DEST`，同一条连接可能被两端各记一次，统计时要按报告方去重。
- 采样率（`--logging-flow-sampling`）默认 0.5，即只记录部分流量；字节数要按采样率与聚合间隔折算，不能当精确计费数据。
- 流日志只记录「发生了什么连接」，不含 URL、DNS、TLS SNI；判断访问了哪个对象还得回到应用层日志。
- `internet_routed`/`rtt_msec` 等扩展字段只在 `--logging-metadata=INCLUDE_ALL_METADATA` 时出现，字段缺失说明元数据被裁剪。
- 流日志保留 30 天，且只有子网开启 `--enable-flow-logs` 才有；子网未开时整段时间「无日志」是配置问题而非无人访问。

```text
logName:"compute.googleapis.com%2Fvpc_flows"
jsonPayload.connection.src_ip="10.128.0.5"
jsonPayload.bytes_sent>10000000
```

### GCS 数据访问、BigQuery 与 Access Transparency

- GCS 的 Data Access 审计必须开启 `DATA_READ`（`storage.objects.get`/`list`）与 `DATA_WRITE`（`create`/`delete`/`update`）。
- GCS 审计的 `resourceName` 形如 `projects/_/buckets/<bucket>/objects/<object>`，注意项目段是字面量 `_`，别拿去 join 项目。
- `methodName` 与动作对应：`storage.objects.get` 读对象、`storage.objects.list` 列举、`storage.objects.create` 上传、`storage.objects.delete` 删除、`storage.setIamPermissions` 改桶 ACL。
- `resource.type` 为 `gcs_bucket`，`resource.labels.bucket_name` 是桶名；按桶聚合比按方法聚合更快定位目标。
- 桶上还有旧式「使用日志」（usage logs）写到目标桶的 `$logs` 前缀，字段与审计日志不同，看到 `$logs/` 路径要换解析口径。
- BigQuery 的查询记录在 `serviceName="bigquery.googleapis.com"` 且 `methodName="jobservice.jobcompleted"`，`metadata` 里有 job 配置（含 SQL 与目标表）。
- BigQuery 的 `google.cloud.bigquery.v2.JobService.InsertJob` 是提交作业的入口，两者时间差就是排队时长。
- Access Transparency 记录谷歌人员对客户数据的访问，位于 `_Required` 桶（400 天），`logName` 后缀 `%2Faccess_transparency`。
- AT 的 `principalEmail` 是谷歌内部身份，`resourceName` 指向被访问的客户资源；`metadata` 里记录访问理由与工单，字段随服务不同，别硬编码字段名。
- AT 只在组织层级启用后才产生；没有 AT 日志且组织确实启用过，说明日志路由被掐断。

## 攻击链与解题流程

### Step 1 定性日志来源与类别

**目的**：确认每条记录属于四类审计中的哪一类，并判断哪些类别缺失（缺失本身就是结论）。

**命令**：`jq -r '.logName' *.json | sed 's#.*/logs/##' | sort | uniq -c`；`gcloud logging buckets list --location=global --project=P`

**失败分支**：`logName` 字段被导出工具改写（如只留后缀 `activity`）时，改按 `protoPayload["@type"]` 与 `resource.type` 反推；仍无法分类就用 `protoPayload.methodName` 的动词形态（`Delete`/`Get`/`List`）粗分。

### Step 2 重建管理面时间线

**目的**：把 Admin Activity 按主体与方法聚合成「谁在什么时候改了什么」，确定攻击的起点与关键动作。

**命令**：`jq -r 'select(.logName|test("activity")) | [.timestamp, .protoPayload.authenticationInfo.principalEmail, .protoPayload.methodName, .protoPayload.resourceName, .protoPayload.status.code] | @tsv' *.json | sort`

**失败分支**：`resourceName` 为空（部分全局方法不带资源）时，用 `protoPayload.requestMetadata.callerIp` 与 `serviceName` 组合定位；时间线断裂处查 `operation` 字段确认是否为长操作。

### Step 3 定位权限提升与身份借用

**目的**：找出 `SetIamPolicy`、`CreateServiceAccountKey`、`serviceAccountDelegationInfo` 三类痕迹，还原提权链。

**命令**：`jq -r 'select(.protoPayload.authenticationInfo.serviceAccountDelegationInfo) | [.timestamp, .protoPayload.authenticationInfo.principalEmail, (.protoPayload.authenticationInfo.serviceAccountDelegationInfo|tostring), .protoPayload.methodName] | @tsv'`

**失败分支**：没有 delegation 记录时，退一步看 `SetIamPolicy` 的 `request` 里 `policy.bindings` 的 `members` 增量，对比前一版本找出被加入的主体；`request` 被裁剪时用 `authorizationInfo[].permission` 推断。

### Step 4 用数据面日志确认「拿走了什么」

**目的**：把管理面的「谁有权限」变成数据面的「谁读了哪个对象」，需要 DATA_READ 或流日志支撑。

**命令**：`jq -r 'select(.protoPayload.methodName=="storage.objects.get") | [.timestamp, .protoPayload.authenticationInfo.principalEmail, .protoPayload.resourceName, .protoPayload.requestMetadata.callerIp] | @tsv'`

**失败分支**：Data Access 未开启（日志里完全没有 `%2Fdata_access`）时，改用 VPC Flow 的出向字节与目标 IP 做旁证；再不行查桶的 `$logs` 旧式使用日志或对象自身的 `timeCreated`/`generation` 变化。

### Step 5 补齐被删除/被排除的证据

**目的**：证明日志缺口是人为造成，并从配置变更日志里找到「谁关的审计」。

**命令**：`gcloud logging read 'logName="projects/P/logs/cloudaudit.googleapis.com%2Factivity" AND protoPayload.methodName:"DeleteSink"' --limit=50 --format=json`

**失败分支**：连配置变更日志也被排除时，改从组织级 sink 与 `disableDefaultSink` 的变更时间点反推；若 Cloud Audit 的 Admin Activity 本身被关（极少见，需组织级操作），只能依赖 BigQuery 导出副本或 Cloud Asset Inventory 的历史快照。

## 常见变体与绕过

- **只开了 Admin Activity**：整份日志没有 `%2Fdata_access`，判据是 `grep -c data_access` 为 0；此时读操作只能靠 VPC Flow 与对象元数据旁证，不能下「没读过」的结论。
- **Data Access 只对部分服务开启**：GCS 有记录而 BigQuery 没有，判据是同一时间窗内 `serviceName` 分布极不均匀；要按服务逐个确认 `auditConfigs`。
- **sink 的 exclusions 过滤掉敏感方法**：`gcloud logging sinks describe` 里 `exclusions[].filter` 命中 `protoPayload.methodName="SetIamPolicy"`；判据是配置侧有排除而日志侧该类方法为空。
- **sink 写目标权限丢失**：`writerIdentity` 对目标桶无 `objectCreator`，日志静默不落地；判据是 sink 存在、时间窗内目标存储无新对象、Logging 无报错。
- **日志被路由到另一个项目**：本项目的 `_Default` 桶为空但组织级 sink 指向 `logging.googleapis.com/projects/other/logs/...`；判据是 `sinks list` 的 `destination` 不是本项目的桶。
- **`disableDefaultSink` 被打开**：`_Default` 桶不再接收日志，只剩 `_Required` 那部分（Admin Activity/System Event/AT）；判据是 `logging settings describe` 该字段为 true 且 `_Default` 桶写入停止。
- **保留期被临时缩短后恢复**：`_Default` 的 `retentionDays` 从 30 改成 1 再改回，历史已被清；判据是桶的 `updateTime` 与日志断层时间吻合。
- **timestamp 被客户端伪造**：`receiveTimestamp - timestamp` 为负或极大；判据是同一 `insertId` 前缀的记录时间分布异常，应以 `receiveTimestamp` 为可信时间。
- **审计日志被重新导入**：`insertId` 重复但 `receiveTimestamp` 不同，说明有人把旧日志灌回桶里伪造时间线；判据是 `insertId` 冲突率异常。
- **AT 日志缺失**：组织确实启用 Access Transparency 但 `_Required` 里没有 `%2Faccess_transparency`，判据是组织级 sink 的过滤条件把它排除在外。

## 工具与脚本模板

- `gcloud logging read '<LQL>' --limit --format=json --freshness=7d --order=desc`：最常用的取数命令，过滤器就是 LQL。
- `gcloud logging sinks list/describe/create/update`：核查路由、排除规则与目标，`describe` 才能看到 `exclusions`。
- `gcloud logging buckets list/update --location=global`：查/改保留期，`_Required` 不可改。
- `gcloud logging settings describe`：看 `disableDefaultSink`、`kmsKeyName`、`storageLocation`。
- `gcloud logging metrics create`：把「删除 sink」「创建 SA key」做成计数器指标，便于看时间序列上的突变。
- `gcloud projects get-iam-policy P --format=json | jq .auditConfigs`：确认哪些服务开了 DATA_READ/DATA_WRITE。
- `gcloud alpha logging tail '<filter>'`：实时跟踪，适合复现攻击动作时观察字段。
- Logs Explorer（Console）：直方图 + 字段面板，快速判断某分钟是否有日志断层。
- Log Analytics（BigQuery 关联的 `_AllLogs` 视图）：用 SQL 做大表 join，比 LQL 更适合复杂关联。
- `bq query --use_legacy_sql=false '<SQL>'`：直接查已导出的日志数据集，支持窗口函数。
- `jq` 的 `select`/`test`/`@tsv`：本地 JSON 导出的主力加工工具。
- `plaso`/`log2timeline`：把审计、流日志、文件系统时间合成超级时间线（需先转成 plaso 可读格式）。

```python
# 审计日志 JSON → 主体/方法聚合 + 失败与模拟链统计（依赖：标准库）
import json, sys, collections
by_actor, bad, deleg = collections.Counter(), [], 0
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        e = json.loads(line.strip().rstrip(","))
    except ValueError:
        continue
    p = e.get("protoPayload") or {}
    auth = p.get("authenticationInfo") or {}
    who, m = auth.get("principalEmail", "?"), p.get("methodName", "?")
    by_actor[(who, m)] += 1
    if (p.get("status") or {}).get("code"):
        bad.append((e.get("timestamp"), who, m, p["status"]["code"]))
    deleg += bool(auth.get("serviceAccountDelegationInfo"))
for (who, m), n in by_actor.most_common(20):
    print(f"{n:6d} {who:44s} {m}")
print("failed:", len(bad), "delegated:", deleg, *bad[:10], sep="\n")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `logName` 精确匹配查不到任何结果 | `/` 未写成 `%2F`，或只写了后缀 | 用 `logName:"cloudaudit.googleapis.com%2Factivity"` 子串匹配先验证 |
| 完全没有 Data Access 记录 | 该服务默认不开启 DATA_READ/DATA_WRITE | 查 `auditConfigs` 确认；结论只能写「未启用审计」，不能写「未访问」 |
| 时间过滤把整天日志筛没了 | 用了本地时间字符串且缺 `Z`，或时区偏移写错方向 | 全程 UTC，`timestamp>="2026-12-13T00:00:00Z"`，展示层再转 +08:00 |
| `principalEmail` 与预期攻击者对不上 | 存在 impersonation，真实调用者在 `principalSubject` | 一并读 `serviceAccountDelegationInfo`，按链还原 |
| 同一条连接在流日志里出现两次 | SRC/DEST 两端各上报一次 | 按 `reporter` 去重，或只取 `reporter=="SRC"` 一侧 |
| 流日志字节数与实际下载量差很多 | 默认采样率 0.5 且聚合间隔 5 秒 | 按采样率折算并在结论里标注误差，别当精确值 |
| GCS 的 `resourceName` join 不上项目 | 桶段是字面量 `projects/_/buckets/...` | 用 `resource.labels.bucket_name` 取桶名，别解析 `resourceName` 的项目段 |
| 审计日志时间线出现未来时间 | 客户端时钟被改或日志被重放 | 以 `receiveTimestamp` 为准，`timestamp` 只作参考 |

- 验证：`logName` 分类结果覆盖四类（或明确说明缺失哪几类），且每类都有 `auditConfigs` 或桶配置侧的解释，才算定性完成。
- 验证：同一 `insertId` 只出现一次；重复即说明导出源被合并过，必须去重后再统计。
- 验证：`protoPayload.methodName` 与 `resource.type` 属于同一产品（如 `storage.objects.get` 配 `gcs_bucket`），才算行为归属正确。
- 验证：流日志五元组能还原出一条完整的 TCP 会话（源/目的端口与协议齐全），才算连接级结论成立。
- 验证：说「审计被关闭」必须同时给出 `disableDefaultSink` 或 sink 删除/排除的配置证据，只有日志缺失不算。

## 进阶方向

- 用 `_AllLogs` 视图 + BigQuery 窗口函数验证「同一 principal 在 5 分钟内跨区域调用」的异常检测，量化误报率。
- 研究 `operation` 字段的长操作语义：`first`/`last` 跨记录时如何合并成单条事件，避免时间线被拆成两段。
- 验证 Data Access 在 GCS 与 BigQuery 上的字段差异，写一个统一 schema 的归一化器，避免按产品写三套脚本。
- 复现 sink `writerIdentity` 权限缺失导致静默丢日志的最小实验，确认 Logging 是否真的不报错。
- 对 Access Transparency 的 `metadata` 做字段测绘（不同服务字段不同），建立「谷歌人员访问」的可检索索引。
- 研究组织级策略 `constraints/` 与 Policy Denied 日志的对应关系，判断「被拒」是策略生效还是 IAM 不足。

## 参考来源

- Google Cloud 文档：Cloud Audit Logs overview（四类日志、默认开启状态与保留），https://cloud.google.com/logging/docs/audit （访问于 2026-12-13）
- Google Cloud 文档：Enable Data Access audit logs（按服务配置 DATA_READ/DATA_WRITE），https://cloud.google.com/logging/docs/audit/configure-data-access （访问于 2026-12-13）
- Google Cloud 文档：LogEntry（Logging API v2 的字段定义），https://cloud.google.com/logging/docs/reference/v2/rest/v2/LogEntry （访问于 2026-12-13）
- Google Cloud 文档：VPC Flow Logs（字段、采样率、聚合间隔），https://cloud.google.com/vpc/docs/flow-logs （访问于 2026-12-13）
- Google Cloud 文档：Logging query language（LQL 语法与比较运算符），https://cloud.google.com/logging/docs/view/building-queries （访问于 2026-12-13）
- Google Cloud 文档：Route logs to supported destinations（sink 与 writerIdentity），https://cloud.google.com/logging/docs/export （访问于 2026-12-13）
- Google Cloud 文档：Log buckets and retention（`_Required`/`_Default` 与保留期），https://cloud.google.com/logging/docs/storage （访问于 2026-12-13）
- Google Cloud 文档：Cloud Storage audit logging（`storage.objects.*` 与 DATA_READ），https://cloud.google.com/storage/docs/audit-logging （访问于 2026-12-13）
