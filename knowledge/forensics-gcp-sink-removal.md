---
title: "CTF Forensics - GCP audit sink 删除与排除项"
categories: ["forensics"]
topics:
  - "Log Router sink 删除、disabled 与 destination 改写"
  - "exclusionFilters 与 _Default 的 30 天窗口"
  - "组织级聚合 sink 与项目级视图错位"
  - "日志桶保留期、locked 与 CMEK 断链"
  - "Admin Activity 不可关闭性与 BigQuery 对账"
signals:
  - "`cloudaudit.googleapis.com%2Factivity` 出现 `google.logging.v2.ConfigServiceV2.DeleteSink`"
  - "`gcloud logging sinks describe` 返回 `disabled: true` 且 `updateTime` 与缺口对齐"
  - "`exclusionFilters` 含 `resource.type=\"gce_instance\"` 或 `severity<ERROR`"
  - "BigQuery 明细表最后一个 `_PARTITIONTIME` 停在 T，`INFORMATION_SCHEMA.PARTITIONS` 无新分区"
  - "用户日志桶 `retentionDays` 从 3650 变为 1，`locked` 仍为 false"
  - "`_Required` 桶仍有 Admin Activity，但 Data Access 记录在 T 后归零"
  - "组织级 sink 列表为空，子项目 `_Default` 仍有近 30 天日志"
  - "`DestroyCryptoKeyVersion` 与日志桶 CMEK 的 key 资源名出现在同一分钟"
load_when: "怀疑 GCP 日志路由被删、被排除或被缩短保留期，需要判断缺口范围与补证路径时加载本文"
---

# CTF Forensics - GCP audit sink 删除与排除项
> **适用版本**：Cloud Logging Log Router（sink / bucket / exclusion）与 Cloud Audit Logs 四类审计日志；gcloud、Logging API v2、Terraform 均落在同一控制面。
> **最后更新**：2026-12-14
> **覆盖**：删 sink、把 sink 置为 disabled、加排除项、缩短桶保留期、销毁 CMEK、删桶与删 BigQuery 数据集，以及这些动作在 Admin Activity 与目标端留下的对账点。
> **参考**：文末 8 条 Google Cloud 官方文档；具体配额与保留天数以项目实际配置为准。
> **边界**：与 `knowledge/forensics-cloud-gcp.md` 分工——那边写 GCP 通用取证面与审计日志字段，本文只写「制造缺口」的原语与反推；跨云对比见 `knowledge/forensics-cloud.md`，Azure 侧见 `knowledge/forensics-azure-diagnostic-off.md`。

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

GCP 的日志缺口有两种完全不同的形状：**路由断**（日志仍产生、仍进 `_Default`，只是不再进目标出口）和**存储断**（桶、数据集、密钥没了）。前者在 30 天内可补，后者可能永久丢。先分清是哪一种，再决定查哪里。

| 观察点 | 说明 |
| --- | --- |
| Admin Activity 里出现 `ConfigServiceV2.DeleteSink`，`resourceName` 指向 `projects/*/sinks/*` | 路由被删；注意组织级 sink 的 `resourceName` 是 `organizations/*/sinks/*` |
| sink 仍在但 `disabled: true` | 软关闭，比删除隐蔽；`UpdateSink` 同样写 Admin Activity |
| `exclusionFilters` 非空且指向主机/严重级别 | 定向过滤，sink 看起来完全正常 |
| BigQuery 表无新分区，但项目仍有 `WriteLogEntries` 配额消耗 | 日志在写，只是没路由到该数据集 |
| 组织级 sink 空、项目 `_Default` 有近 30 天日志 | 组织视角被摘，项目视角还在，典型的「上层失明」 |
| `_Required` 桶里 Admin Activity 完整，`data_access` 为空 | Data Access 审计配置被关，不是日志被删 |
| 用户桶 `retentionDays` 变成 1，`locked` 仍 false | 保留期压缩，历史会在 24–48 小时内过期 |
| 日志桶 CMEK 的 key 版本进入待销毁状态 | 桶和对象都还在，但解不开，等价于删除 |
| 目标数据集 ACL 里残留 `p<number>-*@gcp-sa-logging.iam.gserviceaccount.com` | sink 的 writer identity 成孤儿，证明这里曾有 sink |
| 出现 `DeleteBucket` 且桶内对象早已过期 | 先缩保留期再删桶，顺序本身就是证据 |

还有一个高频误判：把「应用不写日志」当成「sink 被删」。Logging API 的 `WriteLogEntries` 是独立配额，即使所有 sink 都没了，`_Default` 仍会收日志。所以判断路由是否被拆，必须去 `_Default` 或 `_Required` 里找同一时间段的条目，而不是看目标端有没有数据。

## 核心知识点

### 路由对象模型：sink、bucket、destination 三层解耦

一条日志条目进入 Logging 后，先落 `_Default` 和 `_Required`（由 Google 管理），再由 Log Router 按 sink 的 `filter` 复制到 `destination`。三层是解耦的：

- **sink**：项目/文件夹/组织级资源，字段有 `name`、`filter`、`exclusionFilters[]`、`destination`、`disabled`、`writerIdentity`、`includeChildren`。
- **bucket**：日志存储单元。`_Default` 固定 30 天、`_Required` 固定 400 天且不可改；用户桶保留期 1–3650 天，可设 `locked`。
- **destination**：可以是日志桶（`logging.googleapis.com/projects/P/locations/global/buckets/B`）、BigQuery 数据集（`bigquery.googleapis.com/projects/P/datasets/D`）或 Pub/Sub 主题。

删除 sink 只影响「复制」这一步：目标端已有的数据不动，`_Default` 里的副本也不动。这就是为什么删 sink 之后 30 天内仍能用 `gcloud logging read` 把大部分日志读回来——攻击者若只删 sink 就收手，缺口其实只有目标端的视角，不是日志本身。

`writerIdentity` 是 sink 写入目标时使用的服务账号，格式随作用域变化（项目级形如 `p<project-number>-<hash>@gcp-sa-logging.iam.gserviceaccount.com`）。sink 删除后，目标端 IAM 里的这条绑定通常不会自动清理，成为「这里曾经有 sink」的硬证据。

### 删除 sink 被谁审计：Admin Activity 的不可关闭性

Cloud Audit Logs 分四类，默认状态不同：

| 类型 | 默认 | 存放位置 | 能否关闭 |
| --- | --- | --- | --- |
| Admin Activity | 始终开启 | `_Required`（400 天） | 不能 |
| System Event | 始终开启 | `_Required` | 不能 |
| Data Access | 默认关闭（BigQuery 例外） | `_Default` 或用户桶 | 能，改 `auditConfigs` |
| Policy Denied | 始终开启 | `_Default` | 不能 |

因此 `DeleteSink`、`UpdateSink`、`DeleteBucket` 这些 Logging API 的控制面调用一定会在 Admin Activity 里留下一条 `protoPayload`：

```json
{
  "protoPayload": {
    "serviceName": "logging.googleapis.com",
    "methodName": "google.logging.v2.ConfigServiceV2.DeleteSink",
    "resourceName": "projects/123456789/sinks/export-to-bq",
    "authenticationInfo": { "principalEmail": "attacker@example.com" },
    "requestMetadata": {
      "callerIp": "203.0.113.10",
      "callerSuppliedUserAgent": "google-cloud-sdk gcloud/5xx"
    },
    "authorizationInfo": [{ "granted": true, "permission": "logging.sinks.delete" }]
  }
}
```

注意 `_Required` 的不可变性：它不能被删、不能被改保留期、不能被排除项过滤。所以「删 sink」这件事对取证方是**保底可见**的，前提是还能读到该项目的 `_Required`。一旦项目本身被删，或 `_Required` 所在的项目被删，这条保底也没了，只剩组织级聚合 sink 的副本。

### 保留期分层：30 天 _Default、400 天 _Required、3650 天自定义桶

三个数字决定了补证窗口：

- `_Default`：30 天，自动接收项目内所有未被排除的日志，每个项目都有，不能删。加 `exclusionFilters` 是唯一能让它「少收」的办法。
- `_Required`：400 天，存 Admin Activity、System Event、Access Transparency，不能删改。
- 用户桶：1–3650 天。`retentionDays` 可被 `UpdateBucket` 改小；一旦 `locked`，只能增不能减，也不能删桶。

缺口窗口的算法：若目标是用户桶且被缩到 1 天，历史在 2 天内消失；若只删 sink，`_Default` 的 30 天是硬下限；若连 `_Default` 的排除项都加了，则从加排除项那刻起，被排除的条目在 30 天后彻底消失。**30 天是大多数「删 sink」场景的真实上限**，不要按 400 天做计划。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `_Required` 固定 400 天、不可删改 | Admin Activity 保底可见 | 未变；项目删除时随之消失，需组织级副本 |
| `_Default` 固定 30 天、可加排除项 | 删 sink 后的主要补救窗口 | 未变；排除项是否作用于 `_Default` 以实际 API 为准 |
| 用户桶 1–3650 天、`locked` 后只增不减 | 缩保留期是最常见的清历史手法 | 仍有效；`UpdateBucket` 在 Admin Activity 留痕 |
| Data Access 默认关闭（BigQuery 例外） | 读操作审计可能从来就不存在 | 未变；关 `auditConfigs` 本身是 `SetIamPolicy` |
| Logging API 的 Admin Activity（`DeleteSink`/`UpdateSink`/`DeleteBucket`） | 删动作必有记录 | 未变；是反推的第一入口 |
| 组织级 sink 与项目级 sink 相互独立 | 删项目 sink 不影响组织聚合 | 未变；`includeChildren` 决定是否覆盖子项目 |
| 桶级 CMEK | 销毁 key 版本使日志不可读 | 仍支持；KMS 侧有独立审计（未验证所有区域行为） |

这张表反过来读也成立：看到「只有 `_Default` 有日志」说明用户 sink 早就没了；看到「`_Required` 有、`_Default` 没有」说明 `_Default` 被加了排除项，而排除项本身会出现在 sink 描述里——除非连 `_Default` 的配置视图都被限制。

### 更硬的断链：CMEK 销毁、桶删除与 BigQuery 数据集删除

删 sink 是软缺口，下面三种是硬缺口，恢复成本依次升高：

1. **销毁 CMEK key 版本**：日志桶若绑定 CMEK，`DestroyCryptoKeyVersion` 会让桶内对象在保留期内不可读。KMS 的待销毁窗口约 24 小时，窗口内可 `RestoreCryptoKeyVersion`；过了窗口就不可逆。审计落在 KMS key 所在项目的 Admin Activity，**不一定是日志项目**，这是跨项目取证的要点。
2. **删除用户桶**：`DeleteBucket` 只对用户桶有效，`_Default`/`_Required` 删不掉。桶删除后短期可 undelete（具体窗口与命令以文档为准，未验证天数），过期则数据真没了。
3. **删除 BigQuery 数据集**：`DeleteDataset` 带 `deleteContents=true` 会连表一起删；数据集级的时间旅行与 undelete 窗口有限，且需要原项目还在。

这三种手法的共同点是：**删动作本身都在 Admin Activity 里**，但目标端已经无法恢复。取证策略要从事后恢复转为「证明曾经存在 + 证明缺口范围」，证据只能来自组织级副本、Pub/Sub 下游或外部 SIEM。

### 矛盾点：组织视角与项目视角的错位对账

组织级聚合 sink 用 `includeChildren: true` 收集子项目日志。它与项目自身的 `_Default` 是两条独立路径，于是出现三种可对账的错位：

- **组织空、项目有**：组织 sink 被删或被加排除项，项目 `_Default` 仍收。此时 30 天内可读，但「组织层看不到」本身就是事件。
- **组织有、项目空**：项目 `_Default` 被排除项过滤，但组织 sink 的 filter 更宽，仍收到。说明攻击者只改了项目级配置，漏了组织级。
- **两边都空、目标端有历史**：路由在更早就断了，或目标端是唯一出口，需要按目标端最后一条记录切缺口。

对账时用同一 `insertId` 或 `trace` 去两边找同一条日志：在组织副本里能查到、在项目 `_Default` 查不到，就证明项目侧被过滤，缺口起点是排除项生效时间。

## 攻击链与解题流程

### Step 1 枚举三层配置

**目的**：先确定项目、文件夹、组织各自有哪些 sink、桶和审计配置，建立基线。

**命令**：

```bash
P=<project-id>
gcloud logging sinks list --project "$P" --format=json > sinks_before.json
gcloud logging buckets list --project "$P" --location=global --format=json > buckets_before.json
gcloud projects get-iam-policy "$P" --format=json | jq '.auditConfigs' > auditcfg_before.json
# 组织级（需要相应权限）
gcloud logging sinks list --organization=<org-id> --format=json > sinks_org.json
```

**失败分支**：`PERMISSION_DENIED` 常见于只有项目级 `logging.viewer` 却去列组织 sink，需 `logging.sinks.list` 于组织作用域；组织 ID 不是项目号，`gcloud organizations list` 才能拿到；`buckets list` 不带 `--location` 时会漏掉区域桶。

### Step 2 从 Admin Activity 切出删改动作

**目的**：拿到 `DeleteSink`/`UpdateSink`/`DeleteBucket` 的时间、主体与资源名。

**命令**：

```bash
gcloud logging read \
  'logName="projects/'"$P"'/logs/cloudaudit.googleapis.com%2Factivity"
   AND protoPayload.serviceName="logging.googleapis.com"' \
  --freshness=30d --format=json | jq -r '.[] | [
    .timestamp,
    .protoPayload.methodName,
    .protoPayload.resourceName,
    .protoPayload.authenticationInfo.principalEmail,
    .protoPayload.requestMetadata.callerIp
  ] | @tsv'
```

**失败分支**：`--freshness` 超过 30 天时 `_Default` 已过期，只能读 `_Required`（`--bucket=_Required` 或对应 log view）；若项目已删，查询直接 404，改查组织级 sink 的 BigQuery 表；`jq` 遇到 `protoPayload` 为空的条目会输出 null，需要先 `select(.protoPayload != null)`。

### Step 3 对账目标端与 `_Default`

**目的**：判断日志还在不在、缺口是路由断还是存储断。

**命令**：

```bash
# 目标端最后一个分区
bq query --use_legacy_sql=false --project_id="$P" \
  'SELECT MAX(_PARTITIONTIME) AS last_part FROM `'"$P"'.audit_logs.cloudaudit_googleapis_com_activity`'

# _Default 里同时间段是否还有条目
gcloud logging read 'logName="projects/'"$P"'/logs/cloudaudit.googleapis.com%2Factivity"' \
  --freshness=7d --limit=5 --format=json | jq -r '.[].timestamp'
```

**失败分支**：数据集或表不存在时 `bq` 报 `Not found: Table`，这本身就是「从未配置过该出口」的证据；`_Default` 读不到但目标端有，说明是保留期差异而非删除；BigQuery 分区列在未分区表上不存在，需要先 `bq show` 看 schema。

### Step 4 追溯主体与委派链

**目的**：区分人、服务账号、以及「服务账号被谁冒充」。

**命令**：

```bash
gcloud logging read \
  'logName="projects/'"$P"'/logs/cloudaudit.googleapis.com%2Factivity"
   AND protoPayload.methodName:"DeleteSink"' \
  --freshness=30d --format=json | jq '.[0].protoPayload.authenticationInfo'
# 服务账号的密钥与绑定
gcloud iam service-accounts keys list --iam-account=<sa-email> --format=json
```

**失败分支**：`serviceAccountDelegationInfo` 为空不代表没有委派，部分调用只记 `principalEmail`；旧密钥已被删时 `keys list` 看不到，需要查 `google.iam.admin.v1.DeleteServiceAccountKey` 的 Admin Activity；跨项目冒充要在源项目的日志里找 `GenerateAccessToken`。

### Step 5 评估可恢复性并出报告

**目的**：给出「还能补多少天、从哪里补、哪些永久丢失」的结论。

**命令**：

```bash
cat > gap.md <<'EOF'
| 项 | 值 |
| --- | --- |
| 缺口类型 | 路由断 / 存储断 / 密钥断 |
| 起点 | DeleteSink/UpdateSink/排除项生效时间 |
| 可补窗口 | _Default 30 天 / _Required 400 天 / 组织副本 |
| 已确认丢失 | 目标桶 retention 之外、已删数据集、已销毁 CMEK |
| 主体 | principalEmail + callerIp + delegation |
EOF
```

**失败分支**：不要用「目标端最后一条日志」直接当缺口起点（正常业务波动也会造成空档）；`_Required` 只能证明 Admin Activity 在，不能证明业务日志在；报告里区分「已确认」与「推断」，后者标注依据。

## 常见变体与绕过

1. **只删 sink**：最常见的半吊子手法。目标端断流，但 `_Default` 仍有 30 天，取证方 30 天内能读回大部分内容；判据是 `DeleteSink` 事件 + `_Default` 仍有条目。
2. **`disabled: true` 代替删除**：sink 对象还在，列表里一眼能看到，但不再路由；`UpdateSink` 事件与删除同样留痕，隐蔽性来自「运维以为它还在工作」。
3. **只加排除项**：sink 完全正常，`exclusionFilters` 里写着 `resource.type="gce_instance"` 或 `severity<ERROR`；这是最难发现的一种，必须读 sink 描述而不是看目标端有没有数据。
4. **改 destination 到攻击者项目**：把日志「导出」到自己的项目再删 sink，等于顺手偷走一份；`writerIdentity` 变化与目标端 IAM 绑定是线索，`UpdateSink` 记录新旧 destination。
5. **缩保留期到 1 天**：`UpdateBucket` 把 `retentionDays` 改成 1，等 48 小时再删桶，历史自然过期；比直接删桶更平滑，审计里只有一次 update。
6. **删用户桶**：`DeleteBucket` 删掉整个存储层；`_Default` 仍有 30 天，但桶里的长期历史没了；短期 undelete 是唯一补救。
7. **销毁 CMEK**：日志桶和对象都在，key 版本待销毁后不可读；审计在 KMS 项目，容易与日志项目脱节。
8. **删 BigQuery 数据集**：`DeleteDataset` 连表删除，下游报表与 SIEM 同时断；数据集级恢复窗口有限。
9. **删组织级 sink**：子项目 `_Default` 不受影响，形成「组织失明、项目可见」；需要组织级权限，`resourceName` 是 `organizations/*`。
10. **关 Data Access 审计**：改 `auditConfigs`（`SetIamPolicy`），此后读操作不再记录；`_Required` 里 Admin Activity 依旧完整，容易误判「日志没问题」。
11. **删项目**：核选项，项目内 `_Required` 与桶一起没；只有 `includeChildren` 的组织级 sink 或外部副本能救。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 备注 |
| --- | --- | --- |
| `gcloud logging sinks list/describe` | sink 配置、排除项、disabled | 支持 `--organization`/`--folder` |
| `gcloud logging buckets list/describe` | 保留期、locked、CMEK | `--location` 必带 |
| `gcloud logging read` | 读 `_Default`/`_Required` | `--freshness` 上限受保留期约束 |
| `gcloud projects get-iam-policy` | `auditConfigs` | 判断 Data Access 是否被关 |
| `bq query` | 目标端分区与行数 | `INFORMATION_SCHEMA.PARTITIONS` |
| `bq show` | 数据集/表 schema 与过期 | 看 `defaultTableExpirationMs` |
| `gcloud kms keys versions describe` | CMEK 状态 | `DESTROY_SCHEDULED` 是信号 |
| `gcloud logging logs list` | 现存 logName | 判断某类日志是否还在写 |
| `gcloud asset search-all-resources` | 跨项目资源快照 | 只反映当前状态 |
| `gcloud organizations list` | 组织 ID | 常与项目号混淆 |
| `jq` | 解析 `protoPayload` | 处理 null |
| `gcloud logging settings describe` | 桶级 CMEK 设置 | 与桶配置交叉 |

只读巡检脚本（bash，全部为 list/describe/read，不写任何资源）：

```bash
#!/usr/bin/env bash
#只读：列出项目内所有 sink 的异常状态与桶保留期
set -euo pipefail
P="${1:?usage: $0 <project-id>}"

echo "== sinks =="
gcloud logging sinks list --project "$P" --format=json |
  jq -r '.[] | [.name, (.disabled // false), (.exclusionFilters // [] | length), .destination] | @tsv'

echo "== buckets =="
gcloud logging buckets list --project "$P" --location=global --format=json |
  jq -r '.[] | [.name, (.retentionDays // "default"), (.locked // false)] | @tsv'

echo "== data access audit configs =="
gcloud projects get-iam-policy "$P" --format=json |
  jq -r '.auditConfigs[]? | [.service, (.auditLogConfigs | map(.logType) | join(","))] | @tsv'

echo "== 最近 7 天 sink 变更 =="
gcloud logging read \
  'logName="projects/'"$P"'/logs/cloudaudit.googleapis.com%2Factivity" AND protoPayload.serviceName="logging.googleapis.com"' \
  --freshness=7d --format=json |
  jq -r '.[] | select(.protoPayload != null) | [.timestamp, .protoPayload.methodName, .protoPayload.resourceName] | @tsv'
```

脚本只读，不会触发 `DeleteSink`/`UpdateSink`；在比赛现场可直接对目标项目跑，输出即可作为缺口基线。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `_Default` 当永久存储 | 30 天后查不到，误判为被删 | `gcloud logging read --freshness=31d` 返回空是正常的 |
| 认为删 sink 就等于删日志 | `_Default` 里还有完整副本 | 用同一 `insertId` 在 `_Default` 与目标端比对 |
| 忽略 `_Required` 的 Admin Activity | 以为「没日志可查」 | 指定 `_Required` 桶再读一次 |
| 把 `disabled` 当删除 | sink 列表仍在，误判未动手 | 读 `disabled` 字段与 `updateTime` |
| 只看目标端有没有数据 | 排除项导致「有日志但没这条」 | 读 `exclusionFilters`，不是看行数 |
| 把 Data Access 缺失当删库 | `_Required` 正常 | 查 `auditConfigs` 是否被改 |
| 用项目号当组织 ID | `--organization` 报错 | `gcloud organizations list` |
| 忽略 CMEK 跨项目 | 日志项目一切正常但读不出 | 查桶的 CMEK key 所在项目 |
| 把「应用停写」当路由断 | 目标端空、`_Default` 也空 | 看 `WriteLogEntries` 配额与上游应用日志 |

## 进阶方向

- **组织级 `includeChildren` 的边界**：文件夹级 sink 与组织级 sink 的覆盖关系在不同配置下不同，删其中一个可能留下另一个副本；需要按实际 IAM 与 sink 列表推演，未完全验证。
- **日志视图（log view）而非日志本身**：限制读权限可以在不删日志的情况下制造「看不见」，与 sink 删除是两条正交路径；目前公开资料较少。
- **Pub/Sub 下游的独立副本**：sink 指向 Pub/Sub 时，订阅端的保留期（默认 7 天）决定第二份副本；删除订阅不会删 sink，但会断下游。
- **CMEK 与组织策略**：若组织策略强制 CMEK，攻击者需要同时拥有 KMS 权限，门槛更高；反之无 CMEK 的桶只能靠删桶。
- **BigQuery 时间旅行与快照**：表级时间旅行窗口有限，数据集删除后的恢复路径需按实际版本验证（未验证）。

## 参考来源

- [Cloud Audit Logs overview](https://cloud.google.com/logging/docs/audit) （访问于 2026-12-14）
- [Route logs with sinks](https://cloud.google.com/logging/docs/routing/overview) （访问于 2026-12-14）
- [Log buckets and retention](https://cloud.google.com/logging/docs/buckets) （访问于 2026-12-14）
- [Log Router query language](https://cloud.google.com/logging/docs/logs-router-language) （访问于 2026-12-14）
- [Configure Data Access audit logs](https://cloud.google.com/logging/docs/audit/configure-data-access) （访问于 2026-12-14）
- [Audit log entry format](https://cloud.google.com/logging/docs/reference/audit/auditinfo) （访问于 2026-12-14）
- [Understanding audit logs](https://cloud.google.com/logging/docs/audit/understanding-audit-logs) （访问于 2026-12-14）
- [Destroy and restore key versions](https://cloud.google.com/kms/docs/destroy-restore) （访问于 2026-12-14）
