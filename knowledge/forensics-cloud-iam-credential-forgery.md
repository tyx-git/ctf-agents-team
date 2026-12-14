---
title: "CTF Forensics - 云 IAM 临时凭证与角色信任伪造"
categories: ["forensics"]
topics:
  - "STS AssumeRole 链与临时凭证指纹"
  - "角色信任策略的可写面"
  - "CloudTrail 会话上下文与时间线归因"
  - "审计日志删除面与完整性校验"
  - "不可作为归因依据的字段"
signals:
  - "accessKeyId 以 ASIA 开头且 userIdentity.type 为 AssumedRole"
  - "CloudTrail 的 UpdateAssumeRolePolicy 中 policyDocument 含 Principal 通配"
  - "assumed-role 会话的调用时间早于其 AssumeRole 事件"
  - "roleSessionName 与已知自动化命名规则不符"
  - "同一 accessKeyId 在两个账号出现且 sharedEventID 相同"
  - "StopLogging 或 DeleteTrail 之后 trail 状态为 off"
  - "digest 文件缺失或 validate-logs 报 invalid"
  - "sessionContext.attributes.creationDate 晚于首次调用"
load_when: "样本中出现 ASIA 凭证、assumed-role 会话、信任策略变更或 CloudTrail 缺口，需要判断凭证是正常签发还是被冒用、并用 AssumeRole 链还原时间线时加载本文"
---

# CTF Forensics - 云 IAM 临时凭证与角色信任伪造
> **适用版本**：AWS STS AssumeRole（2011 年起）、CloudTrail（2013 年起）及 2026 年现行 API；会话标签 2018 年、SourceIdentity 2021 年引入；Azure/Entra 对照仅作边界说明
> **最后更新**：2026-12-14
> **覆盖**：STS 三种签发链、ASIA 凭证指纹、角色信任策略篡改的审计字段、CloudTrail `sessionContext` 与 `sharedEventID` 的归因方法、日志删除面与 digest 校验
> **参考**：见文末「参考来源」，全部为厂商官方文档或可复核页面，事件字段名以官方 Event reference 为准
> **边界**：本文只写「临时凭证与信任关系」这一条线；CloudTrail 停用与桶策略类缺口另见 `forensics-cloudtrail-stoplogging`、`forensics-cloudtrail-bucket-policy`，多云基线见 `forensics-cloud`，Azure 侧见 `forensics-cloud-azure`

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

云上「凭证伪造」在取证上通常不是密码学伪造，而是「合法签发 + 身份洗白」。判据要落在签发链与字段一致性上。

| 观察到的现象 | 更可能的解释 | 首选验证 |
| --- | --- | --- |
| accessKeyId 以 `ASIA` 开头 | 临时凭证，必然有对应签发事件 | 按 AccessKeyId 查 `AssumeRole` |
| `userIdentity.type` 为 `AssumedRole` | 调用者只是角色会话，真实人不在事件里 | 找创建该会话的 `AssumeRole` |
| 会话首次调用早于 `creationDate` | 事件拼接错误，或日志被改写 | 对比两侧 `eventTime` 与 `sharedEventID` |
| `UpdateAssumeRolePolicy` 后出现新外部主体 | 信任被放宽 | 解码 `policyDocument` 与基线 diff |
| 角色只服务 CI，却出现人名式会话名 | 会话名由调用者自选 | 查 `sourceIdentity` 与调用序列 |
| `StopLogging` 后 trail 为 off | 日志被主动关闭 | Event history 仍保留 90 天 |
| digest 缺失或链断裂 | 日志文件被删改 | `validate-logs` 逐小时核对 |
| 同一 key 在两个账号、`sharedEventID` 相同 | 跨账号投递的同一请求 | 用 `recipientAccountId` 区分副本 |
| `MaxSessionDuration` 被调大 | 延长可用窗口 | 查 `UpdateRole` 的请求参数 |
| 角色信任含 `Principal: "*"` 且无 ExternalId | 任意账号可代入 | IAM Access Analyzer 外部访问 finding |

## 核心知识点

### 1. 临时凭证的三种签发链与指纹

先明确「伪造」的边界：STS 用 AWS 私钥签名，没有密钥无法凭空构造凭证；CTF 里的伪造是新建主体、放宽信任或重放窃取的凭证。

- `AssumeRole`：IAM 用户、角色会话或服务调用，返回 `AccessKeyId`/`SecretAccessKey`/`SessionToken`/`Expiration`；默认 3600 秒，角色 `MaxSessionDuration` 上限 43200 秒（12 小时）。
- 角色链（role chaining）：A 角色会话再 AssumeRole 到 B，每一跳的有效期上限是 1 小时，且最终权限受两段策略交集约束。
- `AssumeRoleWithSAML` / `AssumeRoleWithWebIdentity`：企业 SSO 与 OIDC（EKS、GitHub Actions）常用；信任策略里 `Principal` 为 `Federated`，条件通常是 `aud` 与 `sub`。
- `GetFederationToken`：最长 129600 秒（36 小时），常被用来制造「比 12 小时更长」的临时凭证，是异常信号。
- `GetSessionToken`：多为 MFA 场景，时长可到 129600 秒，但调用者仍是原 IAM 用户。
- 指纹：临时凭证的 access key 以 `ASIA` 开头，长期密钥以 `AKIA` 开头；会话 ARN 形如 `arn:aws:sts::<账号>:assumed-role/<角色名>/<会话名>`，`principalId` 形如 `AROA...:<会话名>`。
- 前置条件：调用者需 `sts:AssumeRole` 权限，目标角色信任策略需允许该主体，跨账号还常要求 `ExternalId`；实例角色则要求 `ec2.amazonaws.com` 在信任策略中。
- 关键点：实例配置文件（instance profile）在实例启动时签发角色会话，CloudTrail 中会话名往往是实例 ID，不需要每次显式 AssumeRole，容易逃过「只看 AssumeRole」的检测。

### 2. 角色信任策略：可写面与审计字段

信任策略是「谁能代入这个角色」，与权限策略是两件事，混看会漏掉最关键的一次变更。

- 结构：`Statement[].Principal`（AWS 账号/角色、Service、Federated）、`Action: sts:AssumeRole`、`Condition`（`sts:ExternalId`、`aws:PrincipalOrgID`、`aws:SourceAccount`、`aws:SourceArn`）、角色级 `MaxSessionDuration`。
- 攻击面一：`UpdateAssumeRolePolicy` 直接把 Principal 改成攻击者账号或 `*`，或删掉 ExternalId 条件。
- 攻击面二：`CreateRole` 时写入宽松信任，再 `AttachRolePolicy` 挂高权限策略；两个事件分开看都「正常」。
- 攻击面三：`iam:PassRole` 把角色交给 EC2/Lambda/ECS，由服务去代入；CloudTrail 记 `PassRole`，但不记后续服务内部的使用者。
- 攻击面四：OIDC provider 的 `sub` 条件用通配（如 `repo:*`），任何满足 issuer 的令牌都能换到角色。
- 审计字段：`UpdateAssumeRolePolicy` 的 `requestParameters.roleName` 与 `requestParameters.policyDocument`（URL 编码的 JSON）；`CreateRole` 的 `assumeRolePolicyDocument`；`PassRole` 的 `roleName` 与目标服务。
- 判定顺序：策略变更 `eventTime` 必须早于首次使用新信任的 `AssumeRole`；若使用在前、变更在后，说明是另一条信任路径或日志被改。
- 补洞：IAM Access Analyzer 会对「外部可访问」的角色给出 finding；Organizations SCP 与 `aws:PrincipalOrgID` 条件能收窄信任面，但不会阻止账号内 root 的修改。

### 3. CloudTrail 时间线归因：sessionContext 与 sharedEventID

归因的目标是回答「这个会话是谁、什么时候、通过哪一跳拿到的」，而不是「这个 IP 是谁」。

- `userIdentity`：`type`、`principalId`、`arn`、`accountId`、`accessKeyId`、`sessionContext.sessionIssuer`（角色 ARN/账号/用户名）、`sessionContext.attributes.mfaAuthenticated`、`creationDate`、`sourceIdentity`。
- `creationDate` 是凭证签发时间；把它与首条使用事件比较，可判断会话是在窗口内正常使用，还是被拼接/重放。
- `sharedEventID`：同一请求投递到多个账号时共享，用于把「调用方账号看到的事件」与「角色所属账号看到的事件」配对；它不是角色链的边，不能拿来串 A→B→C。
- `recipientAccountId`：区分事件副本属于哪个账号；跨账号场景必须同时拉两侧，否则只见一半。
- `sourceIdentity`：调用方在 AssumeRole 时设置，需角色信任策略允许 `sts:SetSourceIdentity`；它可跨角色链传递，比会话名更难伪造。
- 角色链的边要自己拼：每个 `AssumeRole` 事件给出「谁（上一跳会话或用户）→ 哪个角色 → 什么会话名」，用 `eventTime` 与 `accessKeyId` 排序即可还原。
- 查询方式：`lookup-events` 按 `AccessKeyId`、`EventName`、`Username` 过滤；长期分析用 Athena 或 CloudTrail Lake 对 `useridentity.sessioncontext` 做嵌套查询。
- 时间可信度：`eventTime` 由服务端签名生成，客户端改不了；但事件可以被删除，所以「时间可信」不等于「时间线完整」。

### 4. 日志删除面与完整性校验

删除审计日志本身也是管理事件，先记录后生效，这是反取证最难绕的一点。

- `StopLogging`：停止投递，但该事件已进入 trail 与 Event history；`DeleteTrail`、`UpdateTrail`（换桶或关闭多区域）、`PutEventSelectors`（删 data events）同理。
- Event history 独立于 trail，保留 90 天；即使 trail 被删，90 天内的管理事件仍可查，这是最常见的「删了但没删干净」。
- S3 侧：桶策略、生命周期、对象锁、版本控制都会影响日志对象是否真的消失；删除对象本身可能产生 S3 data event（若开启了 data events）。
- KMS 侧：日志用 SSE-KMS 加密时，禁用或删除密钥会让历史日志「还在但读不出」，比删除更隐蔽，也更难恢复。
- digest 文件每小时生成，内含前一 digest 的哈希；`validate-logs` 会逐小时校验链，缺失或哈希不匹配即报 invalid。
- 组织 trail 由管理账号或 delegated admin 维护，成员账号无法停止；这是从架构上防「账号内 root 删日志」的手段。
- CloudTrail Lake 把事件存入独立的事件数据存储，支持 SQL 与更长保留；但保留期与删除权限仍受账号控制，不能假设不可变。

### 5. 不能作为归因依据的字段

取证报告里最容易写错的，是把「可伪造字段」当身份。

- `sourceIPAddress`：可能是 NAT、代理、VPC endpoint，值为 `AWS Internal` 或服务名；同一 IP 可以是整栋办公楼，不能定位到人。
- `userAgent`：由客户端字符串决定，SDK 与脚本都能改；只能做「与已知工具链是否一致」的弱信号。
- `vpcEndpointId`：出现时说明走了 PrivateLink，反而把来源收窄到某个 VPC，是正向证据。
- `mfaAuthenticated`：只表示获取该会话时是否经过 MFA，不代表每个请求都二次验证；为 false 不等于没 MFA。
- 请求签名里的 `x-amz-date` 不进入 CloudTrail；能看到的只有服务端 `eventTime`，所以「客户端时间」不能作为判据。
- 结论：身份归因只依赖「签发链 + sourceIdentity + 会话名规则 + 调用序列」，IP 与 UA 只用于辅助排序。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| STS `AssumeRole`（2011 起） | 默认 1 小时，角色上限 12 小时，角色链每跳 1 小时 | 仍有效，参数语义未变 |
| 会话标签（2018）与 `SourceIdentity`（2021） | 归因字段增强，可跨链传递 | 需角色显式允许 `sts:SetSourceIdentity` |
| CloudTrail Event history 90 天 | 删除 trail 后的兜底窗口 | 仍为 90 天，跨窗口需 Lake/Athena |
| CloudTrail digest（每小时） | 日志完整性可验证 | 仍生成，需主动执行 `validate-logs` |
| CloudTrail Lake | 长期保留与 SQL 查询 | 保留上限以控制台与区域为准 |
| STS 全局端点 | 使用 `sts.amazonaws.com` 时事件记在 us-east-1 | 仍如此，按区域端点调用则记在当地 |
| `UpdateAssumeRolePolicy` 记录 policyDocument | 可直接对比新旧信任 | 事件版本较旧时字段可能缺失，以版本窗口为准 |
| Entra ID 服务主体凭据新增 | 新增 secret/证书是审计事件 | 保留期随许可，需导出到长期存储 |

## 攻击链与解题流程

### Step 1 划定证据边界

**目的**：先确认哪些账号、区域、trail 有数据，避免在单一区域里得出「没有记录」的结论。

**命令**：

```bash
aws cloudtrail describe-trails --include-shadow-trails
aws cloudtrail get-trail-status --name <trail>
aws organizations list-accounts --query 'Accounts[].[Id,Name]'
aws sts get-caller-identity
```

**失败分支**：权限不足时先用只读安全审计角色；多账号场景必须逐账号取 `get-trail-status`，否则会把「别的账号没开 trail」误判成「事件不存在」。

### Step 2 提取临时凭证与会话

**目的**：把所有 `ASIA` 凭证与 `assumed-role` 会话聚合成「会话 → 首末调用时间」的清单。

**命令**：

```bash
aws cloudtrail lookup-events --lookup-attributes AttributeKey=AccessKeyId,AttributeValue=<ASIA...> --max-results 50
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRole
jq -r '.userIdentity.accessKeyId + " " + .eventTime' events.json | sort | uniq -c | sort -nr
```

**失败分支**：Event history 只覆盖 90 天且 `lookup-events` 返回分页上限时，改走 Athena/Glue 对 S3 日志做全量查询；日志被 KMS 锁死时先找密钥管理员恢复授权。

### Step 3 还原 AssumeRole 链

**目的**：给每个临时凭证找到签发事件，串出「用户/角色 → 角色 → 会话」的边。

**命令**：

```bash
jq -r 'select(.eventName=="AssumeRole") | [.eventTime, .userIdentity.arn, .requestParameters.roleArn, .requestParameters.roleSessionName, .responseElements.assumedRoleUser.assumedRoleId] | @tsv' events.json
jq -r 'select(.userIdentity.accessKeyId|startswith("ASIA")) | [.eventTime, .userIdentity.accessKeyId, .userIdentity.arn] | @tsv' events.json
```

**失败分支**：签发事件落在保留窗口外时，只能证明「该 key 是临时凭证」而无法证明由谁签发；若 key 在窗口内首次出现即调用高权限 API，应在报告中标注「签发链缺失」。

### Step 4 核对信任策略变更

**目的**：判断新出现的代入路径是原有信任，还是被 `UpdateAssumeRolePolicy`/`CreateRole` 打开的。

**命令**：

```bash
aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=UpdateAssumeRolePolicy
aws iam get-role --role-name <role> --query 'Role.AssumeRolePolicyDocument'
python3 -c "import json,sys,urllib.parse; print(json.dumps(json.loads(urllib.parse.unquote(sys.argv[1])),indent=2,ensure_ascii=False))" '<policyDocument>'
```

**失败分支**：`policyDocument` 字段缺失（旧事件版本或被截断）时，用 `get-role` 的当前策略加 IaC 仓库历史做对照；两者都无则只能给出「当前信任允许」的结论。

### Step 5 完整性校验并写缺口结论

**目的**：证明「时间线是否完整」，而不是假设它完整。

**命令**：

```bash
aws cloudtrail validate-logs --trail-arn <arn> --start-time 2026-12-01T00:00:00Z
aws s3 ls s3://<trail-bucket>/AWSLogs/<acct>/CloudTrail/ --recursive | tail -30
aws cloudtrail get-trail-status --name <trail> --query 'LatestDeliveryTime'
```

**失败分支**：digest 缺失但日志对象仍在时，说明有人只删了校验文件，按「完整性不可证」处理；`LatestDeliveryTime` 停在某小时后，结合 `StopLogging` 事件时间给出缺口区间。

## 常见变体与绕过

1. 跨账号信任去掉 `ExternalId`：攻击者账号可直接代入，`UpdateAssumeRolePolicy` 的 diff 是唯一直接证据。
2. 角色链洗身份：每跳换一次会话名，CloudTrail 只显示当前会话；必须按时间顺序拼边，不能靠单个事件。
3. 设置 `sourceIdentity` 冒充他人：仅当角色允许 `sts:SetSourceIdentity`；若角色未开启，该字段缺失本身就是判据。
4. 新建 IAM 用户并签发 `AKIA` 密钥，伪装成「长期运维账号」：`CreateAccessKey` 与 `CreateUser` 事件会暴露时间。
5. 调大 `MaxSessionDuration` 延长窗口：`UpdateRole` 记录新旧值，可与凭证 `Expiration` 对账。
6. 用 `iam:PassRole` 把角色交给 EC2/Lambda：没有显式 `AssumeRole`，但 `PassRole` 与实例启动时间可对上。
7. OIDC 信任条件用通配：`sub` 写成 `repo:*`，任何同 issuer 的令牌都能换角色；看 `AssumeRoleWithWebIdentity` 的 `principalId`。
8. 删 trail 后靠 Event history 撑 90 天：删除动作本身被记录，且 90 天内仍可查，属于「删了但留下删除动作」。
9. 禁用 KMS 密钥让历史日志不可读：日志对象还在，`validate-logs` 会因无法解密失败；恢复密钥后仍可校验。
10. 用 `GetFederationToken` 造 36 小时凭证：时长超过 `AssumeRole` 上限，是明显的异常特征。
11. 服务主体混淆：信任 `ec2.amazonaws.com` 后，任何能启动实例的人都能拿到该角色，`PassRole` 与 `RunInstances` 的组合是线索。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `aws sts get-caller-identity` | 确认当前身份 | 只能证明「现在是谁」 |
| `aws cloudtrail lookup-events` | 按属性查事件 | `AccessKeyId`、`EventName`、`Username` |
| `aws cloudtrail validate-logs` | 校验 digest 链 | 需起止时间与 trail ARN |
| `aws iam get-role` | 读当前信任策略 | 与历史事件对比 |
| `aws iam get-account-authorization-details` | 全量导出用户/角色/策略 | 用于基线 diff |
| `aws iam simulate-principal-policy` | 验证权限边界 | 判断某会话能否执行动作 |
| `jq` | 事件字段提取 | 嵌套 `sessionContext` 用 `.userIdentity.sessionContext` |
| Amazon Athena | S3 日志全量 SQL | 分区按账号/区域/日期 |
| CloudTrail Lake | 长保留 SQL 查询 | 需提前创建事件数据存储 |
| GuardDuty | 凭证外泄类 finding | 关注 `UnauthorizedAccess:IAMUser/*` |
| IAM Access Analyzer | 外部访问 finding | 定位放宽的信任 |
| `pmapper` | 权限图分析 | 找角色链可达的高权限路径 |
| `cloudsplaining` | 策略风险扫描 | 识别通配与提权组合 |

下面脚本只读解析本地导出的 CloudTrail JSON，按 accessKeyId 建立签发索引，并标出「无签发记录」或「早于签发时间」的临时凭证使用。

```python
#!/usr/bin/env python3
#只读：扫描 CloudTrail JSON 导出，建立 AssumeRole 签发索引并标记孤儿会话
import glob
import json
import sys

def load(paths):
    for path in paths:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
            if text.startswith("{"):
                yield json.loads(text)
            else:
                for line in text.splitlines():
                    if line.strip():
                        yield json.loads(line)

def main(paths):
    events = list(load(paths))
    issued = {}
    for ev in events:
        if ev.get("eventName") != "AssumeRole":
            continue
        resp = ev.get("responseElements") or {}
        user = (resp.get("assumedRoleUser") or {}).get("assumedRoleId", "")
        key = ev.get("userIdentity", {}).get("accessKeyId", "")
        issued[key] = (ev.get("eventTime", ""), user)
    for ev in events:
        ui = ev.get("userIdentity") or {}
        key = ui.get("accessKeyId", "")
        if not key.startswith("ASIA"):
            continue
        created = (ui.get("sessionContext") or {}).get("attributes", {}).get("creationDate", "")
        base = issued.get(key)
        if base is None:
            print(f"[孤儿] {ev.get('eventTime')} {ev.get('eventName')} key={key} 无对应 AssumeRole 事件")
        elif created and created > ev.get("eventTime", ""):
            print(f"[倒置] {ev.get('eventTime')} {ev.get('eventName')} creationDate={created} 晚于调用")

if __name__ == "__main__":
    main(glob.glob(sys.argv[1]) if len(sys.argv) > 1 else [])
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `roleSessionName` 当身份 | 会话名像人名或工号 | 查 `sourceIdentity` 与签发事件 |
| 忽略 `recipientAccountId` | 跨账号事件只看到一半 | 两侧账号各拉一次，按 `eventID` 配对 |
| 用 `sourceIPAddress` 定位人 | 同一 IP 大量不同主体 | 只作辅助，不作结论 |
| 认为 `GetCallerIdentity` 不留痕 | 以为验证凭证无日志 | 它也是管理事件，会进 CloudTrail |
| 只查一个区域 | STS 全局端点事件在 us-east-1 | 按区域端点重查，或查全部区域 |
| `policyDocument` 未解码 | 看到 `%7B` 开头的内容 | URL 解码后再 diff |
| 把 `sharedEventID` 当角色链的边 | 串不出 A→B→C | 用 `eventTime` 与 key 排序重建 |
| 90 天后仍依赖 Event history | 查询为空就下结论「没发生」 | 改用 Lake/Athena 与 S3 日志 |

## 进阶方向

1. 用 CloudTrail Lake 或 Athena 建「会话图」，把每个 `ASIA` key 的签发、使用、失效画成有向图。
2. 为角色建立会话名基线（正则 + 调用方 ARN），偏离即告警，比事后人工比对可靠。
3. 把 `sourceIdentity` 作为主键接入 SIEM，并要求关键角色强制 `sts:SetSourceIdentity`。
4. 对 `AssumeRole` 的频率、时长、目标角色做异常检测，覆盖「短时高频换角色」的洗身份模式。
5. Azure/Entra 侧的对应字段（服务主体凭据、登录日志）需按租户许可单独验证，本文不展开（未验证具体字段名）。
6. 用 stratus-red-team 之类工具复现 AssumeRole 链，校准检测规则与保留窗口。

## 参考来源

- [AWS STS - AssumeRole API Reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRole.html) （访问于 2026-12-14）
- [AWS IAM - Temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html) （访问于 2026-12-14）
- [AWS IAM - Monitor and control actions taken with assumed roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html) （访问于 2026-12-14）
- [CloudTrail - User identity element](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html) （访问于 2026-12-14）
- [CloudTrail - Validating log file integrity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-validation-intro.html) （访问于 2026-12-14）
- [AWS CLI - cloudtrail validate-logs](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/validate-logs.html) （访问于 2026-12-14）
- [CloudTrail - Concepts and event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-concepts.html) （访问于 2026-12-14）
- [Microsoft Entra - Sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins) （访问于 2026-12-14）
