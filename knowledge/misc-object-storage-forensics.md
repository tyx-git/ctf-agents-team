---
title: "CTF Misc - 对象存储取证与预签名 URL 滥用（S3 / OSS / MinIO）"
categories: ["misc"]
topics:
  - "S3 对象枚举"
  - "预签名 URL"
  - "MinIO 元数据"
  - "版本与删除标记"
  - "桶策略"
  - "STS 临时凭证"
signals:
  - "题目给出 s3 兼容端点、access key 或一条 presigned 链接"
  - "需要从桶里枚举对象、绕过 403 或恢复被删除的对象"
  - "附件是 MinIO/OSS 的 .minio.sys 目录或对象存储的元数据文件"
  - "题面出现 bucket policy、ACL、STS、ListObjectsV2 等字眼"
  - "网页前端直接引用对象存储域名，签名过期或被篡改"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Misc - 对象存储取证与预签名 URL 滥用（S3 / OSS / MinIO）

> **适用版本**：S3 API（AWS 与兼容实现）、MinIO 服务端 RELEASE.2023 以后、阿里云 OSS/腾讯云 COS 的 S3 兼容面（具体签名版本差异需实测）
> **最后更新**：2026-12-09
> **覆盖**：对象枚举与 403 语义、预签名 URL 结构与篡改、桶策略与 ACL、版本控制与删除标记恢复、MinIO 磁盘布局取证、STS 凭证链
> **参考**：AWS S3 API Reference 与 SigV4 文档、MinIO 官方文档与源码、各云厂商 OSS 兼容说明

**与既有文章的分工**：`web-cloud-metadata.md` 讲云主机元数据 SSRF，`misc-database-forensics.md` 讲数据库文件；本文专攻对象存储这一数据层，含服务端磁盘布局与服务端取证。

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

**信号一：题面直接给出 s3 兼容端点或凭证。**

形如 `http://s3.ctf.local:9000`、`https://bucket.oss-cn-hangzhou.aliyuncs.com`、`AKIA...` / `minioadmin:minioadmin`、`X-Amz-Credential=` 出现。这类题入口明确，直接进入 `aws s3` / `mc` 枚举，重点是判断当前身份是「能 List 不能 Get」还是「能 Get 不能 List」——两者的打法完全不同。

**信号二：只有一条 presigned URL 或网页里嵌着的签名链接。**

URL 带 `X-Amz-Signature`、`X-Amz-Expires`、`Expires`、`OSSAccessKeyId`、`Signature` 等参数。先解析出算法版本与 credential scope（region、service），再判断能不能在签名不变的前提下改 path、改 header、改查询参数。签名过期不等于死局：很多题目故意把 `X-Amz-Expires` 设成很短，考的是重放与时间语义。

**信号三：附件是目录结构而不是单个文件。**

出现 `.minio.sys/`、`xl.meta`、`part.1`、`bucket/metadata.json`、`versioning` 相关文件名，或一堆 `uuid` 命名的目录。这是服务端磁盘镜像题，考的是纠删码布局与元数据解析，`aws-cli` 一条命令都救不了，必须手写解析。

**信号四：错误响应本身在泄露信息。**

对根路径返回 `404 NoSuchBucket` 而不是 `403 AccessDenied`，说明该 bucket 存在且匿名可探测；返回 `403 AccessDenied` 且带 `x-amz-bucket-region` 响应头，说明 region 猜错。这类「报错差异」本身就是枚举信号，见下文错误码语义一节。

**信号五：题面出现 bucket policy / ACL / STS 这类词。**

说明考点在权限模型而非暴力枚举。此时优先找策略 JSON 附件、找 `Principal` 通配、找 `AssumeRole` 链路，而不是盲扫 key。

Triage 决策（按序命中即停）：

1. 有可用 access key 或 session token → 直接 `aws s3 ls` / `mc ls --recursive`，能列就直接拉全量再筛 flag。
2. 只有 presigned URL → 解析 credential scope，还原 region/bucket/key，先原样重放一次确认有效性与过期语义。
3. 无凭证但端点匿名可达 → 试 `GET /`、`GET /?list-type=2`、`GET /?acl`，看 403/404 差异与桶名可枚举性。
4. 附件是磁盘目录 → 判定 MinIO 布局，解析 `xl.meta`，按纠删码分片重组对象。
5. 以上都不通 → 回到题面找策略文件、STS 响应、前端 JS 里的另一条链接。

## 核心知识点

### 1. 对象模型：bucket / key / region / endpoint

S3 的数据层只有三元组：bucket（全局唯一名）、key（任意 UTF-8 字符串，`/` 只是普通字符）、version（可选）。endpoint 有两种寻址风格：path-style 是 `https://s3.region.amazonaws.com/bucket/key`，virtual-hosted-style 是 `https://bucket.s3.region.amazonaws.com/key`。CTF 里自建 MinIO 常用 path-style，因为不需要泛域名解析；而题目给的 OSS/COS 链接多半是 virtual-hosted。key 里出现空格、`+`、`%2F` 时两种风格的编码规则不同，直接字符串拼接会 403，必须用 SDK 或自行 percent-encode。

```python
import boto3
s3 = boto3.client("s3", endpoint_url="http://s3.ctf.local:9000",
                  aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="secret",
                  region_name="us-east-1", config=boto3.session.Config(
                      s3={"addressing_style": "path"}))
for b in s3.list_buckets()["Buckets"]:
    print(b["Name"], b["CreationDate"])
```

失败分支：`InvalidAccessKeyId` 说明 key 无效或属于别的 region；`SignatureDoesNotMatch` 多半是 secret 末尾含特殊字符被 shell 吃掉，改用环境变量或配置文件传入。

### 2. 错误码语义：403 与 404 的信息差

`NoSuchBucket`（404）意味着 bucket 名不存在，反过来就等于确认「这个名字没被占」；`AccessDenied`（403）意味着 bucket 存在但当前身份无权限，这条 403 本身就是存在性证明。更细节的信号：`NoSuchKey`（404）说明 bucket 可访问但 key 不存在，于是可以把「404 NoSuchKey」当作枚举探针——能区分 key 存在与否，就已经能爆破 flag 文件名。响应头 `x-amz-bucket-region` 会泄露真实 region，`x-amz-request-id` 可用于串联日志。常见误配是**只给了 `s3:GetObject` 没给 `s3:ListBucket`**：此时 `aws s3 ls` 报 403，但只要你猜到 key 就能直接下载。所以「枚举失败」绝不等价于「没权限读」。

```bash
aws s3api head-bucket --bucket target-bucket --endpoint-url http://s3.ctf.local:9000
curl -s -o /dev/null -w "%{http_code}\n" http://s3.ctf.local:9000/target-bucket/flag.txt
```

失败分支：`head-bucket` 返回 403 时无法区分「不存在」与「无权限」，需改用 `head-object` 对具体 key 探测，或用 `list-objects-v2` 观察错误码变化。

### 3. ListObjectsV2 分页与枚举技巧

`ListObjectsV2` 每页默认 1000 条，靠 `ContinuationToken` 翻页，`IsTruncated` 指示是否还有。`prefix` 是按字节前缀过滤，`delimiter` 把 key 折叠成 `CommonPrefixes`——两者组合就是「目录树」的实现，`delimiter=/` 只看顶层，`prefix=a/b/` 再往下钻。CTF 枚举的关键在于用二分前缀缩小范围：先用单字符 `prefix` 逐个试探，命中后追加下一字符，避免一次拉全量被限流或超出题目的响应体积。注意 `start-after` 也能做字典序游标，和 `ContinuationToken` 可以混用，但 token 才是权威分页依据。

```python
paginator = s3.get_paginator("list_objects_v2")
for page in paginator.paginate(Bucket="target-bucket", Prefix="2026/", Delimiter="/"):
    for cp in page.get("CommonPrefixes", []):
        print("DIR", cp["Prefix"])
    for obj in page.get("Contents", []):
        print(obj["Key"], obj["Size"], obj["LastModified"])
```

失败分支：`AccessDenied` 时检查策略是否只允许了带特定 `s3:prefix` 条件的 List；若 truncation 一直为 true 但 Contents 为空，说明 `delimiter` 把全部内容折进了 CommonPrefixes，去掉 delimiter 重试。

### 4. 预签名 URL 的结构与不可篡改性

SigV4 预签名把 `X-Amz-Algorithm=AWS4-HMAC-SHA256`、`X-Amz-Credential=<AK>/<date>/<region>/<service>/aws4_request`、`X-Amz-Date`、`X-Amz-Expires`、`X-Amz-SignedHeaders` 作为规范查询串的一部分参与签名，签名串是 `host + "\n" + 规范化查询串 + "\n" + 规范化 header 块 + "\n" + signed headers + "\n" + "UNSIGNED-PAYLOAD"`。因此：改 key 会失败（path 参与规范请求），改 `X-Amz-Expires` 会失败（它在规范查询串里），但**改未被 `SignedHeaders` 覆盖的 header**（如 `x-amz-copy-source`、`Range`、`If-Match`）在服务端实现宽松时可能被接受，这就是 header 注入面。有效期上限 7 天（604800 秒），`X-Amz-Date` 是签名时刻而非提交时刻，服务端用它与 Expires 算窗口。`X-Amz-Security-Token` 若存在必须原样保留，它也是签名输入的一部分。

```python
from urllib.parse import urlparse, parse_qs
u = urlparse(presigned)
q = parse_qs(u.query)
print(u.netloc, u.path)                       # bucket / key 在 path 或 host 里
print(q["X-Amz-Credential"][0])               # AK/date/region/service/aws4_request
print(q["X-Amz-SignedHeaders"][0])            # 通常只有 host
print(q["X-Amz-Expires"][0])
```

失败分支：`Request has expired` 说明窗口已过，只能找同 credential 的另一条链接或改用 STS 换新签名；`SignatureDoesNotMatch` 时逐个还原参数确认是否被 URL 二次编码（`+` 变空格是高频坑）。

### 5. 桶策略与 ACL：Principal 通配的代价

桶策略是 JSON，`Principal: "*"` 表示匿名主体，配合 `Action: s3:GetObject` 就是公开读。常见错配是把 `s3:GetObject` 与 `s3:ListBucket` 拆成两条 statement，只写了后者漏了前者，或反之。`Condition` 里常有 `aws:SourceIp`、`s3:prefix`、`s3:ExistingObjectTag` 等约束，看到 `s3:prefix` 就说明只能列指定前缀，往上一级会 403。ACL 是旧模型，`public-read` 的 object ACL 可以绕过桶策略的显式 Deny？不能——Deny 优先级最高，ACL 只能在策略未拒绝时授予。开启 `Bucket owner enforced`（对象所有权强制）后 ACL 全部失效，所有对象归桶主，此时 ACL 相关的绕过全部作废，只能打策略。识别方法：`GetBucketOwnershipControls`。

```bash
aws s3api get-bucket-policy --bucket target-bucket --endpoint-url http://s3.ctf.local:9000
aws s3api get-bucket-acl --bucket target-bucket --endpoint-url http://s3.ctf.local:9000
aws s3api get-public-access-block --bucket target-bucket --endpoint-url http://s3.ctf.local:9000
```

失败分支：`NoSuchBucketPolicy` 表示无策略，权限来自 ACL 或身份策略；`AccessDenied` 读不到策略时改从 `get-bucket-acl` 与匿名 `GET /?acl` 双路试探。

### 6. 版本控制与删除标记恢复

开启版本控制后，删除对象不会真的删数据，而是插入一条 `DeleteMarker`，`list-objects` 默认隐藏它，`list-object-versions` 才能看到完整历史。取证要点：`Versions` 数组里每条有 `VersionId`、`IsLatest`；`DeleteMarkers` 里是墓碑。恢复方式有两种——直接 `get-object --version-id <旧版本>` 拿内容，或 `delete-object --version-id <marker>` 移除墓碑让旧版本重新成为 latest。CTF 里「附件是删掉的文件」十有八九就是考这个：flag 在被删版本里，当前版本是空壳。注意 `--version-id` 为空串 `null` 表示版本控制开启前的遗留对象。

```bash
aws s3api list-object-versions --bucket target-bucket --prefix flag --endpoint-url http://s3.ctf.local:9000
aws s3api get-object --bucket target-bucket --key flag.txt --version-id 3HL4kqtJlcpXroDTDmJ --outfile out.bin --endpoint-url http://s3.ctf.local:9000
```

失败分支：`InvalidArgument` 说明桶未开启版本控制，退回去查 `.minio.sys` 里的历史分片；`MethodNotAllowed` 常见于对开启版本的桶用未带 versionId 的 DELETE 之外的操作。

### 7. STS 临时凭证与会话策略

`AssumeRole` 返回 `AccessKeyId` / `SecretAccessKey` / `SessionToken` 三件套，有效期由 `DurationSeconds` 决定（默认 1 小时，最大 12 小时）。会话策略（Session Policy）是调用方在 AssumeRole 时传入的**权限上限**，只能缩小不能扩大——所以「拿到临时凭证后能否越权」的答案通常是：看原角色的权限边界。取证价值在于 CloudTrail/日志里的 `assumed-role/<role>/<session>` 主体标识，以及凭证里 `X-Amz-Security-Token` 的 base64 内容（可解出角色名与过期时间）。CTF 常见链路：泄露的 CI 配置里有 `AssumeRole` 调用 → 换到高权限角色 → 读私有桶。

```python
import boto3, base64, json
sts = boto3.client("sts", endpoint_url="http://s3.ctf.local:9000",
                   aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="secret")
r = sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/ctf-reader",
                    RoleSessionName="probe", DurationSeconds=900)
c = r["Credentials"]
print(c["AccessKeyId"], c["Expiration"])
print(json.loads(base64.b64decode(c["SessionToken"].split(".")[0] + "==")))
```

失败分支：`AccessDenied` 且提示 `not authorized to perform sts:AssumeRole` 说明信任策略没放开当前主体；`RegionDisabledException` 是 STS 全局端点与 region 端点混用导致。

### 8. MinIO 磁盘布局与裸盘恢复

MinIO 单机单盘时数据在 `<data>/.minio.sys/`，业务桶是同级目录，桶下每个对象对应一个同名目录，目录里 `xl.meta` 是二进制元数据（含版本、ETag、分片校验、inline 数据标记），数据本身可能内联在 `xl.meta` 尾部，也可能拆成 `part.1`、`part.2`。纠删码模式下会有 `xl.meta` 加多个 `part.N`，N 对应 data/parity 分片编号；分布式部署还有 `bucket/.minio.sys/` 与每个 set 目录。`xl.meta` 的魔数开头是 `XL2 `，后接版本与若干 msgp 编码的 `xlMetaV2` 结构，可用 `msgpack` 尝试解码；inline 数据在元数据里标记为 `inline` 并紧跟内容。恢复思路：无 `part.*` 时整段数据就在 `xl.meta` 里，按长度字段切出来即可；有 `part.*` 时按分片编号顺序拼接，缺分片则用 Reed-Solomon 从剩余分片重建。

```bash
mc alias set local http://s3.ctf.local:9000 minioadmin minioadmin
mc ls --recursive local/target-bucket
mc cp --recursive local/target-bucket/ ./dump/
strings -n 8 /mnt/evidence/target-bucket/flag.txt/xl.meta | tail -40
```

失败分支：`xl.meta` 被截断或分片缺失导致解码失败，先用 `xxd` 看头部确认是否 `XL2 ` 魔数，再按魔数偏移手工切分；`mc` 连不上时确认 API 端口（9000）与控制台端口（9001）是否搞混。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 协议/规范层（S3 API 的错误码语义、SigV4 签名串构造、版本控制与删除标记模型）｜L2 实现/库层（aws-cli v2、boto3/botocore、MinIO 服务端、mc/rclone/s3scanner 的具体行为）｜L3 工具/环境层（云厂商默认桶策略、对象所有权强制、Block Public Access、STS 时限与条件）｜L4 题型/出题层（题面给的是端点加凭证，还是只有一条签名链接/一份磁盘镜像）。L1 十年不动，L3 会被一次默认值上线整片带走，判失效优先看 L3。
- **L1｜403 与 404 的错误码信息差**：仍然成立。`AccessDenied` 证明桶存在、`NoSuchBucket` 证明名字空着、`NoSuchKey` 证明桶可读，这是 S3 API 的错误模型而非某家实现细节，自建 MinIO 与 AWS 在 2023–2026 的行为一致；正文第 2 节的「枚举失败不等于没权限读」仍是本文最值钱的一句，`head-object` 探针照用。
- **L1｜SigV4 预签名 URL 的不可篡改面**：仍然成立。path、规范化查询串、`X-Amz-SignedHeaders` 覆盖的 header 全部进签名，改 key 或改 `X-Amz-Expires` 必然 `SignatureDoesNotMatch`；窗口上限是签名的 604800 秒（7 天），用 STS 临时凭证签出的链接最长只能活到凭证过期（`DurationSeconds` 上限 12 小时），所以「题目只给一条 15 分钟链接」考的是重签或重放，不是爆破签名。
- **L1｜版本控制与删除标记恢复**：仍然成立。开启版本控制后 PUT 与 DELETE 都只追加记录，`list-object-versions` 能列出全部 `VersionId` 与 `DeleteMarkers`，`get-object --version-id` 直接取回旧内容，这套模型从 2023 到 2026 没有任何变动；收窄的是云端默认值——新建桶默认不开版本控制，遇到真实云目标先 `get-bucket-versioning`，再决定值不值得翻墓碑。
- **L2｜aws-cli v2 与 boto3 的接入写法**：仍然成立。打自建 MinIO 必须每条命令显式 `--endpoint-url`（v2 不读 `AWS_ENDPOINT_URL` 以外的隐式端点，亏一次就是打空），boto3 侧 `endpoint_url` 加 `Config(s3={"addressing_style": "path"})` 的写法在 1.26–1.35（2023–2024）整个区间没有破坏性变更，正文第 1 节的 `list_buckets` 片段可直接跑。
- **L2｜botocore 的 ClientError 分流**：仍然成立。`head_object` 对 403 与 404 一律抛 `ClientError`，`e.response["Error"]["Code"]` 里分别是 `403`/`NoSuchKey` 与 `AccessDenied`，正文那个 `probe()` 靠异常分流做存在性枚举的逻辑与版本无关；要注意 2024 年后部分兼容实现把 `NoSuchKey` 归成 `404` 字符串，判断时要两个都列，别只匹配一个。
- **L2｜MinIO 的 `xl.meta` 磁盘布局**：窗口收窄。`XL2 ` 魔数加 msgp 编码的 `xlMetaV2` 自 2022 年把单盘也统一到纠删码格式后一直沿用，正文的「先验魔数再按长度切 inline 数据」仍是最快的救急路径；但它是内部格式、字段顺序随 RELEASE 漂移，2024 年之后的镜像先用 `xxd -l 64` 与 `strings -n 8` 确认魔数和有无 `part.*`，别拿旧 schema 硬解。
- **L2｜s3scanner / rclone / mc 的分工**：条件可用。`mc` 与 `rclone` 对自建端点的兼容性在 2023 年后没变，大桶仍是 `mc mirror` 最省事；`s3scanner` 这类社区工具的维护节奏与云厂商新错误码不同步，对 2025 年后新增的 `Blocked by bucket policy` 之类响应可能直接报未知状态，判定权限面时以 `aws s3api` 原始响应为准，不要信聚合工具的结论。
- **L3｜对象所有权强制与 Block Public Access**：已失效（仅对真实云账号）。2023-04 起 AWS 对新桶默认开启 Block Public Access 并禁用 ACL，正文第 5 节的「anonymous `?acl` 探测」和「public-read ACL 绕过桶策略」在云上基本归零；自建 MinIO 与题目环境默认仍宽松，所以这两条要按「题目内可用、真实云上判死」写，识别靠 `get-public-access-block` 与 `get-bucket-ownership-controls` 的返回值。
- **L3｜STS 会话策略与信任条件**：条件可用。`AssumeRole` 默认 1 小时、上限 12 小时，会话策略只能收窄不能放大的模型没变；但 2023 年后的托管角色普遍要求 `sts:ExternalId` 或 MFA，正文「泄露 CI 配置直接换高权角色」的链路要先读信任策略里的 `Condition`，否则只会拿到 `AccessDenied` 而非凭证。
- **L4｜题型重心迁移**：窗口收窄。2020 年前后流行「给个公开桶扫 flag」，2023 年后主流变成两类：一条过期 presigned URL 加前端 JS 里的 AK（考重签与时间语义），以及一份 MinIO 数据目录镜像（考二进制解析而非 API 调用）；题面只给端点不给凭证时，先按 403/404 语义分流，别再盲扫字典。
- **验证**：`aws --version` 与 `mc --version` 对齐后，对题目端点跑 `aws s3api head-bucket --bucket <b> --endpoint-url <ep>`，看返回是 404 还是 403，再用 `curl -s -o /dev/null -w "%{http_code}" "$PRESIGNED"` 原样重放签名链接，两个结果与正文第 2 节的错误码表一致即说明 L1 语义未变；镜像题则 `xxd -l 16 <xl.meta>` 确认 `XL2 ` 魔数后再套解析脚本。

## 攻击链与解题流程

### Step 1：确认端点、风格与身份

**目的**：把「一个 URL」变成「(region, bucket, key, 凭证) 四元组」，避免后面所有命令都打错 endpoint。

**命令**：

```bash
curl -sI http://s3.ctf.local:9000/ | grep -i -E "server|x-amz"
curl -s "http://s3.ctf.local:9000/?list-type=2" | head -30
```

**失败分支**：返回 HTML 而非 XML 说明打到了控制台端口；`SignatureDoesNotMatch` 且带 `x-amz-bucket-region` 时按该头改 region 重试。

### Step 2：权限面测绘

**目的**：分清 List / Get / Put 三种能力，决定是「枚举 key」还是「猜 key 直取」。

**命令**：

```bash
aws s3api list-buckets --endpoint-url http://s3.ctf.local:9000
aws s3api list-objects-v2 --bucket target-bucket --max-keys 5 --endpoint-url http://s3.ctf.local:9000
aws s3api get-bucket-policy --bucket target-bucket --endpoint-url http://s3.ctf.local:9000
```

**失败分支**：`list-buckets` 403 但 `list-objects-v2` 成功，说明身份只有桶级权限，直接跳到 Step 3；两者都 403 则进 Step 4 的签名路线。

### Step 3：枚举与下载

**目的**：拿到对象清单，筛出 flag 或高价值文件（备份、配置、源码）。

**命令**：

```bash
aws s3 sync s3://target-bucket ./dump --endpoint-url http://s3.ctf.local:9000 --no-sign-request
mc mirror --overwrite local/target-bucket ./dump
```

**失败分支**：sync 中途 403 会中断并留下部分文件，改用 `--exclude "*" --include "flag*"` 精准拉取；对象数超千时先 `list-objects-v2 --prefix` 二分再拉。

### Step 4：签名与权限绕过

**目的**：在无凭证或权限不足时，利用 presigned URL 的重放/参数注入、桶策略通配、STS 链继续推进。

**命令**：

```bash
curl -s -o /dev/null -w "%{http_code}\n" "$PRESIGNED"
curl -s "$PRESIGNED" -H "Range: bytes=0-1023" -o head.bin
curl -s "$PRESIGNED" -H "x-amz-copy-source: /target-bucket/flag.txt" -X PUT
```

**失败分支**：`Request has expired` 只能换链接；`SignatureDoesNotMatch` 说明改了被签名参数，回退到原样重放；PUT 返回 403 说明 `SignedHeaders` 覆盖了关键 header 或服务端强制校验。

### Step 5：服务端取证与恢复

**目的**：当对象已被删除或只有磁盘镜像时，从版本历史或 `.minio.sys` 里把内容捞出来。

**命令**：

```bash
aws s3api list-object-versions --bucket target-bucket --prefix flag --endpoint-url http://s3.ctf.local:9000
find /mnt/evidence -name xl.meta | head -20
python3 recover_minio.py /mnt/evidence/target-bucket/flag.txt
```

**失败分支**：无 `xl.meta` 但有 `part.1` 说明是老版本布局，按 `part.N` 顺序 concat；全部缺失则检查是否有 `.minio.sys/tmp` 下的临时对象残留。

## 常见变体与绕过

**变体一：签名过期但 credential 仍有效。** 题目给的是 15 分钟有效的链接，过期后不能用；但如果能拿到同一 AK 的 secret（比如前端 JS 硬编码），可以自己重签一条。此时考的是从 URL 反推 region/service 再本地构造 SigV4。

**变体二：path-style 与 virtual-hosted 混用导致绕过。** 某些网关只对 virtual-hosted 做鉴权，path-style 请求落到后端直接放行。把 `https://bucket.s3.local/flag` 改写成 `https://s3.local/bucket/flag` 试试，反之亦然。

**变体三：`delimiter` 折叠隐藏对象。** 桶里对象都在 `a/b/c/flag` 这种深层，前端只展示顶层目录。去掉 delimiter、或用 `prefix=a/b/c/` 直接钻到底层。

**变体四：删除标记当护身符。** 桶开了版本控制，攻击者删了文件以为安全，实际旧版本还在。`list-object-versions` 一把梭；反过来，如果题目要求「彻底删除」，得连所有 versionId 一起删。

**变体五：`x-amz-copy-source` 做跨桶复制。** 服务端复制不经过客户端，只要源桶可读、目标桶可写就能搬运，常被用来把私有对象搬到公开桶，绕过「下载」权限的限制。

**变体六：匿名 `?acl` 与 `?policy` 探测。** 部分实现允许匿名读桶 ACL，能直接看出 `AllUsers` 的 READ 授权；再配合对象级 ACL 找到漏网的可读对象。

## 工具与脚本模板

```bash
# 1. aws-cli 全量枚举（自建端点必须显式 --endpoint-url）
aws --endpoint-url http://s3.ctf.local:9000 s3 ls s3://target-bucket/ --recursive --human-readable

# 2. mc 递归列举并只看最近修改
mc ls --recursive --json local/target-bucket | jq -r '.key + " " + (.lastModified|tostring)'

# 3. s3scanner 批量探测桶名与权限
s3scanner scan --bucket target-bucket --endpoint http://s3.ctf.local:9000

# 4. rclone 挂载后直接翻目录（适合大桶）
rclone config create ctf s3 provider=Minio endpoint=http://s3.ctf.local:9000 \
  access_key_id=minioadmin secret_access_key=minioadmin
rclone ls ctf:target-bucket | head

# 5. 版本历史全量导出
aws --endpoint-url http://s3.ctf.local:9000 s3api list-object-versions \
  --bucket target-bucket --output json | jq '.Versions[] | {Key,VersionId,IsLatest,Size}'
```

```python
# 6. boto3：对 404/403 做区分式枚举探针
import boto3
from botocore.exceptions import ClientError
s3 = boto3.client("s3", endpoint_url="http://s3.ctf.local:9000",
                  aws_access_key_id="AKIAEXAMPLE", aws_secret_access_key="secret")
def probe(key):
    try:
        r = s3.head_object(Bucket="target-bucket", Key=key)
        return "HIT", r["ContentLength"]
    except ClientError as e:
        code = e.response["Error"]["Code"]
        return ("MISS" if code in ("404", "NoSuchKey") else code), 0
for cand in ["flag.txt", "flag", "backup/flag.zip", ".git/config"]:
    print(cand, probe(cand))
```

```python
# 7. 从 xl.meta 提取 inline 数据（简化版，仅适用于小对象内联布局）
import sys, re
raw = open(sys.argv[1], "rb").read()
assert raw[:4] == b"XL2 ", "not a MinIO xl.meta"
idx = raw.rfind(b"\x00\x00")                     # 粗略定位元数据尾部
tail = raw[idx:]
m = re.search(rb"[A-Za-z0-9_{}]{6,}", tail)
print(m.group(0).decode() if m else "no inline payload found")
```

失败分支：`s3scanner` 对自签 HTTPS 证书会直接失败，加 `--no-verify` 或改用 http；`rclone` 报 `SignatureDoesNotMatch` 时把 `provider` 从 `Minio` 换成 `Other` 并显式指 region。

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 用 global endpoint 打自建 MinIO | `Could not connect to the endpoint URL` 或 DNS 解析失败 | 每次命令都带 `--endpoint-url`，不要依赖 AWS 默认端点 |
| 混淆 path-style 与 virtual-hosted | `PermanentRedirect` 或 403，且响应带 `x-amz-bucket-region` | 自建服务用 `addressing_style: path`，云厂商用 virtual-hosted |
| 把 403 当成「不存在」 | 直接放弃枚举 | 403 证明 bucket 存在；改用 `head-object` 对 key 级探测区分存在性 |
| 以为没有 List 权限就无处下手 | `aws s3 ls` 全 403 | 常见误配是 Get 放开、List 关闭，靠字典猜 key 直接 `get-object` |
| 改了 presigned URL 的 key 或 Expires | `SignatureDoesNotMatch` / `Request has expired` | path 与规范查询串都参与签名，只有未签名的 header 与部分查询参数可动 |
| URL 参数二次编码 | 签名莫名不符 | `+` 会被解成空格，`%2F` 与 `/` 语义不同，用原始字串重放别手工重拼 |
| 忽略版本控制直接看当前版本 | 拿到空文件或占位内容 | 先 `get-bucket-versioning`，有 `Enabled` 就查 `list-object-versions` |
| 把 DeleteMarker 当普通对象下载 | `MethodNotAllowed` 或空响应 | 对 marker 用 `delete-object --version-id` 移除，而不是 `get-object` |
| 解 xl.meta 时按文本 grep | 只看到乱码或截断内容 | `xl.meta` 是 msgp 二进制，先验 `XL2 ` 魔数再按长度字段切分片 |
| STS 临时凭证忘记带 SessionToken | `InvalidAccessKeyId` 或签名失败 | 三件套必须同时提供，`SessionToken` 也参与签名 |

## 进阶方向

- 深入 `xl.meta` 的 msgp schema：对照 MinIO 源码里 `xlMetaV2` 的字段顺序写解析器，可从只有元数据没有 `part.*` 的磁盘镜像里恢复 inline 对象。
- 纠删码重建：MinIO 默认 `EC:4`（4 data + 4 parity），拿到任意 4 个分片即可用 Reed-Solomon 还原，值得写一个按 `part.N` 编号自动收集的脚本。
- SigV4 与 SigV2 的差异面：老版本 OSS/COS 仍支持 `Signature` 参数式签名，签名串构造完全不同，篡改面也不一样，需要单独整理。
- 对象锁与合规保留（Object Lock / Legal Hold）：开启后连桶主也删不掉对象，取证时要判断是否受 WORM 保护，避免误判为「删除失败」。
- 服务端加密与 KMS：SSE-S3 下对象密文在盘上，`xl.meta` 里能看到加密标记，恢复裸盘时必须同时拿到 KMS 密钥或走 `GetObject` 解密路径。

## 参考来源

1. Amazon S3 API Reference（ListObjectsV2、GetObject、错误码全集） https://docs.aws.amazon.com/AmazonS3/latest/API/ 访问于 2026-12-09
2. AWS 签名流程 SigV4 文档（预签名 URL 构造与规范请求定义） https://docs.aws.amazon.com/general/latest/gr/signature-version-4.html 访问于 2026-12-09
3. Amazon S3 用户指南（版本控制、删除标记、桶策略与对象所有权） https://docs.aws.amazon.com/AmazonS3/latest/userguide/ 访问于 2026-12-09
4. MinIO 官方文档（纠删码、磁盘布局、mc 客户端） https://min.io/docs/ 访问于 2026-12-09
5. MinIO 源码仓库（xl.meta 与 xlMetaV2 结构定义） https://github.com/minio/minio 访问于 2026-12-09
6. 阿里云 OSS S3 兼容接口说明（签名与 endpoint 差异） https://help.aliyun.com/ 访问于 2026-12-09
