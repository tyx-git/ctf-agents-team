---
title: "CTF Web - 对象存储预签名：S3/MinIO 签名绕过与桶策略"
categories: ["web"]
topics:
  - "S3 SigV4 预签名 URL 的构造与校验范围"
  - "MinIO 控制台与 API 的鉴权差异"
  - "桶策略/ACL 的匿名读写判定"
  - "STS 临时凭据与角色链"
signals:
  - "URL 带 X-Amz-Algorithm=AWS4-HMAC-SHA256 与 X-Amz-Signature"
  - "端口 9000/9001 返回 MinIO 或 S3 XML 错误"
  - "响应出现 AccessDenied / NoSuchBucket / SignatureDoesNotMatch"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 对象存储预签名：S3/MinIO 签名绕过与桶策略

> **适用版本**：SigV4 全面取代 SigV2 之后的 S3 兼容实现；MinIO RELEASE.2020 起的「9000 API + 9001 Console」双端口架构，2023 之后 Console 侧路由与默认凭据策略有调整
> **最后更新**：2026-12-10
> **覆盖**：SigV4 预签名构造、签名字段覆盖缺口、MinIO 双入口鉴权、桶策略与 ACL 判定顺序、STS 临时凭据探测、从链接反推到写入落地的完整链
> **参考**：AWS SigV4 签名规范、AWS S3 桶策略与 ACL 文档、MinIO 服务端 API 与 Console API 文档、AWS STS 临时安全凭据文档、OWASP 云存储测试指南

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

判读顺序固定为「先确认签名版本与作用域，再确认签名覆盖了哪些字段，最后确认桶策略授了什么」，对象存储题九成的卡点都在第二步：签名只保证请求没被篡改，从不保证请求者被授权。

- URL 里同时出现 `X-Amz-Algorithm=AWS4-HMAC-SHA256` 与 `X-Amz-Signature`，说明这是 SigV4 预签名链接，密钥不在客户端，攻击面是「签名覆盖范围」而不是「爆破签名」。
- `X-Amz-Credential` 的格式是 `AccessKeyId/日期/区域/服务/aws4_request`，四个值全部明文可见，读它比任何探测都快。
- `X-Amz-SignedHeaders` 只有 `host` 时，HTTP 方法、请求体、其余请求头全在签名之外，同一个链接可以直接换方法复用。
- 9000 端口回 S3 XML 错误、9001 端口回 MinIO Console 的单页应用与 JSON 接口，说明这是 MinIO 部署，两个端口的鉴权模型彼此独立。
- 响应 `SignatureDoesNotMatch` 与 `AccessDenied` 是分水岭：前者说明签名被改坏了，后者说明签名通过但策略拒绝，只有后者才值得继续查策略。
- 匿名 GET 能取对象而 LIST 报 `AccessDenied`，说明策略只授了 `s3:GetObject` 没授 `s3:ListBucket`，接下来只能靠键名猜测或报错信息侧面枚举。
- 这类题通常不给源码只给一个链接，链接里能解出的字段就是全部初始信息，先把它们穷尽再谈爆破。
- 同一个桶在 9000 与 9001 上表现不一致时，用 9000 的 XML 错误判断签名，用 9001 的 JSON 判断控制台状态，两套结论不能混用。
- 桶名常带业务语义（backup、static、logs、upload、assets），名字本身就是权限分级的提示，先按语义猜哪一类最可能匿名可读。

- 看到 `X-Amz-Algorithm=AWS4-HMAC-SHA256`：说明 SigV4 预签名，下一步解出 `Credential` 与 `SignedHeaders` 并在本地重算一次签名。
- 看到 `X-Amz-Expires` 大于 604800：说明实现没按规范卡上限，下一步测过期校验缺失与时钟偏移容忍度。
- 看到 `SignatureDoesNotMatch`：说明改动命中了被签字段，下一步逐字段回退，定位真正的被签集合。
- 看到 `AccessDenied` 且响应带 `RequestId`：说明已过签名校验，下一步读桶策略 JSON 与对象 ACL。
- 看到 `NoSuchBucket`：说明桶名不存在或区域不符，下一步换 path-style 与换 `X-Amz-Credential` 里的区域重试。
- 看到 9001 端口的 Console 登录页：说明控制台独立鉴权，下一步试默认凭据与直接 POST `/api/v1/login`。

补测清单按序执行，命中即止：

- 先判断 path-style 还是 virtual-hosted-style，风格改错会立刻得到 `SignatureDoesNotMatch`，极易误判成「签名不可改」。
- 再判断 `host` 是否在被签集合内，包含则只能同域名重放，不包含则可转发到内网同名服务。
- 最后判断匿名能力：不带任何签名直接 GET 与 LIST，把「策略公开」和「预签名有效」两件事分开。
- 任何 403 都要读响应体，S3 的错误码（`AccessDenied`、`InvalidAccessKeyId`、`SignatureDoesNotMatch`）比 HTTP 状态码信息量大得多。
- 签名失败时固定 URL 只改一个字段，二分定位被签集合，一次改多个字段永远得不出结论。
- 遇到 CDN 或反向代理时，回源地址与签名端点常常不是同一个域名，分开测两处才能看出信任边界。
- 记录每个响应的 `RequestId`，它能区分「同一后端不同策略」与「请求落到了不同后端」。
- 时间敏感场景先校准本机时钟，`RequestTimeTooSkewed` 有一半是本地时间漂移造成的。

## 核心知识点

### 1. SigV4 预签名 URL 的结构与签名范围

- 预签名把算好的签名回填进查询串，服务端收到后按同一规则重算并比对。密钥从不出现，所以能动的只有「被签集合之外」的字段。
- `CanonicalRequest` 由五行按固定顺序拼成：HTTP 方法、规范化 URI、规范化查询串、规范化头、签名头列表，末尾再拼一行 payload 哈希。
- 规范化 URI 对 S3 是**只做一次 URI 编码、不做路径归一化**，`/a/./b`、`/a//b`、`/a/b` 是三个不同的规范串，这是后面所有路径类绕过的根。
- 规范化查询串按参数名排序、逐个 URI 编码后用 `&` 连接；预签名场景里所有 `X-Amz-*` 参数都必须原样出现在这一段。
- 规范化头只收录 `X-Amz-SignedHeaders` 列举的头，格式为「小写名 + 冒号 + 去首尾空白并压缩内部空白后的值」。
- payload 哈希在预签名里固定写死为 `UNSIGNED-PAYLOAD`，服务端据此不对 body 做完整性校验，这是预签名 PUT 能写入任意内容的直接原因。
- `StringToSign` 是四行：算法名 `AWS4-HMAC-SHA256`、`X-Amz-Date` 的 ISO8601 basic 时间、`日期/区域/服务/aws4_request` 作用域、以及 `sha256(CanonicalRequest)` 的十六进制。
- 签名密钥是四级 HMAC 派生，密钥只在这一处出现，任何一级写错都统一表现为 `SignatureDoesNotMatch`：

```
kDate    = HMAC("AWS4" + SecretAccessKey, "20260101")
kRegion  = HMAC(kDate, "us-east-1")
kService = HMAC(kRegion, "s3")
kSigning = HMAC(kService, "aws4_request")
Signature = hex(HMAC(kSigning, StringToSign))
```

- `X-Amz-SignedHeaders` 才是权限边界的真正定义者：只签 `host` 时，方法、body、`Content-Type`、`x-amz-acl` 全部自由。
- 排错时把 URL 拆成参数表本地重算一遍，不一致就说明有字段被反代、SDK 或客户端改写过，这比盯着错误码猜要快一个数量级。
- 签名与 `X-Amz-Security-Token` 是绑定的：预签名若由临时凭据签发，查询串里必带该 token，删掉它就会退化成无效凭据。

### 2. 预签名校验的六个缺口

签名本身没有弱点，弱点在「哪些东西没进规范串」以及「规范串与真实请求解析不一致」。下表是排查顺序：

| 缺口 | 规范要求 | 实现常见偏差 |
| --- | --- | --- |
| host 头 | 多数 SDK 把 host 列入 SignedHeaders | 手写生成器常只签 path，改 Host 仍通过 |
| 路径归一化 | S3 规范串不归一化 `.`、`..`、`//` | 反代/WAF 先归一化再转发，校验与路由看两个路径 |
| 方法 | 方法属于规范串第一行 | 只签 host 时 GET 链接可改 PUT/DELETE 复用 |
| 查询串 | 全部参数纳入规范串并排序 | 只比对已知 `X-Amz-*`，未知参数被忽略后可注入 |

- `host` 未签时，可以把请求转发到内网另一台同路径服务，签名依然有效，这是通向 SSRF 与内网横移的桥。
- 路径未归一化是最高价值缺口：策略 `Resource` 常用 `arn:aws:s3:::桶名/公开前缀/*` 匹配原始未归一化路径，而对象路由用归一化后的路径，构造 `公开前缀/../私有键` 即可让「校验看到的是公开路径、实际读的是私有对象」。
- 编码差异同理：`%2F`、`%2e%2e`、`%2E%2E`、`+` 与 `%20` 在不同实现的「解码一次再编码」流程里会产出多种规范串，只要求出一条前后端解读不一致的写法即可。
- `X-Amz-Expires` 的规范上限是 604800 秒；STS 临时凭据签发的链接还要受会话剩余时长约束，两者取小，超限应为参数错误而非静默通过。
- 时间字段偏差超过 15 分钟应报 `RequestTimeTooSkewed`；靶场实现跳过时钟校验时，过期链接可长期复用。
- 分块上传系签名 `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` 与 `STREAMING-UNSIGNED-PAYLOAD-TRAILER` 的尾部块与 trailer 覆盖不完整，可借助它写入与服务端看到的内容不一致的对象。
- 追加未知查询参数会改变规范串，但如果实现只校验白名单参数，就可以注入 `response-content-disposition`、`response-content-type` 一类改写响应头的参数，把对象变成同源 HTML。

### 3. MinIO：9000 与 9001 是两套鉴权

- 9000 是 S3 兼容 API，走 SigV4（少数老版本仍支持 SigV2），返回标准 S3 XML 错误体，`RequestId` 与 `HostId` 都在里面。
- 9001 是 Console，独立进程与独立路由，前端是单页应用，后端接口前缀 `/api/v1/`，鉴权用登录后下发的 JWT，与 S3 的 accessKey/secretKey 完全不是一回事。
- 健康检查不需要认证：`/minio/health/live`、`/minio/health/ready`、`/minio/health/cluster`，用来确认存活与是否为分布式部署。
- 管理接口 `/minio/admin/v3/info` 需要 SigV4 管理签名，拿到凭据后它是最快的「是不是管理员」判定；未授权时回 `AccessDenied` 而非 404。
- Console 登录是 POST `/api/v1/login`，body 为 `accessKey` 与 `secretKey` 两个字段，成功返回 `token` 并在响应里带同名 Cookie；失败返回错误码而非 401 页面。
- 默认凭据 `minioadmin:minioadmin` 在大量靶场与镜像里仍是初始值，先用它试 9001 再用它签 9000，两条路都省事。
- 9001 登录成功后拿到的 JWT 可直接调 Console 的桶管理与用户管理接口，权限面往往比 9000 上那对密钥更大。
- 版本差异要点：老版本 Console 与 API 同进程同端口，新版本强制分离；识别时以「9000 回 XML、9001 回 HTML」为准，不要靠端口号硬编码。
- 错误体字段有差异：S3 回 `Code`、`Message`、`Resource`、`RequestId`、`HostId`，MinIO 多数场景省略 `HostId`，这一点可反推实现。
- `?location` 参数不需要鉴权，直接返回桶所在区域；跨区域签名失败时先问它，比逐个区域试快。
- 9000 上的管理接口 `/minio/admin/v3/*` 走 SigV4 管理签名，拿到 root 凭据后等同于完全控制，价值高于普通对象读写。
- 拿到 Console 登录态后，`/api/v1/buckets` 一条请求就能列出所有桶及占用大小，比 S3 侧爆破键名快一个量级。
- 9001 的会话同时接受 Cookie 与 `Authorization: Bearer`，部分版本对 Cookie 校验更松，优先走 Cookie 路径。
- 分布式部署下 `/minio/health/cluster` 会返回节点数与在线状态，可用于判断是否存在多副本可写入点。
- 桶的事件通知与复制配置也走 SigV4，能改配置就等于能把对象外送到自己控制的端点，属于写入后的提权手段。

### 4. 桶策略与 ACL：匿名读写的判定顺序

- 判定顺序是「显式 Deny 优先 → 桶策略 Allow → ACL Allow → 默认拒绝」，任何一步命中 Deny 就直接结束，其余放行全部作废。
- 桶策略里的 `Principal: "*"` 表示匿名，等价于不带任何签名；`Principal` 写成具体账号或角色 ARN 时，匿名请求必然 `AccessDenied`。
- `s3:GetObject` 的资源是对象级 `arn:aws:s3:::桶名/*`，`s3:ListBucket` 的资源是桶级 `arn:aws:s3:::桶名`（不带 `/*`），写错层级是最常见的「授了权却列不出」原因：

```
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": ["s3:GetObject"],
    "Resource": "arn:aws:s3:::backup/*"
  }]
}
```

- `s3:ListBucket` 之外还有 `s3:ListBucketVersions`，开版本控制的桶即使禁了前者，后者仍可能泄露全部历史键名与删除标记。
- 对象 ACL 走 `x-amz-acl: public-read`，但它只对「能改 ACL 的请求者」生效；写对象时要同时具备 `s3:PutObject` 与 `s3:PutObjectAcl`，缺一个会回 `AccessDenied` 而不是静默忽略。
- 匿名 `HEAD`/`GET` 已删除的对象返回 404 还是 `AccessDenied`，是判断「删了但版本还在」的快捷信号：带上 `versionId` 参数再取一次即可恢复历史内容。
- MinIO 默认拒绝 `public-read` 之类桶级 ACL 语义，只认桶策略；S3 上则两者并存，同一套 payload 在两边结果可能相反，不要跨实现套结论。

### 5. STS 临时凭据与角色链

- 临时凭据是三件套：`AccessKeyId`（前缀通常是 `ASIA`）、`SecretAccessKey`、`SessionToken`；三者必须同时使用，缺 token 会报 `InvalidClientTokenId` 一类错误。
- 预签名里临时凭据表现为查询串多一个 `X-Amz-Security-Token`，它和签名绑死，改一个字节即失效。
- `AssumeRole` 走已签名的 STS 请求，`AssumeRoleWithWebIdentity` 走 OIDC 令牌、不需要先有凭据，靶场里常见于 CI 配置泄露后的接管路径。
- `sts:GetCallerIdentity` 不需要任何权限即可调用，是验证一组凭据是否有效、属于哪个账号的最省事探针，也不会在目标审计里留下高危动作。
- 角色信任策略的 `Condition` 是提权点：`sts:ExternalId` 未校验可实现混淆代理，`aws:PrincipalArn` 配通配则任意同账号主体都能代入。
- 角色链每次再代入都会把会话时长压到上限 1 小时，且不能无限链式代入；遇到「刚拿到就过期」多半是链式代入而非凭据有误。
- 拿到临时凭据后先 `GetCallerIdentity` 定身份，再按策略反查可用动作，最后才决定是直读桶还是继续往下代入角色。
- 会话策略（inline session policy）只能收窄角色权限、不能放大，遇到「角色明明给了权限却做不了」先查是否被会话策略截断。
- 长期 IAM 用户密钥能签出 7 天链接，临时凭据只能签到会话结束，预签名链接的实际有效期是两者取小。
- `AssumeRoleWithWebIdentity` 若漏检 OIDC 令牌的 `aud` 与 `sub`，任何能签发同类 JWT 的来源都换得到目标角色。
- 角色链每次再代入都会把会话压到上限 1 小时，跨账号链式代入到期更快，长流程要提前规划刷新点。
- 反查权限优先用 `list-attached-role-policies` 与 `get-role`，比逐个动作盲试安全，也不会触发大量拒绝告警。

### 6. 收尾：从链接反推到写入落地

- 第一步永远是解析：从预签名 URL 里抠出桶名、键名、区域、AccessKeyId，再据 path-style 判断真实端点，拿到这四项就等于拿到了地图。
- 第二步是列举：先匿名 LIST，再带签名 LIST，两者失败率不同；`ListBucket` 被禁时改用 `ListBucketVersions` 或按前缀字典爆破。
- 第三步是定向下载：备份文件、`.aws/credentials`、`terraform.tfstate`、`docker/config.json`、`.git/config`、CI 变量导出文件，这几类几乎必含更高权限凭据。
- 第四步是写入落地：桶被当静态站点托管时写 `index.html` 得同源存储型 XSS；被函数计算挂载时写函数代码得 RCE；被 CDN 回源时写文件可投毒已发布资源。
- 第五步是横向：拿文件里的新凭据回到 STS 或再签一次预签名，把权限边界往外推一环，直到触到目标 flag 所在的桶或服务。
- 全程注意副作用：写对象会覆盖线上资源、删除会产生版本标记，能在副本桶或新键名上验证就不要动原对象。
- 键名规律比字典更重要：备份桶多是「日期/服务/文件名」三段式，先爆目录层再进文件层，命中率远高于纯字典。
- 对象元数据 `x-amz-meta-*` 常存构建号、提交哈希、内网地址，读头信息就能拿到下一步线索，不必先下载内容。
- 桶的静态站点配置能直接看出索引文档与错误文档路径，是判断「写入后能否被浏览」的最短路径。
- 写入前先确认键是否已存在，覆盖线上文件会破坏环境；优先写带随机后缀的新键，再决定是否替换。
- 下载大文件前用 `HEAD` 看 `Content-Length`，避免拉爆环境或触发流量告警，先取一小段 `Range` 验证内容类型。
- 拿到 `.aws/credentials` 后不要立刻做全权限动作，先按最小权限试一次，确认凭据归属与剩余有效期再扩大。
- 收尾要区分「读到 flag」与「能写 flag」：要求写入落地的题目，写完还得验证匿名可访问路径真的生效。

## 攻击链与解题流程

### Step 1：解构预签名 URL，确定作用域与端点

**目的**：把 URL 拆成可操作的四元组（桶、键、区域、凭据），并判断 path-style 与 virtual-hosted-style，避免后续所有请求因风格错误而一律 `SignatureDoesNotMatch`。
**命令**：`python3 -c "import urllib.parse as u;q=u.parse_qs(u.urlsplit(URL).query);print(q['X-Amz-Credential'][0]);print(q.get('X-Amz-SignedHeaders'));print(q.get('X-Amz-Expires'))"`
**失败分支**：若签名段解不出 `X-Amz-Credential`，说明是 SigV2（只有 `AWSAccessKeyId` 与 `Signature`）或自研实现，改按 SigV2 的「签名只覆盖 CanonicalizedResource + Expires」规则重推。

### Step 2：本地重算签名，标定被签字段集合

**目的**：确认规范串里到底放了哪些字段，把「可改」与「不可改」划清，而不是靠逐个试错。
**命令**：`aws s3 presign s3://BUCKET/KEY --expires-in 3600 --endpoint-url ENDPOINT` 与自己手算的规范串做 diff，逐字段比对。
**失败分支**：若两边都算不出匹配值，检查是否漏了 `X-Amz-Security-Token`、是否对键名做了二次编码、是否把 `+` 当成空格，这三处占错误来源的绝大多数。

### Step 3：判定匿名能力与策略边界

**目的**：把「策略公开」与「预签名有效」区分开，决定后续是绕过签名还是绕过策略。
**命令**：`curl -s "ENDPOINT/BUCKET?list-type=2"`、`curl -s -I "ENDPOINT/BUCKET/KEY"`、`curl -s "ENDPOINT/BUCKET?versions"`
**失败分支**：三者全 `AccessDenied` 时不要立刻放弃，改用预签名链接本身做 GET 验证签名是否有效；再换 `HEAD`、带 `Range` 头、换区域重试，某些实现只在特定方法上做策略评估。

### Step 4：用未签字段提权（改方法、改路径、改 Host）

**目的**：在签名通过的前提下扩大可操作范围，读到策略本不允许的对象或写入新对象。
**命令**：`curl -s -X PUT --data-binary @index.html "PRESIGNED_URL"` 验证方法未签；再用 `公开前缀/../私有键` 验证路径未归一化。
**失败分支**：若改方法后回 `SignatureDoesNotMatch`，说明该方法被显式纳入签名，转攻查询串注入与响应头覆盖参数；若路径变体全部失效，说明前置组件已归一化路径，改从 Host 与端口侧找转发缺口。

### Step 5：下载敏感对象并写入落地

**目的**：把读权限转成凭据，把写权限转成可执行/可渲染的落地物。
**命令**：`aws s3 cp s3://BUCKET/terraform.tfstate - --endpoint-url ENDPOINT`；写入用 `aws s3 cp index.html s3://BUCKET/index.html --acl public-read`
**失败分支**：`PutObject` 成功但 `PutObjectAcl` 失败时，对象存在却不可匿名读，改用桶策略允许的前缀写、或改走 `POST` 表单上传接口；对象写入后取不到内容时，检查是否被 CDN 缓存或版本控制指向旧版本。

## 常见变体与绕过

- **仅签 host 的预签名**：签名段只有 `X-Amz-SignedHeaders=host`，方法与 body 全自由；判据是同一链接改 PUT 后仍返回 200 而非 `SignatureDoesNotMatch`。
- **路径穿越绕策略**：规范串不归一化而路由归一化，用 `../` 让策略匹配公开前缀、实际读取私有键；判据是同一对象用直连路径 403、用穿越路径 200。
- **编码歧义绕过**：`%2e%2e%2f`、双重编码、`+` 与 `%20` 在不同层解码次数不同；判据是响应里出现的对象键与请求键不一致。
- **查询串参数注入**：实现只校验白名单参数，追加 `response-content-type=text/html` 把对象渲染成页面；判据是响应头 `Content-Type` 被请求参数改写。
- **MinIO Console 默认凭据**：9001 上 `minioadmin:minioadmin` 直接登入并下发 JWT；判据是 `/api/v1/login` 返回 `token` 字段而非错误码。
- **STS 令牌回填**：从泄露的 CI 变量或 `.aws/credentials` 取到三件套后重签请求；判据是 `GetCallerIdentity` 返回目标账号而非调用方账号。
- **版本控制取回已删对象**：`DELETE` 只产生删除标记，带 `versionId` 仍可读；判据是普通 GET 404 而带版本参数 200，且响应含 `x-amz-delete-marker`。
- **桶策略前缀混淆**：`Resource` 写成 `arn:aws:s3:::桶名/public*` 时，`public2`、`public-backup` 一并匹配；判据是列举出策略本不该覆盖的桶内前缀。

## 工具与脚本模板

    - `aws s3 presign`：按给定密钥生成预签名链接，用于对照服务端行为，关键是 `--endpoint-url` 必须指向 MinIO 而非公网。
    - `aws s3api get-bucket-policy --bucket B`：直接读桶策略 JSON，判断匿名 Principal 与资源层级。
    - `aws s3api get-bucket-acl --bucket B`：区分「策略授权」与「ACL 授权」，两者在 MinIO 与 S3 上语义不同。
    - `aws sts get-caller-identity`：零权限探针，验证临时凭据三件套是否有效及归属账号。
    - `aws s3api list-object-versions --bucket B`：绕过 `ListBucket` 被禁的限制，拿历史键名与删除标记。
    - `aws s3api get-bucket-website --bucket B`：读静态站点索引与错误文档配置，判断写入后能否被直接浏览。
    - `mc alias set local ENDPOINT KEY SECRET`：MinIO 客户端，`mc ls --recursive` 与 `mc admin info` 一条命令覆盖列举与探测。
    - `curl -s "ENDPOINT/BUCKET?list-type=2&prefix=x"`：不依赖 SDK 的最小列举，便于手工改参数做差分。
    - `ffuf -u "ENDPOINT/BUCKET/FUZZ" -w keys.txt -mc 200,403`：键名爆破，403 也是有效信号（存在但无权）。
    - `rclone lsf :s3: --s3-endpoint ENDPOINT --s3-provider Minio`：跨实现列举，对分页与大桶更稳。
    - `docker run -p 9000:9000 -p 9001:9001 minio/minio server /data`：本地起同版本靶场，复现签名行为再回到目标。
    - 自写脚本按 Step 2 的规范串规则重算签名，把每个候选字段单独置空做差分，一次定位被签集合。

```python
# 手算 SigV4 预签名：先拼规范串，再四级 HMAC，最易错的是查询串排序与 URI 编码
import hashlib, hmac, urllib.parse as up
q = sorted(f"{up.quote(k, safe='-_.~')}={up.quote(v, safe='-_.~')}" for k, v in params.items())
canonical = "\n".join([method, uri, "&".join(q), f"host:{host}\n", "host", "UNSIGNED-PAYLOAD"])
scope = f"{date}/{region}/s3/aws4_request"
sts = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canonical.encode()).hexdigest()])
k = hmac.new(("AWS4" + secret).encode(), date.encode(), hashlib.sha256).digest()
for part in (region, "s3", "aws4_request"):
    k = hmac.new(k, part.encode(), hashlib.sha256).digest()
print(hmac.new(k, sts.encode(), hashlib.sha256).hexdigest())
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 改一个参数就 `SignatureDoesNotMatch` | 该字段在 `X-Amz-SignedHeaders` 或查询串内 | 先本地重算定位被签集合，只改集合外字段 |
| 预签名 GET 正常，PUT 报 `AccessDenied` | 方法未签但策略未授 `s3:PutObject` | 区分签名错误与策略拒绝，转查桶策略资源层级 |
| 桶策略给了 `GetObject` 仍列不出对象 | `ListBucket` 是桶级资源且未授权 | 补 `arn:aws:s3:::桶名` 的 `s3:ListBucket`，或改爆破键名 |
| MinIO 上 `public-read` ACL 不生效 | MinIO 只认桶策略，不实现桶级 ACL 语义 | 改用 `mc anonymous set download` 或写桶策略 JSON |
| 临时凭据报 `InvalidClientTokenId` | 三件套只用了两件，或缺 `SessionToken` | 请求头与查询串同时带上安全令牌，注意签名绑定 |
| 写入成功但匿名读 404 | 对象写入被版本控制或 CDN 缓存遮蔽 | 带 `versionId` 取，或检查 CDN 缓存键与回源路径 |

- 验证：本地重算的签名与服务端一致（返回 200）才算「读懂了规范串」，不一致时先怀疑编码而非密钥。
- 验证：同一链接仅改方法后由 200 变 `SignatureDoesNotMatch`，才能确认方法确实被签，否则不能断言未签。
- 验证：`GetCallerIdentity` 返回的账号与预期不同，说明凭据已被角色链替换，后续所有策略判定都要按新身份重算。
- 验证：匿名 `HEAD` 与带签名 `GET` 对同一对象结果不同，才证明「签名有效但策略拒绝」而非「签名无效」。
- 验证：写入后立刻用不同 `versionId` 读回内容，确认落地的就是你写的那一版，排除缓存与版本干扰。

## 进阶方向

- S3 规范串「不归一化路径」与前置反代归一化的组合，能否构造出对策略与路由双向隐藏的路径，需要按具体反代（Nginx、Envoy、Traefik）逐一验证其归一化时机。
- 各家 S3 兼容实现对未知查询参数的处理差异，是否普遍存在「校验白名单、执行全量」的错位，可用同一 payload 打一轮横向对比。
- `STREAMING-UNSIGNED-PAYLOAD-TRAILER` 的 trailer 校验缺失，能否做出「校验和通过但内容不同」的对象，从而污染下游构建产物。
- MinIO Console 的 JWT 是否校验签发者与受众，能否用同一密钥跨实例伪造，或从 9000 侧凭据直接换出 Console 令牌。
- STS 角色信任策略中 `sts:ExternalId` 与 `aws:PrincipalArn` 的组合条件，哪些写法会退化成任意同账号主体可代入。
- 桶策略 `Resource` 用前缀通配（`public*`）时的匹配边界，能否用相邻桶名或键名前缀越界命中。
- 对象锁（Object Lock）与保留期的组合下，写入后既不能删也不能改，这类桶是否仍能通过版本层写入实现投毒。
- 预签名链接被打进前端包或移动端产物时，如何从打包结果与 Source Map 里批量提取未过期链接并统计覆盖面。

## 参考来源

- AWS Signature Version 4 签名规范：规范请求、待签字符串与派生密钥
- AWS S3 桶策略与 ACL 文档：资源层级、Principal 与显式 Deny 语义
- AWS STS 临时安全凭据文档：AssumeRole 系列、会话时长与角色链限制
- MinIO 服务端 API 文档：S3 兼容范围、健康检查与管理接口
- MinIO Console API 说明：登录接口、JWT 会话与管理路由
- OWASP 云存储安全测试指南：匿名访问、策略配置错误与版本泄露
