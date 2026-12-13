---
title: "CTF Web - 堡垒机 JumpServer：未授权接口、Token 伪造与资产横向"
categories: ["web"]
topics:
  - "JumpServer API 路由与未授权接口"
  - "JWT/会话 Token 伪造与越权"
  - "连接组件 koko/lion 的协议与命令执行"
  - "从堡垒机到内网资产的信任链"
signals:
  - "响应头或页面出现 JumpServer 字样、/api/v1/ 前缀与 /core/auth/login/ 端点"
  - "访问 /api/v1/settings/public/ 返回 VERSION 与 LICENSE 字段"
  - "存在 2222(Koko SSH)/8080(Koko HTTP)/8081(Magnus) 端口"
  - "Cookie 中出现 sessionid 且 JWT 由 HS256 签发"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - 堡垒机 JumpServer：未授权接口、Token 伪造与资产横向

> **适用版本**：JumpServer v2.24 起的 core/koko/lion/magnus 四组件架构，实战集中在 v3.x 与 v4.x，v5.x 的路由前缀与前端路径需现场复核
> **最后更新**：2026-12-10
> **覆盖**：组件与端口测绘、鉴权与组织隔离、JWT 与 SECRET_KEY 伪造、未授权接口族枚举、koko/lion 连接协议与命令过滤绕过、资产凭据到内网与云接管
> **参考**：JumpServer 官方文档、JumpServer 源码权限类、koko/lion 协议说明、OWASP JWT 测试指南、DRF 权限文档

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

判读顺序先看入口再看组件，堡垒机题的突破口几乎总在"谁没加认证"和"谁信任了上游传来的 token"。

- 登录页是 `/core/auth/login/`、静态资源全在 `/static/` 下，基本可判定 core 前端，而不是自研后台。
- 匿名能读 `/api/v1/settings/public/` 并拿到 `VERSION` 与 `LICENSE`，说明公开配置接口没做鉴权，版本可直接定点。
- 登录响应同时回 `Set-Cookie: sessionid=` 和一个长 token，说明会话是 Django session 与 DRF token 双轨，两条路都能打。
- 2222 端口回 `SSH-2.0-Go` 横幅，说明 koko 把 SSH 代理直接暴露，攻击面从 Web 转到连接组件。
- 多组织部署里 `X-JMS-ORG` 决定数据边界，同一个 token 换组织头后响应变化，就是隔离失效的第一现场。

- 看到 `/api/v1/` 前缀与 `/core/auth/login/` 同时存在：说明是 JumpServer core，下一步查 `/api/v1/settings/public/` 拿精确版本。
- 看到 `VERSION` 与 `LICENSE` 字段：说明匿名可读配置，下一步对照该版本的路由表找漏加权限的 action。
- 看到 2222、8080、8081 端口组合：说明 koko 与 lion（有的部署里 8081 是 magnus）都在，下一步用 `ssh -p 2222` 和 `/koko/` 反代各试一次。
- 看到 `sessionid` 加 HS256 JWT：说明签名密钥很可能就是 `SECRET_KEY`，下一步 base64url 解码载荷并做字典爆破。

补测清单按序执行，不必全做，命中哪条就走哪条：

- 判读时先分清 Web 面与连接面：Web 面决定能不能读配置和资产，连接面决定能不能真正落到资产上。
- 匿名探测只打三个前缀：`/api/v1/settings/public/`、`/api/v1/health/`、`/api/v1/authentication/`，先确认哪些没鉴权。
- 有 2222 就先 `ssh -p 2222` 试弱口令，koko 的 banner 与错误提示会告诉你用户是否存在。
- 看到 `X-JMS-ORG` 就记下来，后面每个请求都按原值与改值各发一次，对比响应差异。
- `/static/` 下 js 文件名带版本 hash 时，可反推 core 的版本区间，比猜路由快。
- 任何 200 响应都要看 body 是 HTML 还是 JSON，SPA 回 200 不代表接口真实存在。
- 拿不到版本时用路由差分：401、403、405 的分布本身就是版本指纹。

## 核心知识点

### 1. 架构与端口

- core：Django + DRF 单体，API 前缀 `/api/v1/`，前端路由 `/core/`，健康检查 `/api/v1/health/`（老版本是 `/api/health/`）。
- koko：Go 写的 SSH/SFTP/Web Terminal 代理，宿主 2222 是 SSH 跳板，WebSocket 由 core 反代到 `/koko/`，容器内 HTTP 监听 5000，compose 常把它映射成 8080。
- lion：RDP/VNC 代理，compose 常映射 8081，WebSocket 前缀 `/lion/`，提供剪贴板与磁盘映射通道。
- magnus：数据库代理，compose 常映射 8082，转发 MySQL/Oracle 协议，连接凭据同样由 core 下发。
- razor：新版 RDP 代理，承接 lion 的部分职责，识别时以 `/razor/` 前缀和端口并存判断。
- celery：作业中心与 ansible 的异步执行器，broker 在 Redis，任务参数与结果落库，`/api/v1/ops/` 是唯一入口。
- 存储：PostgreSQL/MySQL 存资产、账号、会话索引，Redis 存缓存与队列，会话录像默认落在 `/opt/jumpserver/data/media/`。
- nginx：80/443 统一入口，按 location 分流 `/api/`、`/core/`、`/koko/`、`/lion/`、`/static/`，反代层是否二次鉴权决定未授权面大小。
- 版本判读优先级：公开配置的 `VERSION` > `/static/` 下带 hash 的 js 文件名 > koko/lion 的二进制横幅。
- 同机部署时组件端口往往是"容器内监听 + 宿主映射"两套数字，报端口前先用横幅确认进程身份，别把映射端口当协议端口。
- 端口矩阵速记：core 8080、koko 2222 与 5000、lion 8081、magnus 8082，razor 与 lion 常并存，用 `/razor/` 前缀区分。
- 健康检查返回的是组件的存活 JSON，能区分反代 502 与 core 正常两种"打不开"。
- 前端路由与 API 分离：`/core/auth/login/` 直接请求回 HTML，`/api/v1/` 回 JSON，DRF 的 404 body 是 `{"detail":...}`，可用来判断路由是否存在。
- 信任关系：koko、lion 把用户身份与资产 id 打包成 token 交给 core 校验，等于下游替上游做鉴权，token 就是信任传递的载体。
- 数据面：资产账号的 secret 由 `SECRET_KEY` 派生的密钥加密，拿到它既能伪造 token 也能解 secret，一把钥匙开两把锁。
- 扫描注意：koko 的 2222 与系统 sshd 的 22 容易混，`SSH-2.0-Go` 横幅才是 koko。
- 部署形态：all-in-one 常把 8080 与 2222 一起暴露，分布式 compose 则按组件拆端口，暴露面完全不同。

### 2. 鉴权模型

- 登录接口 `POST /api/v1/authentication/auth/`，body 为 `{"username","password"}`，成功返回 `token` 与 `user`，并 `Set-Cookie: sessionid=...`。
- 两种凭据等价：`Cookie: sessionid=` 或 `Authorization: Bearer <token>`；部分版本还认 `X-JMS-TOKEN`，测试时三种都带一遍。
- `X-JMS-ORG` 头切换组织上下文，值可以是组织 id 或组织名；缺省用用户的 default org，前端切组织时必带。
- RBAC 四类角色：系统管理员（全量）、组织管理员（本组织内全量）、审计员（只读审计与会话录像）、普通用户（只能连被授权的资产）。
- 权限类按 action 粒度声明：`IsAuthenticated`、`IsValidUser`、`IsOrgAdmin`、`IsSuperUser`，同一个 ViewSet 的 list 与 retrieve 可能用不同类。
- 越权高发点：只校验登录不校验对象归属；`?org=` 查询参数覆盖请求头；序列化器按 id 直查而不加 org 过滤。
- 登录失败响应有差异（用户不存在、密码错、被锁定），无速率限制时可直接枚举账号再撞库。
- MFA 未强制时密码即可登录；强制 MFA 时优先看 `/api/v1/authentication/mfa/` 系列是否有跳过分支。
- 会话固定：登录前后 `sessionid` 不变说明没调 `cycle_key`，可预置 cookie 诱导管理员登录后复用。
- 审计员角色常被忽视：只读权限也能读全部会话录像与命令记录，本身就是情报面。
- 登录返回的凭据形态随版本不同：老版本是 40 位十六进制的 DRF Token（存库、可吊销），新版本是 JWT（只验签、登出无效）。
- `/api/v1/users/profile/` 是身份判定的黄金端点，返回当前用户 id、角色、所属组织列表，伪造 token 后第一个打它。
- 组织切换的真实请求通常带 `X-JMS-ORG` 重新拉一次 profile 或 org 列表，看响应里的 org 字段是否跟着变。
- 组织管理员能给自己加资产授权，越权一旦成功就顺手把权限持久化，别只读一次就走。
- `/api/v1/settings/public/` 里的 `SECURITY_*` 开关会暴露密码策略与锁定阈值，决定撞库节奏。
- 前端路由守卫不等于后端校验，直接请求 API 才是判据，history 路由可以绕过。
- 常见误判：401 是未认证，403 是已认证但无权限；把 403 当"没戏"会漏掉整片越权面。

### 3. Token 与签名

- 组件间通信用 JWT：koko、lion、magnus 连 core 时带 `Authorization: Bearer <jwt>`，算法 HS256，密钥就是 core 的 `SECRET_KEY`。
- `SECRET_KEY` 来源三类：`config.yml` 的 `SECRET_KEY` 字段、环境变量 `SECRET_KEY`、安装脚本随机生成；示例配置与老镜像存在固定弱值。
- 拿到 `SECRET_KEY` 后可自签任意用户的 token，直接打 `/api/v1/users/profile/` 验证身份是否被接受。
- 载荷常见字段：`exp`、`type`（koko/lion/magnus）、`user`、`user_id`、`asset`、`system_user`、`org`；`type` 决定 core 按哪个组件的密钥与校验分支处理。
- 过期校验缺失、`exp` 可为负、或只校验签名不校验 `type`，都会让 token 变成长期万能票。
- 刷新接口随版本变化（`/api/v1/authentication/token/refresh/` 一类），旧 token 换新 token 时不查吊销状态，登出就形同虚设。
- 判据：解出第三段、改 `user_id` 重签，profile 从 403 变 200，才证明签名可控；只是 200 可能是网关放行。
- 爆破：`jwt_tool` 字典模式或 `hashcat -m 16500` 打 HS256，弱密钥通常几秒出结果；RS256 则转找公钥混淆或算法降级。
- header 里的 `alg` 改成 `none` 或 `HS256` 若被直接采信，就是算法混淆；先解 header 再决定打哪条。
- HS256 与 RS256 混用时，把公钥当 HMAC 密钥是经典混淆路线，只暴露公钥的部署同样中招。
- `SECRET_KEY` 与 `BOOTSTRAP_TOKEN` 是两把不同的钥匙：前者签 JWT 与加密 secret，后者只用于组件注册。
- 配置泄露优先翻 `/opt/jumpserver/config/config.txt`、compose 的 environment 段、镜像层里的示例配置。
- 备份与日志同样值钱：安装目录的 `.bak`、`/tmp` 下的导出文件常有明文密钥与旧口令。
- JWT 无状态，改密码不会让旧 token 失效，只能靠短 `exp` 与黑名单，抓到 token 就能长期用。
- 同一 token 在 `Authorization` 与 Cookie 两种携带方式下结果不同，说明中间件只检查了其中一条。
- `exp` 按本地时间而非 UTC 校验时，时区差能让已过期 token 复活，测试时把时间往前挪一天再试。

### 4. 未授权/越权接口族

- `/api/v1/settings/public/` 是 AllowAny，泄露 `VERSION`、`LICENSE`（社区版/企业版）、开启的认证方式与是否强制 MFA。
- `/api/v1/health/` 同样匿名可读，返回组件存活状态，可用来判断 core 与 celery 是否健康、是否值得继续打。
- `/api/v1/authentication/` 下登录、MFA、密码重置、connection-token 各自声明权限，重置流程是最常见的漏加认证点。
- `/api/v1/terminal/` 覆盖组件注册、会话、命令记录、任务；`components/` 与 `terminal/` 的权限声明经常不一致。
- `/api/v1/assets/` 覆盖资产、节点、网关、平台、系统用户；list 要认证，retrieve 有时只按主键取对象。
- `/api/v1/accounts/` 是资产账号与密钥，最敏感；越权读到 `secret` 字段等于直接拿到横向凭据。
- `/api/v1/perms/` 是用户与资产的授权关系，普通用户能读自己的，改 id 往往能读别人的。
- 枚举方法：先拿版本，再对照该版本路由表，对 `/api/v1/` 下的名词做匿名 GET/POST 差分，记录 200/401/403/405 四态。
- 判据：匿名 200 且 body 是含 `id`/`name` 的数组即未授权；匿名 403 但换 token 200 即越权；405 说明路由存在、方法不对，是继续枚举的信号。
- CVE-2023-42820 的影响面：2.24–2.28.18 与 3.0.0–3.6.4 的密码重置流程把随机数种子暴露给 API，攻击者可重放或推算验证码，在不知道原密码的情况下重置任意本地账号（含管理员）；2.28.19 与 3.6.5 修复，已开 MFA 或走非本地认证的用户不受影响。它说明"认证流程里的随机性缺陷"和"忘记加认证"是同一类设计问题的两面。
- 路由字典的三个来源：前端 js 里出现的 API 字符串、DRF router 的注册名、相邻版本升级 diff 里新增的 action。
- `OPTIONS` 请求有时回 `Allow` 头，能直接列出可用方法，比盲扫省一半请求。
- `/api/v1/terminal/components/` 的注册接口用 `BOOTSTRAP_TOKEN` 认证，泄露即可注册假组件进集群。
- 分页参数 `limit` 调到几千可能触发全量序列化，等于一次拖库，先从 `assets` 与 `accounts` 试。
- 导出接口（资产导出、账号导出一类）常漏对象级校验，是稳定的越权出口。
- 判据：同一资源 list 回 403、detail 回 200，就是对象级校验缺失；反过来是列表过滤不严。
- 报错信息也会泄露：DRF 的 `detail` 与调试页的模型名、字段名，能帮构造精确的越权 id。

### 5. 连接组件

- koko SSH 入口：`ssh -p 2222 <user>@<host>`，登录后按提示选资产；直连模式把资产与系统用户编码进用户名，行为随版本不同。
- Web 终端：先向 core 申请 connection-token，再连 `wss://<host>/koko/ws/terminal/?token=<jwt>`，首帧 `TERMINAL_INIT` 带行列数，之后 `TERMINAL_DATA` 双向转发。
- token 载荷决定落到哪台资产、用哪个 `system_user`；token 由 core 签发且短时效，服务端应在建连时复核用户对该资产的授权。
- 重放与改包：token 未绑定会话、或建连时不复核 `asset`/`system_user`，同一 token 可连开多会话，改字段即可横向到未授权资产。
- `CommandFilterACL` 按正则匹配用户提交的整行命令，命中则阻断并写 `Command` 记录；只覆盖交互式命令行，不覆盖文件传输与图形通道。
- 绕过思路：`;`、`&&`、`|` 拼接，`$IFS` 分隔，`$'\x63\x61\x74'` 编码，`sh -c "$(echo ... | base64 -d)"`，反引号命令替换。
- 进入交互程序后过滤失效：`vim` 里 `:!sh`、`python -c`、`awk 'BEGIN{system(...)}'`、`less` 的 `!` 逃逸，都是"先过检查再起 shell"。
- 粗糙正则还能被大小写、全角字符、制表符插入、别名与函数覆盖绕过；过滤规则越依赖字符串匹配越容易失效。
- lion 的 RDP 通道：`/lion/` WebSocket 转发 RDP 帧，剪贴板双向同步，磁盘映射可把文件直接写进资产，完全绕开命令过滤。
- magnus 的数据库通道：拿到 token 后直连 8082 即可以资产账号执行 SQL，命令过滤与 shell 审计都不适用。
- koko 的会话状态机：建连、选资产、认证、起 shell 四段各有独立超时，卡住时先看首帧回包而不是重试。
- WebSocket 鉴权位置决定重放面：token 在 query 里会被访问日志与 Referer 带走，在首帧 body 里则只能靠抓包。
- 录像与命令采集在 koko 侧完成，绕开 koko 直连资产（例如内网直达 22）不会留下任何记录。
- `CommandFilterACL` 绑定在 system_user 上，换一个没绑过滤规则的系统用户就是最省事的绕过。
- 正则绕过细节：`cat` 可写成 `c\at`、`ca""t`、`$'ca\t'`，`/bin/cat` 与 `cat` 的规则往往只覆盖一个。
- 危险命令黑名单通常只列 `rm`、`shutdown`、`mkfs`，用 `busybox`、`find -exec`、`xargs` 可以等价替代。
- lion 的剪贴板是双向的：既能把本地文件送进资产，也能把资产上的敏感文件带回本地。

### 6. 横向路线

- 第一步永远是资产清单：`/api/v1/perms/users/<id>/assets/` 给自己权限内的资产，`/api/v1/assets/assets/` 给全量（需相应权限）。
- 凭据获取看 `/api/v1/accounts/accounts/` 的 `secret` 字段与 `/api/v1/assets/system-users/` 的密钥，接口会解密后返回。
- 用 system_user 落地：core 签发 connection-token，koko 或 lion 建会话，成功后就是资产上的 shell 或桌面。
- 批量执行走作业中心：`/api/v1/ops/playbooks/` 与 `/api/v1/ops/jobs/` 把命令下发到成批资产，模板参数拼接是历史 RCE 类漏洞的根因。
- ansible 通道 `/api/v1/ops/ansible/` 的 ad-hoc 与 playbook 执行等价于批量远程命令，权限够就是一次打穿整个资产组。
- 痕迹面：`Session`、`Command`、`Replay` 三类记录加操作日志，删除需要管理员权限；普通用户只能靠少执行交互命令来减少留痕。
- 云接管：资产里存有云账号 AK/SK 时，`/api/v1/xpack/cloud/` 的同步任务会回填云主机，拿到密钥即可直接调云 API。
- 完整升级链：堡垒机自身凭据泄露（配置文件、环境变量、备份）→ 拿 `SECRET_KEY` → 伪造管理员 → 读全部资产账号 → 云账号接管。
- 资产节点树 `/api/v1/assets/nodes/` 就是内网分区图，树形结构能反推网段划分与关键节点。
- 网关资产（gateway）是跳板中的跳板，`/api/v1/assets/gateways/` 列出来后可直接作为下一跳。
- 平台与协议决定落地方式：`/api/v1/assets/platforms/` 的 `protocols` 字段说明该资产走 SSH、RDP 还是数据库代理。
- 同一资产常有多个 system_user，权限差别很大，优先挑 root、Administrator 与带 sudo 的账号。
- 授权关系反查看 `/api/v1/perms/asset-permissions/`，它回答"谁能连谁"，用来找高价值目标。
- 战果固化比一次性命令更值：写 key、加账号、加计划任务，失联后还能回去。
- 横向优先级：先打存有云凭据的资产，再打域控与数据库，最后才是普通业务主机。
- 收尾要清理自己新建的账号、上传的文件与改过的配置，蓝队按时间线倒查时这些就是证据。

## 攻击链与解题流程

五个步骤按"先确认身份、再拿凭据、最后落地"排列，任何一步拿到管理员等价物都可以直接跳到 Step 4。
每步只给最小验证动作，失败分支写的是"这一步不通时该换哪个面"，不要在同一条路上反复重试。

### Step 1：指纹与版本定位

**目的**：确认目标是 JumpServer 并拿到精确版本，决定后续用哪套路由字典。
**命令**：`curl -s target/api/v1/settings/public/`，再 `curl -sI target/core/auth/login/` 看前端与反代路径。
**失败分支**：404 时改试 `/api/health/`、`/api/v1/health/` 与根路径跳转；被 WAF 拦就换 Host/UA，或直接连 2222 用 koko 横幅确认组件。

### Step 2：认证面枚举

**目的**：找出未授权接口、可枚举账号与弱口令入口。
**命令**：对 `/api/v1/authentication/auth/` POST 常见口令；对 `/api/v1/users/`、`/api/v1/assets/` 做匿名 GET 并记录状态码。
**失败分支**：全 403 说明网关统一鉴权，转 Step 3 打 token 面；有验证码或 MFA 就先看 `/api/v1/authentication/mfa/` 是否有跳过分支。

### Step 3：Token 与密钥面

**目的**：拿到 `SECRET_KEY` 或有效 token，伪造管理员身份。
**命令**：`jwt_tool <token> -C -d dict.txt` 爆破 HS256；同时翻 `config.yml`、环境变量、备份包找 `SECRET_KEY`。
**失败分支**：爆破失败转 RS256 公钥混淆与算法降级；签名不可控就改打会话固定与密码重置（CVE-2023-42820 一类）。

### Step 4：越权读资产与凭据

**目的**：用管理员身份或组织越权拿资产清单与账号密码。
**命令**：`GET /api/v1/assets/assets/`、`GET /api/v1/accounts/accounts/`、`GET /api/v1/perms/users/1/assets/`。
**失败分支**：被 org 隔离挡住就换 `X-JMS-ORG` 试其他组织 id；`secret` 解不开就改走连接组件，让 core 自己解密下发。

### Step 5：连接组件落地与横向

**目的**：通过 koko、lion、magnus 在资产上执行命令，扩大战果到内网或云。
**命令**：`ssh -p 2222 user@target`，或在 Web 端连 `wss://target/koko/ws/terminal/?token=...` 建会话。
**失败分支**：命令被过滤就换编码、子 shell、SFTP、剪贴板或数据库代理；2222 不通就走 core 反代 `/koko/`。

五步走完仍未落地时，回退到 Step 1 重新确认版本：多数"打不动"是版本判断错了，2.x、3.x、4.x 的路由与参数差异很大。
每一步的请求与响应都要留档，尤其是 401/403 的分布，写报告时它们就是权限模型的分析证据。

## 常见变体与绕过

- **公开配置接口版本泄露**：`/api/v1/settings/public/` 无鉴权返回版本与授权信息，判据是匿名 GET 200 且 body 含 `VERSION`、`LICENSE`。
- **X-JMS-ORG 组织越权**：只改组织头或 `?org=` 就能读到别的组织数据，判据是同一 token 换 org 后列表内容变化。
- **SECRET_KEY 弱默认**：示例配置或镜像沿用固定密钥，HS256 可离线爆破或直接自签，判据是自签 token 打 profile 返回 200。
- **会话固定**：登录前后 `sessionid` 不变，可预置 cookie 等管理员登录后复用，判据是登录响应没有新的 `Set-Cookie`。
- **命令过滤编码绕过**：`$'\x..'`、base64、`$IFS` 让正则匹配不到真实命令，判据是 `Command` 记录里存的是编码串而非明文。
- **SFTP 与剪贴板旁路**：koko 的文件传输、lion 的剪贴板与磁盘映射不经过 `CommandFilterACL`，判据是文件落地但命令记录为空。
- **作业中心模板注入**：playbook 变量拼进 shell 或 ansible 模板导致批量 RCE，判据是任务参数里出现 `{{ }}` 或被直接拼进命令行。
- **审计记录清理**：删 `Session`、`Replay` 记录掩盖痕迹，判据是审计页会话数少于实际建连数。

## 工具与脚本模板

    - `nmap -p 80,443,2222,8080,8081,8082 -sV`：先确认 core 与三个连接组件的暴露面。
    - `curl -s target/api/v1/settings/public/`：匿名读版本与授权信息，最小的信息收集动作。
    - `curl -sI target/core/auth/login/`：确认 core 前端与反代路径是否被改写。
    - `ssh -p 2222 user@target`：koko SSH 入口，验证是否直通资产选择菜单。
    - `websocat -H "Cookie: sessionid=..." wss://target/koko/ws/terminal/?token=...`：手工建终端会话，观察首帧结构。
    - `jwt_tool <token> -T`：解码载荷，看 `user`、`asset`、`system_user`、`exp` 是否可改。
    - `jwt_tool <token> -C -d dict.txt`：HS256 密钥字典爆破，配合 `-p` 指定位置。
    - `hashcat -m 16500 jwt.txt dict.txt`：GPU 批量爆破 JWT 密钥。
    - `ffuf -u target/api/v1/FUZZ -w routes.txt -mc 200,401,403,405`：路由差分，405 也是有效信号。
    - `curl -s -X OPTIONS -i target/api/v1/assets/assets/`：看 `Allow` 头，快速判断可用方法与路由是否存在。
    - 自写脚本遍历 `/api/v1/perms/users/<id>/assets/` 的 id 段，比对不同 org 下的返回集合找越权。
    - 对两个相邻版本的路由表做 diff，新增或改过权限类的 action 就是优先攻击面。

```python
import jwt, time
payload = {"exp": int(time.time()) + 86400, "type": "koko",
           "user": "admin", "user_id": 1, "asset": "1", "system_user": "1"}
print(jwt.encode(payload, SECRET_KEY, algorithm="HS256"))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 匿名访问 `/api/v1/settings/public/` 也返回 403 | 网关层统一鉴权或 IP 白名单 | 换内网源地址，或走 2222 端口确认 koko 是否独立鉴权 |
| 登录成功但后续接口全 401 | token 放 body 未带 Cookie，或漏了组织头 | 同时带 `sessionid` 与 `Authorization`，必要时补 `X-JMS-ORG` |
| `jwt_tool` 爆破不出密钥 | 版本用 RS256，或每实例随机生成 `SECRET_KEY` | 转读配置文件与备份，或改打密码重置与会话固定 |
| koko 2222 连上但没有资产可选 | 用户无授权，或 token 未带 `asset` | 先查 `/api/v1/perms/users/<id>/assets/` 补齐授权关系 |
| 命令被拦截但 SFTP 传输成功 | `CommandFilterACL` 只覆盖交互命令 | 改用文件传输、剪贴板、数据库代理旁路 |
| 删了会话但审计里仍有记录 | 录像与命令记录分表存储且异步落库 | 同时清 `Session`、`Command`、`Replay` 与 celery 任务 |

- 验证：匿名 GET profile 返回 401、带伪造 token 返回 200，才证明签名可控而非网关放行。
- 验证：换 org 头后列表 id 集合变化，且这些 id 在原 org 下不可见，才算组织越权。
- 验证：`Command` 记录里出现你执行的明文命令说明过滤未命中，记录为空但命令生效说明走了旁路。
- 验证：同一 connection-token 连开两次会话都成功，才算 token 可重放。
- 验证：删除后重新拉 `/api/v1/audits/` 确认记录数下降，不要只看前端缓存。

## 进阶方向

- 组件注册接口 `/api/v1/terminal/components/` 的 `BOOTSTRAP_TOKEN` 若可复用，能否伪造 koko 心跳把恶意组件注册进集群。
- koko 的 WebSocket 在 `TERMINAL_INIT` 之后是否有未校验的 resize、ping 帧可注入，从而绕过服务端会话状态机。
- lion 的磁盘映射通道能否直接写 `~/.ssh/authorized_keys`，完成不经过命令过滤的持久化。
- magnus 对 MySQL 握手的处理是否存在协议降级，能否用伪造 token 直连而不经 core 授权。
- 作业中心 Celery 任务的参数序列化格式（pickle 还是 json）决定注入面，值得逐版本对比。
- 对接 LDAP、Radius、OAuth2 时 `/api/v1/authentication/` 的回调是否校验 state，账号绑定是否存在越权。
- 云同步（xpack）的 AK/SK 存储位置与解密路径，决定"堡垒机到云接管"的最短路径。
- 审计日志异步落库窗口：断网或杀 celery 能否让一次操作只留下一半记录。

## 参考来源

- JumpServer 官方文档：组件架构、端口与部署说明
- JumpServer 源码中 `apps/authentication`、`apps/terminal`、`apps/assets` 的权限类实现
- koko 与 lion 仓库的 WebSocket 协议、连接参数与命令过滤说明
- OWASP JWT 安全测试指南：算法混淆与密钥强度
- Django REST Framework 认证与权限文档
- CVE-2023-42820 公开分析：密码重置流程的随机性缺陷
