---
title: "CTF Web - TeamCity CI：鉴权绕过、RPC 调用与构建链投毒"
categories: ["web"]
topics:
  - "TeamCity REST 与 RPC 端点的鉴权判定"
  - "路径规范化绕过与 super user token 滥用"
  - "构建配置注入到命令执行"
  - "CI 凭据泄露与被污染制品"
signals:
  - "响应头含 TeamCity-Node-Id 或页面出现 /profile.html 登录入口"
  - "访问 /app/rest/server 返回 version 与 buildNumber 字段"
  - "存在 /app/rest/users 或 /admin/admin.html 且返回非 401"
  - "TFS/VCS root 中出现带 token 的 clone URL"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - TeamCity CI：鉴权绕过、RPC 调用与构建链投毒

> **适用版本**：TeamCity 8.x–2023.11.3（CVE-2024-27198/27199 影响区间），修复线为 2023.11.4 与 2024.03.2 之后
> **最后更新**：2026-12-10
> **覆盖**：REST 指纹与权限模型、匿名与 guest 权限、双 cookie 会话、路径规范化绕过、super user token、buildType 注入到 agent 执行、artifact 与凭据泄露、审计与加固
> **参考**：TeamCity REST API 文档、TeamCity 安全公告、Tomcat URI 归一化规范、OWASP 访问控制测试指南、PortSwigger 路径混淆研究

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

先给判读句：

- 先分清 TeamCity 与 Jenkins：TeamCity 的 REST 前缀是 `/app/rest/`，登录页是 `/profile.html`，响应头几乎必带 `TeamCity-Node-Id`。
- 版本是第一决策点：`/app/rest/server` 的 `buildNumber` 落在 2023.11.3 及之前，优先试 servlet 路径绕过而不是爆破。
- 看得到登录页不等于没有入口：先枚举 `/app/rest/server`、`/app/rest/builds?count=1`、`/app/rest/users` 三个匿名面，再决定路线。
- 进后台之后真正的目标是 buildType 与 VCS root：能改它们就等于能在 agent 上执行，flag 常出现在这一步之后。
- 全程区分 401 / 403 / 302 / 404：401 是过滤器拦下，404 是 servlet 没接这个路径，302 多为反代归一化后重写。
- 若 `TeamCity-Node-Id` 被反代剥掉，改看 `/app/rest/server` 的 JSON 体与 `Set-Cookie` 里的 `TCSESSIONID` 命名来判断。

逐条信号：

- 看到 `TeamCity-Node-Id` 说明前面是单节点 TeamCity，下一步查 `/app/rest/server` 的 `version` 与 `buildNumber`，并确认 `/app/rest/builds?count=1` 是否匿名可读。
- 看到 `/app/rest/server` 返回 `version` 与 `buildNumber`，说明 REST 层匿名可达，下一步用同一会话请求 `/app/rest/users`，比对 status 与返回体里的 `count` 字段。
- 看到 `/app/rest/users` 或 `/admin/admin.html` 返回非 401，说明鉴权链已有缺口，下一步确认返回体 `role` 是否含 `SYSTEM_ADMIN`，以及能否 `POST` 新建用户。
- 看到 VCS root 的 clone URL 里带 `x-access-token`、`oauth2:`、`gitlab-ci-token`，说明凭据以明文存在配置里，下一步读 `/app/rest/vcs-roots` 与构建日志里的 `git clone` 行。

## 核心知识点

### 1. TeamCity 结构与权限模型

- 组件拓扑：server 负责 UI、REST 与调度，agent 负责真正执行，数据库存构建历史，前端通常还有一层 nginx 反代。
- REST 根前缀是 `/app/rest/`，走 HTTP Basic 时换成 `/httpAuth/app/rest/`；两个前缀的过滤器配置并不完全一致。
- 登录相关路径：`/profile.html` 是登录后主页，`/login.html` 是表单登录页，`/httpAuth/` 接受 Basic 认证。
- `/app/rest/server` 返回 `version`、`versionMajor`、`versionMinor`、`buildNumber`、`internalId`、`startTime`、`currentTime`，是最稳的指纹端点。
- `/app/rest/builds` 与 `/app/rest/buildTypes` 是构建维度，`/app/rest/projects` 是工程维度，`/app/rest/vcs-roots` 是凭据维度。
- `/app/rest/users` 与 `/app/rest/users/<id>/roles` 是权限维度，需要 SYSTEM_ADMIN 或对应 project 的 admin 才能读。
- `/app/agents` 是 agent 管理页面而不是 REST，`/app/rest/agents` 才是 REST；两者权限模型不同，实战里极易混淆。
- 权限模型三级：System Admin 全局、Project Admin 限单 project、Viewer 只读，另有 AGENT_MANAGER 只管 agent 生命周期。
- 一处 REST 是否可读，取决于 endpoint 声明的 permission 与目标对象所属 project，而与 URL 的深浅层次无关。
- 匿名访问由 Administration → Authentication 的 "Enable guest access" 控制，开启后 guest 属于 All Users 组并继承该组权限。
- 会话载体：表单登录发 `TCSESSIONID`，勾选 remember me 再发 `RememberMe`；Basic 认证完全不走 cookie。
- 版本对不上的常见原因：反代缓存了 `/app/rest/server`，或 HA 多节点返回了不同的 `TeamCity-Node-Id`。
- 单节点判据：`TeamCity-Node-Id` 固定且 `/app/rest/server/nodes` 不存在，说明是单节点部署。
- 常被忽略的端点：`/app/rest/server/backup`、`/admin/diagnostic.jsp`、`/app/rest/debug/` 前缀下的诊断资源。
- 权限提升的常见起点不是 users 而是 buildTypes：Project Admin 就能改 settings，进而把代码落到 agent。
- 405 也有信息量：说明路径被 servlet 接收但方法不对，比 404 更接近可控。
- 记牢状态语义：401 过滤器拦下，403 放行但权限不足，404 servlet 没接，302 是反代或登录跳转。
- 攻击面排序：匿名 REST 可读、已知版本绕过、弱口令与默认 token、构建链注入、制品供应链投毒。

### 2. 鉴权绕过：路径规范化与双 cookie

- 绕过本质是让"过滤器看到的路径"与"servlet 实际路由的路径"变成两个不同字符串。
- Tomcat 先按 `;` 切出 path parameter 再归一化 `..`，而 TeamCity 的过滤器正则常在切分之前就匹配了前缀。
- 常见形态：`/app/rest/..;/admin/admin.html`、`/app/rest/%2e%2e/admin/admin.html`、`/app/rest/..%2fadmin/admin.html`。
- 双写编码：`%252e%252e` 经反代解码一次落到 Tomcat 是 `%2e%2e`，再解一次才是 `..`。
- 反斜杠变体：`/app/rest/..\admin\admin.html` 在 Windows 部署或 IIS 前置时会被当作分隔符。
- 多余斜杠：`//app//rest//..//admin` 依赖反代的 `merge_slashes` 行为，nginx 默认会合并。
- CVE-2024-27198/27199 的入口是 `/app/` 的 servlet 路径判断，并不是密码学或会话校验被攻破。
- 其效果是"认证被跳过"：请求被判为不受保护路径，却仍路由到受保护的 controller，因此能创建管理员 token 或调 RPC。
- 所以修复版本修的是路径判定逻辑，而不是加密算法，升级到 2023.11.4 或 2024.03.2 之后才真正消掉。
- `TCSESSIONID` 与 `RememberMe` 是两套独立凭据，退出登录只清前者时后者仍可恢复会话。
- 测绕过时两条 cookie 都要带上；测失效时两条都要删，否则会把 remember token 误当成绕过成功。
- guest 匿名与路径绕过是两条独立路线：guest 给低权限只读，绕过给高权限端点可达。
- `/httpAuth/app/rest/users` 与 `/app/rest/users` 的判定可能不同，两边都打一次能省很多时间。
- 判定必须关重定向：`curl -i` 看 302 的 `Location` 是 `/login.html` 还是目标页本身。
- 本地必须加 `--path-as-is`，否则 curl 自己就把 `..` 归一化掉，测出来的永远是原路径。
- 反代差异矩阵：nginx 合并斜杠、Apache 需 `AllowEncodedSlashes`、IIS 会双解码、Cloudflare 归一化后再转发。
- 命中判据不能只看 200：要 200 加响应体含目标页独有片段，再加 `Content-Length` 量级一致。
- 布尔探测：同一变体分别打 `/app/rest/users` 与 `/app/rest/projects`，前者 200 后者 401 说明权限层仍在、缺口在路径。
- 批量扫描时用 `-fs` 按响应体长过滤，否则会把登录页和 404 页一起当成命中。

### 3. super user token：来源与用法

- super user token 是 server 侧的"上帝凭据"，用于启动、维护以及忘记管理员密码时恢复访问。
- 存放位置：TeamCity data dir 下的 `config/superUserToken` 文件，或环境变量 `TEAMCITY_SERVER_SUPER_USER_TOKEN`。
- 用法一：请求头 `X-TC-SUPER-USER-TOKEN: <token>`，服务端识别后直接把请求当 system admin 处理。
- 用法二：`Authorization: Bearer <token>`，部分版本对两种形式都认，哪一个通取决于版本与端点。
- 拿到后第一个请求打 `GET /app/rest/users`，返回体 `count` 与 `user` 数组即证明身份已是 system admin。
- 第二个请求打 `/app/rest/users/tokens`，确认能否给任意用户签发长期 token，这一步决定能否持久化。
- 造后门：`POST /app/rest/users` 建一个带 `SYSTEM_ADMIN` 角色的用户，之后用普通会话操作，减少 header 留痕。
- token 泄露面：`teamcity-server.log` 启动行、`teamcity-agent.log`、Docker Compose 的 `environment`、K8s Secret 挂载文件。
- 备份包同样是泄露面：`/app/rest/server/backup` 产出的 zip 里常带 `config/` 目录与 token 文件。
- 启动脚本 `runAll.sh`、`teamcity-server.sh` 若用 `-D` 传入 token，会出现在 `ps` 输出与容器 inspect 结果里。
- 有效性判定：401 说明 token 被轮换或复制时带了尾部换行；200 且能读到 users 才算真正打通。
- token 不会出现在 `/app/rest/server` 的正常字段里，别在那里浪费时间找。
- 与绕过链的关系：路径绕过的最终目的常常就是"够到" `/app/rest/users/tokens` 这类本需 admin 的端点。
- 与 CTF 的关系：题目若给了一段随机长串，先试这个头，再试 Bearer，最后再当普通密码试。
- 痕迹控制：用后不要建同名用户，token 签发在审计日志里是独立的一类事件。
- 加固：token 文件权限 600、不进镜像层、不写日志、按周期轮换。
- 加固：把环境变量形式改为挂载文件，避免 `docker inspect` 与 `ps` 直接读出明文。
- 排错：token 长度通常固定，复制时被终端折行截断是最常见的 401 原因。

### 4. 构建配置注入到 agent 命令执行

- 起点是 buildType：`/app/rest/buildTypes/<id>` 给出 `id`、`name`、`project`、`settings`、`parameters`。
- 参数面：`/app/rest/buildTypes/<id>/parameters` 返回 `property` 数组，`name` 形如 `env.FOO`、`system.BAR`、`teamcity.X`。
- 改参数用 `POST` 同路径，body 是 `<property name="env.FOO" value="..."/>` 这样的 XML 或等价 JSON。
- settings 面：`/app/rest/buildTypes/<id>/settings/<setting-name>`，能改 runner、trigger、依赖关系与 clean checkout。
- Kotlin DSL：仓库里的 `settings.kts` 与 `build.kts` 由 server 侧编译，改仓库即改构建定义。
- 因此"能 push 到被 checkout 的仓库"等价于"能改构建"，比直接改 settings 更隐蔽。
- Command Line runner 的关键字段就是脚本内容；模板里一旦拼接了参数，注入点随之出现。
- 典型注入形态：`./build.sh ${env.VERSION}`、`eval "$CMD"`、未加引号的变量展开。
- 完整链路：Project Admin 加一个 Command Line 步骤，`POST /app/rest/buildQueue` 触发，agent 执行，日志回读。
- 队列请求体最小形态是 `{"buildType":{"id":"<id>"}}`，可附 `properties` 覆盖本次构建的参数。
- agent 上值得读的：`buildAgent.properties`（含 agent 授权）、`teamcity.agent.work.dir`、`~/.ssh`、`~/.docker/config.json`。
- agent 常挂 docker socket 或 CI 凭据，容器内拿到 `id` 之后一般还能继续横向。
- VCS root 面：`/app/rest/vcs-roots/<id>` 的 `properties` 含 `url`、`user`、`pass`，改它即可让下次 checkout 拉攻击者仓库。
- 投毒仓库里 `pom.xml`、`build.gradle`、`package.json` 的 postinstall、`Makefile` 默认目标都会在构建机执行。
- 触发方式还有 VCS trigger：往被监视分支 push 一下就自动构建，连 queue 请求都不用发。
- 隐蔽做法是改 settings、触发一次、立刻还原，日志里只留一次异常构建。
- 权限边界：Project Admin 只能改本 project 的 buildType，跨 project 需要 System Admin。
- 失败常见原因：agent 全部 offline、pool 不匹配、buildType 被 pause、artifact 依赖缺失。
- 回读日志：`/app/rest/builds/<id>/log` 流式读，UI 侧等价入口是 `/viewLog.html?buildId=<id>`。

### 5. 凭据、日志与制品

- 制品端点：`/app/rest/builds/<id>/artifacts/content/<path>` 读单个文件，`artifacts/children/<path>` 列目录。
- `children` 返回 `name`、`size`、`modificationTime`，是逐层遍历的入口，不要一上来就猜完整路径。
- 常见可读文件：`.env`、`appsettings.json`、`config.php`、`id_rsa`、`*.pem`，以及打包产物里的硬编码 key。
- 日志端点：`/app/rest/builds/<id>/log`，UI 侧是 `/viewLog.html?buildId=<id>`。
- 掩码机制只作用于被声明为 password 类型的参数，`echo $SECRET` 打到 stdout 的明文不会自动替换。
- 典型泄露行：`docker login -u x -p <token>`、`curl -H "Authorization: Bearer ..."`、`git clone` 里的 `user:token@host`。
- `parameters` 里的 password 值可能是 `credentialsJSON:<uuid>` 引用，明文还要再从 credentials 存储取。
- 所以"参数里看不出密码"不等于没有密码，要顺着 `credentialsJSON` 的 id 继续找。
- agent 日志同样有料：`teamcity-agent.log`、`build.log`、`teamcity-build.log` 里常有完整命令行与 env 输出。
- env dump 往往一步到位：`printenv`、`set`、`Get-ChildItem Env:` 的输出会直接写进构建日志。
- 制品投毒回流：构建产物进 Nexus/Artifactory 后，下游部署拉到的就是被替换过的包。
- 判定污染范围：`/app/rest/builds?locator=buildType:<id>,count:100` 拉全部构建，再比对产物 hash 与 `modificationTime`。
- 若只有 artifact 访问权，优先找 `Dockerfile`、`docker-compose.yml`、部署 yaml 里的镜像名与 secret 名。
- 制品里的 `*.jar` 与 `*.war` 可反编译找硬编码凭据，`*.js.map` 可还原前端配置。
- 时间线技巧：先用 `modificationTime` 定位"被改过的那一次构建"，再只看那一次的日志。
- 加固：artifact 签名校验、clean checkout、secret 统一走 credentialsJSON、构建日志关闭命令回显。
- 加固：把 `teamcity.*` 日志级别从 DEBUG 降回 INFO，DEBUG 会打印完整请求头。
- 链路闭合判据：能在 artifact 里读到与 `parameters` 同名的 secret，才算这条利用链走完。

### 6. 判据与加固

- 判据一：`/app/rest/server` 200、`/app/rest/builds` 200、`/app/rest/users` 401，说明 guest 开着但只读，路线是 token 或绕过。
- 判据二：`/app/rest/users` 匿名 401、带上 `X-TC-SUPER-USER-TOKEN` 后 200，说明 token 有效且匿名面未开。
- 判据三：同一资源原路径 401、路径变体 200，说明存在规范化绕过，记下变体形状以便复现。
- 判据四：能改 buildType 但 `POST /app/rest/buildQueue` 返回 400，去查 `buildType.paused` 与 agent 可用性。
- 版本线：2023.11.4 与 2024.03.2 是 CVE-2024-27198/27199 的修复版本，低于此线才考虑该族绕过。
- 配置项 `restrict-blank-password-login=true` 阻止空密码登录，这是老版本最常见的白给入口。
- 关闭匿名：取消 "Enable guest access"，同时检查 All Users 组是否仍被授予 project 可见性。
- token 加固：`X-TC-SUPER-USER-TOKEN` 只允许本地维护脚本使用，日志级别禁止 DEBUG。
- 反代加固：在 nginx 层直接拒绝含 `..`、`%2e`、`;` 的 `/app/` 请求，不要只依赖 TeamCity 自身判定。
- agent 加固：只允许出站到 server 的 8111 与 9090，禁止直连内网数据库与制品库。
- 审计：`audit.log` 关注 `buildType.settings.update`、`user.create`、`user.token.create`、`vcsRoot.update` 四类事件。
- 检测规则：60 秒内同一来源出现 3 种以上路径变体，直接告警。
- 检测规则：非工作时间 `POST /app/rest/buildQueue` 且该 buildType 刚被改过，高优先级处置。
- 恢复顺序：先轮换 super user token，再换所有 VCS 与 registry 凭据，最后清理新增用户与构建步骤。
- 只在 server 侧打补丁不够：agent 上的凭据与制品库里的包都要按已泄露处理。
- 取证：先保留 `/app/rest/builds/<id>/log`、`audit.log`、`teamcity-server.log` 三份，再动手清理。
- 复盘要点：入口是匿名面还是路径绕过，决定影响面大小与修复动作，两者不能混为一谈。
- 最小可用加固：升级、关匿名、禁空密码、token 不入日志，四项覆盖绝大多数 CTF 与实战场景。

## 攻击链与解题流程

### Step 1：指纹与版本锁定

**目的**：确认目标是 TeamCity 并锁定 `buildNumber`，决定走路径绕过还是走配置面。
**命令**：`curl -is $TC/app/rest/server | head -20`，同时看响应头里的 `TeamCity-Node-Id`。
**失败分支**：返回登录页 HTML 时改打 `/login.html` 与 `/app/rest/server?fields=version`，仍不行就用静态资源 hash 对版本。

### Step 2：枚举匿名面与权限

**目的**：摸清 guest 能读到哪一层，确定是"只读泄露"还是"已经越权"。
**命令**：`for p in builds?count=1 buildTypes projects users vcs-roots agents; do curl -s -o /dev/null -w "$p %{http_code}\n" -b ck.txt "$TC/app/rest/$p"; done`
**失败分支**：全部 401 时先建一个会话拿 `TCSESSIONID`，再带 cookie 重放；仍 401 则转 Step 3 试路径变体。

### Step 3：路径变体或 super user token

**目的**：拿到能读 `/app/rest/users` 的身份，这是后续所有操作的前置条件。
**命令**：`curl -is --path-as-is -b ck.txt "$TC/app/rest/..;/admin/admin.html" | head -5`，并对照 `-H "X-TC-SUPER-USER-TOKEN: $T"` 的返回。
**失败分支**：变体全 302 到 `login.html` 时说明反代先归一化了，改直连后端端口或换 `%252e` 双写再试。

### Step 4：改 buildType 落命令到 agent

**目的**：把"能改配置"变成"能在 agent 上执行"，用于读 env、凭据与内网资源。
**命令**：`curl -s -X POST -H "Content-Type: application/xml" --data @step.xml "$TC/app/rest/buildTypes/<id>/steps"` 后 `POST /app/rest/buildQueue`。
**失败分支**：构建一直排队时查 `/app/rest/agents?locator=connected:true`，指定 `pool` 或换一个未被 pause 的 buildType。

### Step 5：回收凭据、制品与 flag

**目的**：从日志、artifact 与 VCS root 中提取 secret，并确认污染范围。
**命令**：`curl -s "$TC/app/rest/builds/<id>/log" | grep -iE "token|password|secret"`，再遍历 `artifacts/children/`。
**失败分支**：日志被掩码时改读 `teamcity-agent.log` 与 artifact 里的 `.env`，或从 `parameters` 的 `credentialsJSON` 引用继续追。

## 常见变体与绕过

- **双写编码**：`%252e%252e` 经反代解一次、Tomcat 再解一次，判据是原始路径 401 而双写变体 200 且体长正常。
- **分号参数**：`/app/rest/..;/admin/admin.html` 把 `;` 之后当 path parameter，判据是 `;jsessionid=x` 形态同样生效。
- **静态前缀伪装**：`/app/rest/../../../admin/admin.html` 让过滤器认为仍在受控前缀内，判据是响应体与 `/admin/admin.html` 一致。
- **尾部斜杠与大小写**：`/app/REST/users/`、`/app/rest/users/` 走不同路由分支，判据是 301 之后最终返回体与权限结果不一致。
- **绝对 URI 请求行**：请求行里带 host 前缀时部分反代按不同规则路由，判据是同一资源返回体与原请求等价。
- **guest 会话降级**：先访问 `/profile.html` 建 `TCSESSIONID` 再带 cookie 打 REST，判据是未登录 cookie 也能读 `/app/rest/builds`。
- **RememberMe 残留**：清掉 `TCSESSIONID` 仍可读，说明 remember token 未撤销，判据是清 cookie 后重现会话。
- **端点别名**：`/httpAuth/app/rest/users` 与 `/app/rest/users` 判定不同，判据是两者 status 一个 200 一个 401。

## 工具与脚本模板

- **指纹、枚举与路径变体**
    - `curl`：所有 REST 交互，`-is` 保留响应头，`-b/-c` 管 cookie，`--path-as-is` 关掉本地 `..` 归一化。
    - `ffuf` / `feroxbuster`：枚举 `/app/rest/*` 与路径变体，`-mc all -fs` 按体长过滤登录页。
    - `Burp Suite Repeater`：手改路径编码，关闭 "Normalize path" 与自动重定向。
    - `nuclei`：TeamCity 指纹与已知绕过模板，`-tags teamcity` 快速过一遍。
    - `jq`：解析 `/app/rest/server`、`/app/rest/users` 的返回体，`-r '.version'` 取版本。
    - `python requests`：脚本化变体 fuzz，`allow_redirects=False` 保留 302 原始响应。
    - `nc` / `socat`：直连 8111 绕过反代归一化，验证路径变体时最可靠的一条链路。
- **构建链与凭据回收**
    - `git`：克隆投毒仓库并验证 `build.kts` 是否被 server 编译生效。
    - `docker`：本地起 server 与 agent 复现，挂载 data dir 后可直接读 `config/superUserToken`。
    - `mitmproxy`：观察 agent 与 server 之间的 RPC 与凭据传递。
    - `grep`：在 `teamcity-*.log` 里搜 `super user token`、`docker login`、`git clone`。

```bash
for p in "/app/rest/..;/admin/admin.html" "/app/rest/%2e%2e/admin/admin.html" \
         "/app/rest/..%2fadmin/admin.html" "/app/rest/%252e%252e/admin/admin.html"; do
  code=$(curl -s -o /tmp/body -w '%{http_code}' --path-as-is -b ck.txt "$TC$p")
  len=$(wc -c < /tmp/body)
  echo "$code $len $p"
done
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `/app/rest/users` 一直 401 但 `/app/rest/server` 200 | guest 只放开了 server 与 builds，users 需 SYSTEM_ADMIN | 先找 super user token 或走路径绕过，不要死磕爆破 |
| 变体 302 到 `/login.html` 就判定失败 | 反代先归一化并重定向，请求没到 Tomcat | 加 `--path-as-is`，或直连后端 8111 端口 |
| 改了 buildType 但构建永远排队 | agent 全部 offline、pool 不匹配或 buildType 被 pause | 先查 `agents?locator=connected:true`，再指定 pool |
| 日志里 secret 显示成星号就放弃 | 只有标记为 password 的参数被掩码，env 回显不掩码 | 改看 `docker login`、`git clone` 原始命令行与 agent 日志 |
| 拿到 token 但 `X-TC-SUPER-USER-TOKEN` 返回 401 | token 复制时多了换行或被轮换 | 用 `tr -d '\n'` 清尾，并核对 token 文件的 mtime |
| 制品 404 但 children 列表里确实有 | `artifacts/content` 需要完整相对路径 | 先逐层读 `artifacts/children/` 取 `name` 再拼接 |

- 验证：`/app/rest/server` 的 `buildNumber` 要与 `/login.html` 页脚版本一致，才认定版本判断可靠。
- 验证：绕过成功的判据是 200 加响应体含目标页独有 DOM 片段，而不是仅凭状态码。
- 验证：命令执行的判据是 `id`/`whoami` 的输出出现在 `/app/rest/builds/<id>/log` 里，而不是"构建成功"。
- 验证：凭据有效性用最小请求确认（`GET /app/rest/users?count=1`），不要在刚拿到 token 就做写操作。
- 验证：路径变体在"反代直连"与"经反代"两条链路上各测一次，结论一致才写进报告。

## 进阶方向

- TeamCity 的 RPC 层与 REST 层在权限判定上的差异在哪里，`/app/rpc/` 是否复用同一过滤器。
- `credentialsJSON` 的加密存储与 server 侧主密钥来源，备份包能否离线解出明文。
- `settings.kts` 与 `build.kts` 在 server 侧如何编译，能否在编译期就执行代码而不必等构建。
- agent 在 Windows 与 Linux 上的执行差异，`teamcity.agent.jvm.user` 与 sandbox 配置如何影响落地方式。
- 反代归一化对照矩阵：nginx、Apache、IIS、Cloudflare 对 `..;/`、`%2e`、`%00` 的处理差异。
- `audit.log` 的字段结构与保留策略，如何构造"改完即还原"的低痕迹链路。
- 从 TeamCity 到 Nexus 的 promotion 流程中哪一步可插入制品替换，供应链视角的风险点。
- `buildQueue` 与 locator 语法的解析边界，能否用 locator 注入跨 project 读取构建与参数。

## 参考来源

- JetBrains TeamCity 官方文档：REST API 参考与权限模型章节
- JetBrains TeamCity 安全公告：2024 年 3 月的认证绕过与远程代码执行修复说明
- JetBrains TeamCity 官方文档：Super User 账号与 token 管理
- Apache Tomcat 官方文档：URI 归一化与路径参数处理
- OWASP Web Security Testing Guide：访问控制与路径遍历测试方法
- PortSwigger Research：路径混淆与访问控制绕过技术
