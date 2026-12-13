---
title: "CTF Web - Argo CD 与 GitOps：匿名开关、仓库凭据与 AppProject 越权"
categories: ["web"]
topics:
  - "Argo CD API 与 UI 端点、匿名访问开关"
  - "repository/appproject/application 三类对象的 RBAC 越权"
  - "Git 仓库凭据、Helm values 与 kustomize 的注入面"
  - "从 CI 到集群的凭据链与 kubeconfig 落点"
signals:
  - "页面出现 argocd 的 /api/v1/session 与 /api/v1/applications，或 UI 静态资源带 Argo CD 版本"
  - "响应 JSON 里 applications 的 spec.source.repoURL 可写，或 /api/v1/repositories 返回带 username 的条目"
  - "server 端返回 argocd.argoproj.io/rbac-... 错误码 7/8，或 dex 登录页出现 connectors"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Web - Argo CD 与 GitOps：匿名开关、仓库凭据与 AppProject 越权

> **适用版本**：Argo CD v2.4–v2.13（gRPC-gateway 与 RBAC 模型在这段区间稳定）、Kubernetes 1.21+、Helm 3.x、Kustomize 4.x
> **最后更新**：2026-12-10
> **覆盖**：端点与版本指纹、匿名访问开关、本地账号与 token、policy.csv 越权、Application source 注入、仓库凭据与 AppProject 白名单、sync 落地点与集群提权
> **参考**：Argo CD RBAC Configuration、Argo CD Anonymous Access、Kubernetes RBAC Authorization、Helm Chart Template Guide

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

- Argo CD 的暴露面几乎全部收在 `/api/v1/*` 这套 gRPC-gateway 上，UI 只是它的薄壳。
- 是否「匿名可读」由 `argocd-cm` 的 `users.anonymous.enabled` 与 `policy.default` 共同决定，二者缺一不可。
- 越权的分水岭不在「能不能登录」，而在「能不能 `update` 或 `override` 一个 Application」。
- 一旦 `spec.source` 可写，问题就从 Web 越权升级为集群内的命令执行。
- 版本号本身价值有限，但它决定了匿名开关的默认值与 RBAC 拒绝时的错误码形状。
- 所有判断都先走只读端点，把「能读什么」和「能写什么」分开确认，再决定打哪条链。

看到 `/api/v1/session` 与 `/api/v1/applications` 都返回 200，说明匿名读已开，下一步查 `policy.default` 落到哪个 role。
看到 applications JSON 里 `spec.source.repoURL` 可写，说明 `update`/`override` 在手，下一步构造指向内网或 `file://` 的 source。
看到 `argocd.argoproj.io/rbac-...` 或 gRPC 码 7/8，说明身份已被识别但策略拒绝，下一步换 subject（匿名、低权账号）复测同一请求。
看到 dex 登录页与 `connectors` 列表，说明认证外置到 IdP，下一步找 `groups` claim 如何映射到 `scopes` 与默认 role。

| 端点 | 默认鉴权 | 用途 |
| --- | --- | --- |
| `/api/version` | 匿名 | 版本与可达性 |
| `/api/v1/session` | 匿名 | 换取 token |
| `/api/v1/applications` | RBAC | 读应用与 source |
| `/api/v1/repositories` | RBAC | 仓库凭据面 |
| `/api/v1/projects` | RBAC | 白名单本体 |

## 核心知识点

### 1. 端点与版本

- `/api/v1/session` 是本地登录入口，POST body `{"username":"admin","password":"..."}`，成功返回 `{"token":"..."}`，失败 401。
- `/api/version` 通常匿名可读，返回 `{"Version":"v2.9.x"}`，用来判断匿名开关的默认形态。
- `/api/v1/applications` 列出全部 Application，含 `spec.source`、`status.sync`、`status.health`，是最有价值的只读端点。
- `/api/v1/repositories` 返回仓库条目，字段有 `repo`、`username`、`type`（git/helm）、`connectionState`。
- `/api/v1/projects` 对应 AppProject，`spec.sourceRepos` 与 `spec.destinations` 就是白名单本体。
- `/api/v1/settings` 常需登录，但泄露 `uiCssURL`、`dexConfig`、`appLabelKey` 时信息量很大。
- `/api/v1/account` 与 `/api/v1/account/{name}/token` 暴露账号列表与 token 签发面。
- `/auth/login` 走 dex 的 OAuth2 流程，`/auth/callback` 回跳；出现 dex 说明认证外置到 IdP。
- `/api/v1/stream/applications` 是 Server-Sent Events 版本，字段比列表接口更全。
- `/api/v1/applications/{name}/resource-tree` 常被忽略，能直接枚举工作负载与 Secret 名称。
- `/api/badge`、`/metrics` 是无鉴权侧信道，后者带 `argocd_app_info{name=...}` 标签。
- 匿名开关在 `argocd-cm`：`users.anonymous.enabled: "true"`，只打开这一项不会自动获得权限。
- 真正的授权来自 `policy.default`（如 `role:readonly`），匿名身份被当作 `system:anonymous` 匹配它。
- gRPC-gateway 把 `/api/v1/*` 映射到 `ApplicationService`，所以 REST 权限与 gRPC 权限完全等价。
- UI 静态资源 `/static/js/main.*.js` 里能抓到版本、feature flag 与是否渲染登录框。
- `/apidocs` 与 `/swagger-ui` 在部分版本开放，可直接拿到完整端点表，省去猜路径。
- 判断组合：`/api/version` 通 + `/api/v1/applications` 200 即匿名可读；只 version 通则只是部分匿名。
- 路径前缀常被反代改写成 `/argocd/...`，404 时优先换前缀而不是换目标。

### 2. 认证

- 本地唯一内置账号是 `admin`，密码哈希存在 `argocd-secret` 的 `admin.password`（bcrypt）。
- 同一 secret 里的 `admin.passwordMtime` 必须一起改，否则启动逻辑会用旧时间戳回填旧哈希。
- `accounts.<name>.enabled: "true"` 在 `argocd-cm` 里开启额外本地账号，默认全部关闭。
- `accounts.<name>.capabilities: [apiKey, login]` 决定该账号能否签发 token 或直接登录 UI。
- token 是 HS256 的 JWT，payload 含 `iss: argocd`、`sub: admin`、`iat`、`exp`，默认 24h。
- 签名密钥是 `argocd-secret` 的 `server.secretkey`，泄露即可离线伪造任意 `sub` 的 token。
- 客户端可用 `Authorization: Bearer <token>`，也可用 `argocd.token` 的 cookie 或同名 header。
- 部分反代只透传 cookie 而丢弃 `Authorization`，所以两种都要发一遍再判断。
- `argocd login --auth-token` 与 CI 的 `ARGOCD_AUTH_TOKEN` 是常见落点，token 会留在配置目录或环境变量。
- `argocd account generate-token --account <name>` 生成长期 token，审计里常表现为无 `iat` 的旧格式。
- 服务端校验只做签名与 `exp`，不维护吊销列表，改密码不会立刻失效已签发 token。
- dex 模式下 `accounts.*` 基本失效，身份由 IdP 的 `groups` claim 经 `scopes` 映射到 RBAC。
- `admin.enabled: "false"` 只关 UI 登录，`argocd` CLI 的 token 路径与网关不受影响。
- 登录失败文案在部分版本区分「用户不存在」与「密码错误」，可用来枚举账号名。
- Helm chart 默认注出的 `argocd-secret` 常为固定值，是弱口令之外的第二条路。
- `argocd-secret` 里的 `dex.config`、`oidc.config` 泄露后可直接接管外部 IdP 的 client。
- token 的 `sub` 若是 group 形式（如 `groups:team-a`），伪造时要比对 `scopes` 的取值。
- 记住 Argo 的认证只管「你是谁」，授权全在下一节的 `policy.csv`，两者不要混谈。

### 3. RBAC

- `argocd-rbac-cm` 的 `policy.csv` 是唯一策略源，行格式 `p, <subject>, <resource>, <action>, <object>, <effect>`。
- 例子 `p, role:dev, applications, get, default/*, allow` 表示 dev 可读 default 项目下全部应用。
- `g, <user>, <role>` 做用户绑定，`g, <group>, <role>` 做组绑定，两者可混用。
- `scopes` 默认 `[groups]`，决定 JWT 的哪个 claim 参与匹配；改成 `[email]` 会让既有 group 策略全部失效。
- `deny` 优先于 `allow`：同一 subject 上先看有没有 `deny` 命中，再谈 `allow`。
- 资源粒度含 `applications`、`applicationsets`、`clusters`、`projects`、`repositories`、`certificates`、`accounts`、`logs`、`exec`。
- 动作粒度含 `get`、`create`、`update`、`delete`、`sync`、`override`、`action`。
- `sync` 是独立动作，只有 `update` 没有 `sync` 时能改对象但不能触发部署。
- `override` 比 `update` 更狠：允许改写 `spec.source` 与集群目标，等于任意代码执行的前置。
- 对象段的写法有 `default/*`、`*/*`、`default/my-app` 三种，通配越宽越危险。
- `p, role:x, applications, *, */*, allow` 是审计里最常见的越权根因。
- `policy.default` 可设 `role:readonly`、`role:admin`，匿名访问一旦打开就继承这个默认角色。
- `projects` 的 `update` 允许改 `sourceRepos` 与 `destinations`，等价于自我扩权。
- `clusters` 的 `create` 允许注册攻击者控制的集群，之后 `sync` 会把 manifest 发过去。
- `accounts` 资源的 `update` 可以重置他人密码或签发 token，是最容易被忽略的提权点。
- 报错码 7 是 `PermissionDenied`，8 是 `ResourceExhausted`，前者才是 RBAC 拒绝的直接证据。
- `argocd admin settings rbac can` 可以在本地复算任意 subject 的判定结果，省去反复打接口。
- 策略变更需要重启 `argocd-server` 或等 `rbac-cm` 的 watch 生效，改完立刻复测常误判为没生效。

### 4. 对象注入

- `Application.spec.source` 含 `repoURL`、`path`、`targetRevision`、`chart`、`helm`、`kustomize`、`plugin` 七个可写字段。
- `repoURL` 可控时 `argocd-repo-server` 会去 clone，指向内网地址即 SSRF，指向 `file://` 可读本地仓库。
- `helm.values` 是内联 values，`helm.valueFiles` 是路径列表，后者可写 `/etc/passwd` 让报错回显内容。
- `helm.parameters` 的 `--name`/`--value` 会拼进 `helm template` 命令行，历史上有参数注入面。
- 外部 chart 走 `chart:` 加 Helm repo 的 `repoURL`，repo-server 会请求 `index.yaml`，同样构成 SSRF。
- `kustomize.resources` 可指向远程 URL 与本地路径，`kustomize.patches` 能引入任意 patch 文件。
- `kustomize.images` 可把镜像替换成攻击者仓库的 tag，绕开 source 白名单。
- `plugin` 类型最危险：`spec.source.plugin.name` 选中 `argocd-cm` 里注册的 CMP，`init`/`generate` 是 shell。
- CMP 在 `argocd-cmp-server` 侧容器执行，默认挂载了仓库与部分 secret，等于命令执行。
- `spec.destination.server` 与 `namespace` 决定落点；`name` 为空时可能落到 in-cluster。
- `syncPolicy.automated` 打开后，改完 Application 就会自动落地，不需要再手动 `sync`。
- `spec.sources`（多源）是新写法，第二个 source 的 `ref` 与 `values` 能给第一个 source 的 chart 喂 values。
- `ApplicationSet` 的 `generators` 支持 `git`、`pullRequest`、`cluster`，模板里的 `{{path}}` 可被仓库内容间接控制。
- 写入面通常来自 `applications, update` 或 `override`；只有 `get` 时 UI 的 `Edit as YAML` 也改不动。
- `spec.revisionHistoryLimit` 与 `status.history` 能反查历史上被部署过的恶意 revision。
- `info` 与 `annotations` 不参与渲染，但常被用来做持久化标记与外带通道。
- 渲染结果可用 `argocd app manifests` 在部署前取出，是判断注入是否生效的最快方式。
- 若只拿到 `repositories, update`，改 `repo` 的 URL 就能让 Argo 带着原凭据去连攻击者地址。

### 5. 凭据

- `/api/v1/repositories` 返回 `username` 但不返密码；`update` 允许把 `repo` 改成攻击者地址。
- 「改 URL 保留凭据」的中间人效果是仓库凭据最常见的滥用点，前提是 `repositories, update` 在手。
- 凭据本体存在 `argocd-repo-server` 的 secret 里，key 为 `username`、`password`、`sshPrivateKey`。
- `sshPrivateKey` 直接是 PEM 文本，可拿去横向到 Git 服务；`tlsClientCertData` 同理。
- `helm.valueFiles` 与 `kustomize` 的本地路径读取，是「只有 repo 权限但能读文件」的常见跳板。
- `AppProject.spec.sourceRepos` 支持 `*` 与 `!` 前缀：`*` 放行全部，`!git@evil:repo` 显式排除。
- 白名单只在创建与更新 Application 时校验，不校验已存在对象的 `repoURL`，先建后改可绕过。
- `spec.destinations` 只校验 namespace 与 server，集群 `name` 与 `server` 混用时有解析歧义。
- `argocd-repo-server` 把 clone 结果缓存到 `/tmp`，凭据泄露后可从容器内直接读缓存里的 `.git/config`。
- 集群侧凭据是 `argocd-manager` ServiceAccount 的 token，落在 `argocd-manager-token-*` secret。
- 该 token 默认绑 `cluster-admin`，拿到即等于集群管理员，是 Argo 设计上的最大单点。
- CI 里 `argocd login` 之后的凭据落在 `~/.config/argocd/config`，含 `auth-token`、`server`、`insecure`。
- 环境变量 `ARGOCD_SERVER`、`ARGOCD_AUTH_TOKEN`、`ARGOCD_OPTS` 常被 CI 全局注入，镜像层里也能捞。
- `argocd cluster get <url>` 能导出 kubeconfig 片段，`argocd cluster list` 给出全部注册集群。
- 若 Argo 与 CI 共用 ServiceAccount，从 Pod 的 projected token 可以继续横向。
- `kubectl get secret argocd-secret -o json` 一次拿全 `server.secretkey`、`admin.password`、`dex.*`。
- 仓库 secret 用 `argocd.argoproj.io/secret-type: repository` 标签过滤，比按名字猜更稳。
- 拿到 `server.secretkey` 后不必再找密码，离线签一个 `sub: admin` 的 JWT 即可。

### 6. 后利用

- 容器内先看 `argocd-manager` 的 token secret，`kubectl --token` 直接以集群 admin 身份操作。
- 没有 kubectl 时用 `argocd cluster get <url>` 导出 kubeconfig，再走 `--kubeconfig`。
- `sync` 是部署任意 manifest 的开关：Pod 模板改成 `hostPath: /` 挂载即节点逃逸。
- `postSync` hook 在同步后执行 Job，`hook` 的 `exec` 同样能在集群内拿到命令执行。
- `argocd app manifests <name>` 与 `argocd app diff` 能在不部署的情况下读出渲染结果，适合只读侦察。
- `logs` 权限允许读 Pod 日志，配上 `exec` 资源就是完整的容器交互。
- `~/.config/argocd/config` 里的 token 可横向到同组织其它 Argo 实例，尤其是共用 `server.secretkey` 的。
- `kubectl auth can-i --list` 在拿到 token 后确认真实权限，Argo 的 RBAC 与 K8s 的 RBAC 是两套。
- 只有 `applications, get` 时仍可用 `resource-tree` 枚举全部工作负载与 Secret 名称，为后续定目标。
- `argocd admin settings rbac can <subject> <action> <resource>` 在本地复算策略，确认越权是否成立。
- `projects, update` 拿到后，把自己项目的 `destinations` 改成 `*`，就能把 Pod 打到 `kube-system`。
- 生产里常见「Argo 的 ServiceAccount 就是 CI 的 ServiceAccount」，一条 token 同时打通两套系统。
- 落地后清理：删掉自建的 Application、撤销 token、还原 `policy.csv`，避免审计告警。
- `Application` 的 `finalizers` 里若带 `resources-finalizer.argoproj.io`，删除会级联删除工作负载。
- 想留后门时用 `ApplicationSet` 的 `cluster` generator，比手写 Application 更不显眼。
- 从 `status.summary.images` 能看到全部镜像，是判断生产是否被篡改的最快入口。
- `argocd app history` 与 `argocd app rollback` 可用于恢复，前提是你还有 `update` 权限。
- 收尾时把打过的接口、时间戳、token 前缀记进报告，Argo 审计日志字段很少，外部记录才是证据。

## 攻击链与解题流程

### Step 1：指纹与匿名探测

**目的**：确认目标是 Argo CD，并判断匿名读是否开启。
**命令**：`curl -s -o /dev/null -w '%{http_code}' T:8080/api/version`
**失败分支**：404 说明路径前缀不同（常见 `/argocd`），500 说明 server 在但 gateway 未就绪，改打 `/api/v1/session` 与根路径 302。

### Step 2：获取身份

**目的**：拿到任意可用 token，或确认匿名身份的实际权限。
**命令**：`curl -s -X POST T:8080/api/v1/session -d '{"username":"admin","password":"password"}'`
**失败分支**：401 时改试 `argocd-secret` 默认值、`accounts.*` 与 dex 直连；拿到 token 也要立刻用 `/api/v1/applications` 复测权限。

### Step 3：枚举对象与权限边界

**目的**：列出 applications、repositories、projects，定位可写对象。
**命令**：`curl -s -H "Authorization: Bearer $T" T:8080/api/v1/applications | jq '.items[].metadata.name'`
**失败分支**：403 或码 7 时退到 `/api/v1/projects` 与 `/metrics`；全拒则回匿名路径与 UI 静态资源找版本。

### Step 4：注入 source

**目的**：把 `spec.source` 改成攻击者可控的仓库或本地路径，验证 SSRF 与文件读取。
**命令**：`argocd app set <app> --repo file:///etc --path . --insecure`
**失败分支**：`sourceRepos` 白名单拒绝时改 `AppProject.spec.sourceRepos`（需 projects update），或利用 `!` 排除项的解析差异。

### Step 5：落地与提权

**目的**：通过 sync 部署恶意 manifest，或直接读 `argocd-manager` token 升为集群 admin。
**命令**：`argocd app sync <app> --insecure --timeout 120`
**失败分支**：sync 被拒时说明只有 override 无 sync，改走 `postSync` hook 或用 manager secret 直接 `kubectl --token`。

## 常见变体与绕过

- **匿名加 readonly 默认角色**：`users.anonymous.enabled` 打开且 `policy.default: role:readonly`，只读即可枚举全部 Secret 名称与应用拓扑；判据是未带 token 的 `/api/v1/applications` 返回 200。
- **repoURL 指向 `file://`**：repo-server 把本地路径当 Git 仓库 clone，错误信息回显文件片段；判据是 `repoURL` 允许 `file://` 且 `repositories` 可写。
- **Helm valueFiles 读文件**：`helm.valueFiles: ["/etc/passwd"]` 让 `helm template` 解析失败并把内容带进报错；判据是 `spec.source.helm` 可写且渲染错误可见。
- **CMP 插件命令执行**：`spec.source.plugin.name` 指向已注册插件，`generate.command` 就是 shell；判据是 `argocd-cm` 里存在 `configManagementPlugins`。
- **sourceRepos 通配**：`sourceRepos: ["*"]` 让任意仓库通过白名单；判据是 `/api/v1/projects` 里 `spec.sourceRepos` 含 `*`。
- **AppProject 自我扩权**：有 `projects, update` 时先把自己项目的 `destinations` 改成 `*`；判据是该动作未被 `deny` 命中。
- **多源 values 注入**：`spec.sources` 的第二个 source 提供 values，喂给第一个 source 的 chart；判据是 applications JSON 出现 `sources` 数组。
- **token 伪造**：拿到 `server.secretkey` 后 HS256 自签 `sub: admin`，跳过密码；判据是能读到 `argocd-secret`。

## 工具与脚本模板

    - `curl -s T:8080/api/version`：取版本与可达性，配合 UI 静态资源确认。
    - `curl -s -X POST T:8080/api/v1/session -d '{"username":"admin","password":"password"}'`：默认口令探测，返回 token 即成功。
    - `curl -s -H "Authorization: Bearer $T" T:8080/api/v1/applications`：带 token 枚举应用，确认权限。
    - `argocd login T:8080 --insecure --username admin --password <pwd>`：CLI 登录，后续命令复用。
    - `argocd app list --insecure -o json | jq '.[].spec.source.repoURL'`：快筛所有 source。
    - `argocd app get <app> -o yaml > app.yaml`：导出对象，改完回灌。
    - `argocd app set <app> --repo <URL> --path . --insecure`：改写 source，验证可写性。
    - `argocd app sync <app> --insecure`：触发同步，观察是否落地。
    - `kubectl get cm argocd-rbac-cm -o yaml`：读 `policy.csv`，确认 `deny` 与 `policy.default`。
    - `kubectl get secret argocd-secret -o json | jq -r '.data."server.secretkey"' | base64 -d`：取签名密钥。
    - `jq '.items[] | select(.spec.source.repoURL) | {name:.metadata.name, repo:.spec.source.repoURL}'`：过滤有 source 的应用。
    - `argocd admin settings rbac can role:readonly get applications 'default/*'`：本地复算策略。

```json
{
  "apiVersion": "argoproj.io/v1alpha1",
  "kind": "Application",
  "metadata": {"name": "pwn", "namespace": "argocd"},
  "spec": {
    "project": "default",
    "source": {"repoURL": "file:///etc", "path": ".", "targetRevision": "HEAD"},
    "destination": {"name": "in-cluster", "namespace": "kube-system"},
    "syncPolicy": {"automated": {"prune": true}}
  }
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `/api/v1/session` 200 但 applications 403 | 登录成功但 RBAC 未授予 applications | 查 `policy.default` 与 `g` 绑定，换匿名身份复测 |
| 改了 `admin.password` 却登不上 | `admin.passwordMtime` 未同步，启动逻辑回填旧哈希 | 两个 key 一起改，或直接改 `argocd-secret` |
| `argocd app set` 报 sourceRepos 不允许 | AppProject 白名单在更新时校验 | 先建 Application 再改，或补 `projects, update` |
| repo-server 一直 `ComparisonError` | `repoURL` 不可达或凭据错误 | 用 `/api/v1/repositories` 看 `connectionState`，换 `file://` 试 |
| token 有效却 401 | 反代只透传 `argocd.token` cookie 而非 Bearer | 两种都发，或直接走 CLI |
| sync 成功但集群无变化 | 目标 namespace 不存在或 `destinations` 不匹配 | 查 `spec.destination` 与 `status.conditions` |

- 验证：未带任何 token 请求 `/api/v1/applications`，从 200/403 判断匿名开关，而不是只看 UI 是否弹登录。
- 验证：用 `argocd admin settings rbac can` 本地复算，确认拒绝来自 RBAC 而不是网络。
- 验证：把 `repoURL` 改成不可达地址，看 `status.conditions` 的报错文本，确认 repo-server 是否真的去 clone。
- 验证：sync 后在目标 namespace 里 `kubectl get pods` 交叉确认，不依赖 Argo 的 `Healthy` 状态。

## 进阶方向

- `argocd-cmp-server` 的插件沙箱边界在哪：默认挂了哪些 hostPath 与 secret，能否从 `generate` 逃到节点。
- `ApplicationSet` 的 `pullRequest` generator 如何被仓库内容影响，`{{head_sha}}` 之类模板变量能否注入路径。
- 多源 `spec.sources` 的 values 覆盖顺序，是否存在「后一个 source 覆盖前一个 chart」的稳定利用。
- `server.secretkey` 轮换后旧 token 是否仍有效，`argocd-secret` 的 `dex.config` 与 `oidc.config` 差异。
- `argocd-repo-server` 的 clone 缓存清理策略，能否从缓存里恢复已删除仓库的凭据。
- Argo CD 与 K8s RBAC 的双层模型：`argocd-manager` 的 ClusterRole 具体绑到哪些 API 组。
- 匿名加 `policy.default: role:admin` 的真实分布，哪些 Helm chart 默认注出这种配置。
- `argocd-notifications` 的模板注入与 webhook 外带，是否能在只读权限下触发。

## 参考来源

- Argo CD 官方文档：RBAC Configuration
- Argo CD 官方文档：Anonymous Access
- Argo CD 官方文档：Private Repositories
- Kubernetes 官方文档：Using RBAC Authorization
- Helm 官方文档：Chart Template Guide
- Kustomize 官方文档：kustomization 的 resources 与 patches
