---
title: "CTF Reverse - Kubernetes 审计规避"
categories: ["reverse"]
topics:
  - "apiserver audit policy 的级别与规则匹配"
  - "exec/attach/ephemeral 子资源的可见性"
  - "托管集群审计类别与日志路由差异"
  - "kubelet、etcd、CRI 的旁路访问面"
  - "审计缺口检测与 admission 侧补证"
signals:
  - "audit 日志里 pods/exec 只有 Metadata，没有 command"
  - "同一 Pod 有 ephemeralcontainers patch 但无对应 exec 事件"
  - "apiserver_audit_event_total 增长而日志行数不增"
  - "kubelet 10250/10255 有直连流量而 apiserver 无 exec 记录"
  - "托管集群只开启了 kube-audit-admin 类别"
  - "审计策略把某类资源整体设为 level: None"
  - "CloudTrail 出现 UpdateClusterConfig 关闭 audit 日志"
  - "节点上出现 crictl exec 而无对应 apiserver 请求"
load_when: "当需要判断 Kubernetes 集群里某次 exec、attach、临时容器或 etcd 直连操作是否会被 apiserver 审计记录，或需要定位审计策略、日志路由与旁路访问留下的缺口时加载本文"
---

# CTF Reverse - Kubernetes 审计规避

> **适用版本**：Kubernetes 1.27–1.32（kubeadm 自建、EKS 1.29+、AKS 1.29+、GKE 1.29+）；audit.k8s.io/v1 策略；containerd 1.7+ / CRI-O 1.28+
> **最后更新**：2026-12-14
> **覆盖**：apiserver 审计策略的级别语义与匹配顺序、exec/attach/ephemeralcontainers 等子资源在不同级别下的记录差异、托管集群的审计类别裁剪、kubelet/etcd/CRI 旁路访问面、缺口检测与 admission 侧补证；不覆盖审计日志的存储后端选型与 SIEM 管道搭建
> **参考**：Kubernetes 官方 Auditing 任务文档、apiserver-audit.v1 API 参考、EKS control plane logging 文档、GKE Cloud Audit Logs 文档
> **边界**：与 `knowledge/forensics-k8s-audit.md` 分工——本文只讨论「怎样让操作不被记录、以及记录残缺时怎么判断」，取证侧的事件字段解读、时间线重建与日志保全流程留给该文件；云侧更广的日志规避（CloudTrail/GuardDuty）见 `knowledge/reverse-cloud-log-evasion.md`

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

- **`audit.log` 里 `pods/exec` 只有 `objectRef.subresource: exec`，没有 `command`**：说明策略级别停在 `Metadata`，请求体不记录；exec 的命令在 URL 查询串里，下一步 `grep 'pods/exec' audit.log | jq -r '.requestURI'` 看查询串是否被保留、是否被截断。
- **同一 Pod 出现 `pods/ephemeralcontainers` 的 `patch`，其后却没有对应的 exec/attach**：`kubectl debug` 先改 spec 再由 kubelet 起容器，**容器内的进程执行完全不经过 apiserver**。这意味着「用临时容器干活」在 apiserver 侧只留一条 patch，命令、镜像之外的细节都在节点上。
- **`kubectl exec` 成功但审计里连 `Metadata` 都没有**：不是日志延迟，而是策略里有 `level: None` 规则命中（默认 kubeadm policy 对 `system:kube-proxy`、`kubelet` 等高频用户就是 None）。下一步 `kubectl -n kube-system get pod kube-apiserver-<node> -o yaml | grep -A2 audit-policy` 拿策略文件路径，再读宿主上的 policy。
- **`apiserver_audit_event_total` 持续增长而落盘行数不增**：事件被生成但没写出去。三个常见原因：`--audit-log-mode=batch` 队列满丢事件、`--audit-log-path` 所在盘满、webhook 后端拒绝。指标在 `/metrics` 的 `apiserver_audit_event_total` 与 `apiserver_audit_requests_rejected_total`。
- **托管集群的诊断设置里只有 `kube-audit-admin`**：该类别裁剪了 `get`/`list` 这类高频只读请求，读路径（例如读 Secret、读 Pod 定义）缺失；exec 是 `create`，通常仍在，但**不能假设「开了审计」就等于全量**。AKS 用 `kube-audit` 才是全量类别。
- **EKS 的 CloudWatch 日志组里 `audit` 流突然停止**：先查 CloudTrail 的 `UpdateClusterConfig`，关日志这个动作本身一定会被记录（管理事件），这也是它最显眼的地方；下一步 `aws cloudtrail lookup-events --lookup-attributes AttributeKey=EventName,AttributeValue=UpdateClusterConfig`。
- **节点上出现 `crictl exec`、`nsenter`、`/var/lib/kubelet` 直读，而 apiserver 无对应请求**：CRI 与 kubelet 的 API 不在 apiserver 审计覆盖内。只要拿到节点权限（或 kubelet 的 client cert、或 `--anonymous-auth=true` 的 10255），整条链对 apiserver 不可见。
- **`etcdctl get` 能读到对象但没有审计事件**：etcd 直连（2379，需 client cert）绕过 apiserver 全部鉴权与审计；etcd 3.5 起自身有 `--audit-log-path`，但托管集群不暴露该配置，自建集群也极少开启。
- **策略文件里出现 `omitStages: ["RequestReceived"]`**：这不是漏洞，但会让「请求已到达、被拒」这类早期事件消失；对拒绝型探测（RBAC 探测、`kubectl auth can-i --list`）的可见性下降。
- **审计日志里 `requestObject` 为空但 `verb` 是 `patch`/`create`**：命中 `--audit-log-truncate-max-event-size`（默认上限级别）或策略只到 `Request` 却因对象过大被截断。大对象（CRD、ConfigMap）最容易出现。

## 核心知识点

### 审计策略：级别、阶段与规则匹配顺序

策略是 `audit.k8s.io/v1` 的 `Policy`，核心是 `rules` 数组，**第一条匹配的规则生效**，所以顺序即优先级。一条规则可限定 `users`/`userGroups`/`verbs`/`resources`（含 `group`、`resources`、`resourceNames`）/`namespaces`/`nonResourceURLs`，并给 `level`。

四个级别决定记录多少：

| 级别 | 记录内容 | exec 场景下的含义 |
| --- | --- | --- |
| `None` | 不记录 | 完全不产生事件，等于盲区 |
| `Metadata` | 用户、时间、verb、资源、来源 IP、`requestURI` | 知道「谁 exec 了哪个 Pod」，通常不含命令体 |
| `Request` | 追加 `requestObject` | 对 exec 帮助有限（exec 不是普通 JSON body） |
| `RequestResponse` | 再追加 `responseObject` 与状态 | 成本最高，多数集群不用于高频子资源 |

四个阶段 `RequestReceived`/`ResponseStarted`/`ResponseComplete`/`Panic`，`omitStages` 可以砍掉早期阶段。`ResponseStarted` 对长连接（exec、port-forward、watch）很关键：**只在 `ResponseComplete` 记录时，一条挂了两小时的 exec 会话在日志里只有一个结束时间点**。

### 子资源：exec/attach/portforward/ephemeralcontainers 各自留什么

这四类操作的审计形态差别很大，混淆会导致「以为记录了其实没有」：

- `pods/exec`：`verb=create`，`objectRef.subresource=exec`。命令在 `requestURI` 的查询串（`command=`、`container=`、`stdin=`、`tty=`）。`requestObject` 基本为空，`Request` 级别拿不到命令体——**要命令只能看 `requestURI`**，而它可能被截断。
- `pods/attach`：同上，`subresource=attach`。常用于接管已有进程的 stdin。
- `pods/portforward`：`subresource=portforward`，同样是 `create`。能看到「谁给哪个 Pod 开了端口转发」，看不到转发后的流量。
- `pods/ephemeralcontainers`：`subresource=ephemeralcontainers`，`verb=patch`。`Metadata` 级别只看到 patch 发生，**镜像名与命令在 `requestObject` 里**，必须 `Request` 级别才可见。

关键结论：**apiserver 审计只覆盖「控制面动作」，容器内进程执行、文件读写、网络连接一律不在其中**。所以「审计规避」的一半功夫在选通道：是走 exec（留 URI），还是走临时容器（只留 patch），还是干脆落到节点（完全不留）。

```bash
# 只看 exec 且把命令从 requestURI 里抠出来（Metadata 级别也有 URI）
jq -c 'select(.objectRef.subresource=="exec")
       | {t:.requestReceivedTimestamp, u:.user.username, ns:.objectRef.namespace,
          pod:.objectRef.name, uri:.requestURI}' audit.log
```

### 托管集群：类别裁剪与日志路由

三家托管的默认面不同，判断「有没有记录」必须先看日志路由：

- **EKS**：控制面日志按类型分别投递到 CloudWatch Logs（`api`、`audit`、`authenticator`、`controllerManager`、`scheduler`），`audit` 类型默认关闭，需要显式开启。审计策略由 EKS 维护，用户不可改——**能改的只有「开/关」**，且开关动作落在 CloudTrail 的 `UpdateClusterConfig`。
- **AKS**：诊断设置里 `kube-audit`（全量）与 `kube-audit-admin`（裁剪 `get`/`list`）二选一或都开。只开 admin 类别时，读 Secret、读 Pod spec 这类路径没有记录，而写操作（含 exec）仍可能留痕。日志进 Log Analytics 后有保留期，过期即消失。
- **GKE**：Cloud Audit Logs 里 Admin Activity 默认常开，**Data Access 默认关闭**且按量计费；exec/attach 归到哪一类随 API 与版本而变，必须在自己项目上实测一条 `kubectl exec` 再看日志浏览器。

共性是：**日志保留期与查询权限是第二道门槛**。即使记录了，攻击者若拿到日志项目的读权限不足或保留期已过，也等于没有。判断时先确认「日志落到哪、留多久、谁能读」，再谈策略级别。

### 旁路：kubelet、CRI 与 etcd

三条完全绕开 apiserver 审计的通道，前提都是「拿到节点或 etcd 的凭据」：

1. **kubelet API（10250）**：需要客户端证书（`system:node:<name>` 或 `kubelet-client` 证书）或匿名认证开启；`/exec/`、`/run/`、`/logs/` 直接对接容器运行时，**不经过 apiserver**。10255 只读端口若还开着，`/pods`、`/metrics` 可直接读。
2. **CRI（containerd 的 `/run/containerd/containerd.sock`、CRI-O 的 `/var/run/crio/crio.sock`）**：`crictl exec`、`crictl ps` 完全本地，节点上的 root 即可用。这是「有节点权限后最安静」的执行方式。
3. **etcd（2379/2380）**：直连可读写全部对象，包括 Secrets、RBAC；`etcdctl get --prefix /registry/secrets` 一类操作不留 apiserver 事件。托管集群不暴露 2379，自建集群要 client cert。

代价也明确：这三条都要求**已经拿到节点/控制面权限**，属于「后渗透阶段」而非初始访问。检测侧因此不靠 apiserver 审计，而靠节点上的进程审计（`execve` 类 eBPF 探针）、`kubelet` 自身日志、以及 etcd 的访问日志/证书使用记录。

### 缺口：batch 丢弃、截断与轮转

审计后端本身会产生缺口，且这些缺口**不报错**：

- `--audit-log-mode=batch`：事件进队列后异步写，队列满（`--audit-log-batch-buffer-size`）时丢弃并计入 `apiserver_audit_event_total` 与丢弃指标；`blocking` 会阻塞请求，`blocking-strict` 连健康检查都阻塞。
- `--audit-log-truncate-max-event-size`：单事件超限被截断，`requestObject`/`responseObject` 首当其冲。
- `--audit-log-maxbackup`/`--audit-log-maxage`/`--audit-log-maxsize`：轮转策略，保留窗口小的时候，几天前的 exec 记录直接消失。
- webhook 后端：`--audit-webhook-mode=batch` 与 `--audit-webhook-initial-backoff` 决定了后端抖动时丢多少。

所以「日志里没有」有四种解释：**没记录（策略 None）/ 记录了但没路由 / 路由了但被丢 / 曾经有但过期了**。Triage 时必须逐层排除，直接下「没发生」的结论是这类分析最常见的错误。

### 时效性：当前版本窗口与失效分层

按三层拆开，避免把某一类集群的结论套到另一类：

- **原语仍成立（自建集群，1.27–1.32）**：kubeadm 默认策略只到 `Metadata`，且对 `system:kube-proxy`、`kubelet`、`system:kube-controller-manager` 等高频请求设 `None`；exec 的命令体不可见，ephemeralcontainers 的镜像不可见。只要不额外调级别，这条「语义缺口」稳定存在。
- **条件可用（需要前置）**：临时容器通道要求 RBAC 允许 `pods/ephemeralcontainers` 的 `patch`（多数开发命名空间的 `edit` 角色就含它）；`kubectl debug --profile=sysadmin` 还需要 Pod 的 securityContext 允许特权；节点旁路要求节点凭据；etcd 直连要求 2379 可达与 client cert。
- **已被默认策略封堵 / 仅检测面残留**：`level: None` 命中的资源完全不记录，这不是「可用」，而是「没有观测点」；托管集群关掉 `audit` 类型后，能看到的只剩 CloudTrail 里那条 `UpdateClusterConfig`——**操作不可见，但关日志的动作可见**，这就是「仅检测面残留」的典型形态。

近 24 个月（2024–2026）的变化集中在四处：**admission 侧补证能力变强**（ValidatingAdmissionPolicy 走向 GA，CEL 规则可对 exec 之外的写操作做强校验与审计注解）；**临时容器成为默认调试路径**（`kubectl debug` 稳定后，很多团队只监控 `pods/exec`，漏掉 `ephemeralcontainers`）；**托管侧成本压力导致只开裁剪类别**（AKS 的 admin 类别、GKE 的 Data Access 默认关闭，使读路径缺口扩大）；**审计日志被纳入检测工程**（Falco/Sysdig 一类开始消费 kube-apiserver 审计 webhook，但覆盖率取决于策略级别）。

结论：**这不是「让审计失效」的技术，而是「选择一条审计策略没覆盖的通道」的技术**；一旦目标把策略调到 `Request`、把 Data Access 打开、并在节点上部署 execve 探针，收益迅速归零。

### 检测与补证：admission、指标与节点侧

三条补证线，按成本排序：

1. **指标对账**：`apiserver_audit_event_total`、`apiserver_audit_requests_rejected_total`、`apiserver_audit_level_total{level="Metadata"}` 与落盘行数做比值；比值突变说明丢弃或路由中断。
2. **admission 注解**：Mutating/Validating webhook 与 ValidatingAdmissionPolicy 都能往审计事件里写 `annotations`（`auditAnnotations`），把「谁批的、命中哪条策略」固化进日志；这是把「策略 None 的盲区」补回来的少数手段。
3. **节点侧 execve 探针**：容器内进程执行只能从节点看（eBPF `execve`、`runc` 的 `exec` 事件）。它能抓到 `crictl exec`，也能抓到「审计里只有 patch 的临时容器」里跑了什么。

## 攻击链与解题流程

### Step 1 — 读取目标集群的审计配置

**目的**：先确定「有没有记录、记到什么级别」，这决定后续所有动作的选型，而不是先想 payload。

**命令**：

```bash
kubectl -n kube-system get pod -l component=kube-apiserver \
  -o jsonpath='{range .items[*]}{.spec.containers[0].command}{"\n"}{end}' \
  | tr ',' '\n' | grep -E 'audit'
kubectl get --raw /metrics 2>/dev/null | grep -E '^apiserver_audit_(event|level)_total'
```

**失败分支**：托管集群里看不到 `kube-apiserver` Pod（控制面被托管）→ 改查云侧：EKS 看 CloudWatch 日志组是否含 `audit` 流，AKS 看诊断设置类别，GKE 看 Data Access 是否开启；`/metrics` 返回 403 → 当前身份没有 `nonResourceURLs: /metrics` 权限，改从日志侧观察一条 `kubectl get pods` 是否留痕来反推级别。

### Step 2 — 用一条无害操作标定级别

**目的**：用可解释的动作确认 `Metadata`/`Request` 的边界，避免把「命令不可见」误判成「没记录」。

**命令**：

```bash
kubectl exec -n default demo -- /bin/sh -c 'echo probe-2026'
# 随后在审计里找这条：
jq -c 'select(.objectRef.subresource=="exec") | {verb, uri:.requestURI, obj:.objectRef.name}' audit.log | tail -3
```

**失败分支**：日志里连 `exec` 条目都没有 → 策略命中 `None` 或该集群未开 audit，转 Step 3 换通道；有 `exec` 但 `requestURI` 缺 `command` → 请求被截断（`--audit-log-truncate-*`）或策略在该字段上被裁剪，命令侧改用 `responseStatus`/时间对齐节点日志；`requestURI` 完整 → 说明命令可见，后续要么避免 exec，要么用「执行但不带敏感参数」的方式。

### Step 3 — 换通道：临时容器与节点侧

**目的**：选择一条审计只留「控制面动作」而看不到进程的路径。

**命令**：

```bash
kubectl debug -n default demo --image=alpine:3.20 --profile=sysadmin \
  -- sh -c 'id; cat /proc/1/cgroup' 2>&1 | tail -5
# 审计侧预期只看到 pods/ephemeralcontainers 的 patch
crictl --runtime-endpoint unix:///run/containerd/containerd.sock ps -q | head
```

**失败分支**：`kubectl debug` 报 `pods "demo" is forbidden: cannot patch resource "pods/ephemeralcontainers"` → RBAC 只给了 `pods/exec`，先 `kubectl auth can-i patch pods/ephemeralcontainers` 确认，再找有 `edit` 角色的命名空间；`--profile=sysadmin` 被 PodSecurity 拦（`restricted` 命名空间）→ 换 `baseline` 或退到 `exec`；节点侧 `crictl` 权限不足 → 说明没拿到节点 root，这条通道不成立。

### Step 4 — 读路径：规避被裁剪的日志类别

**目的**：在只开 `kube-audit-admin`/Data Access 关闭的集群里，读取自身权限内的对象而不产生「读」事件——**注意这一步不是提权，只是减少噪声**。

**命令**：

```bash
# 走 list+watch 的缓存路径不一定比 get 更安静，先小样本验证一条 get 是否留痕
kubectl get secret -n default demo -o jsonpath='{.data}' | head -c 80; echo
# 若 get 在 admin 类别下缺失，可用服务端 list 到本地再筛选
kubectl get secrets -n default -o json | jq -r '.items[] | select(.metadata.name=="demo") | .data'
```

**失败分支**：`get` 也出现在日志里（GKE Data Access 已开 / AKS 开了全量类别）→ 换 Step 3 的节点通道或 etcd 通道；`list` 被 RBAC 拒绝但 `get` 允许 → 说明权限是 `resourceNames` 粒度，只能逐名 `get`，噪声不可避免。

### Step 5 — 对账与自检：确认没有留下「关日志」的痕迹

**目的**：交付前用防守方视角核对：关日志/改策略这类动作本身会产生管理事件，必须确认没有触发。

**命令**：

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=UpdateClusterConfig \
  --max-results 5 2>/dev/null | jq -r '.Events[].CloudTrailEvent' | head -3
kubectl get events -A --field-selector reason=PolicyViolation 2>/dev/null | tail -5
```

**失败分支**：`lookup-events` 权限不足 → 说明当前身份也没有 CloudTrail 读权限，无法自检，按「已触发」处理并回退；出现 `UpdateClusterConfig` → 关闭日志的动作已被记录，必须恢复配置（这与「不触发」是两件事：能恢复，但事件已存在）；`PolicyViolation` 事件 → 说明有准入策略在拦，换通道前先读策略名。

## 常见变体与绕过

| 变体 | 适用条件 | 与基线的差异 | 代价 / 检测面 |
| --- | --- | --- | --- |
| 临时容器（`kubectl debug`） | RBAC 允许 patch `pods/ephemeralcontainers` | 审计只留 patch，无命令 | kubelet 侧有容器创建；节点 execve 探针可见 |
| `attach` 接管已有进程 | 目标容器有可 attach 的进程 | `subresource=attach`，同样只留 URI | 依赖 `stdin`/`tty` 配置，稳定性差 |
| `portforward` + 容器内自建通道 | 只需 `pods/portforward` 权限 | 无 exec 事件，只有转发记录 | 流量不经审计；但 `portforward` 本身可见 |
| 节点 CRI（`crictl exec`） | 节点 root 或 runtime socket 可写 | 完全不经 apiserver | 要节点权限；节点审计/EDR 可见 |
| kubelet API 直连 | 有 client cert 或匿名认证开启 | 完全不经 apiserver | 10250 流量在节点网络侧可见 |
| etcd 直连 | 2379 可达 + client cert | 无任何 k8s 审计 | 要控制面网络；证书使用有日志 |
| Job/Pod 承载动作 | 有创建 workload 权限 | 只有 create Pod 事件，无 exec | Pod 定义与镜像在审计里完整可见 |
| 走 CRD 控制器（operator） | 目标集群有自定义控制器 | 只有 CR 的 create/update | CR 内容可能被 `Request` 级别完整记录 |
| 聚合 API（metrics/custom apiservice） | 已注册 APIService | 聚合层只记录转发，扩展侧不可见 | 扩展 apiserver 自身日志可能留存 |
| 关日志/降级策略 | 有控制面或云侧配置权限 | 后续全部不可见 | `UpdateClusterConfig`/`StopLogging` 类动作必然留痕 |

## 工具与脚本模板

- **kubectl**：`auth can-i --list` 枚举自身权限；`get --raw /metrics` 取审计指标；`-o jsonpath` 读 apiserver 静态 Pod 的启动参数——这三条是判断审计配置的最短路径。
- **kubectl debug**：`--image`、`--profile`（`legacy`/`baseline`/`restricted`/`sysadmin`）、`--copy-to`（复制 Pod 改探针）。`--copy-to` 产生的是新 Pod，审计形态与临时容器不同，注意区分。
- **jq**：审计日志是 JSON Lines，`select(.objectRef.subresource=="exec")`、`group_by(.user.username)` 是主力；配合 `--stream` 处理超大行。
- **kube-bench**：CIS Kubernetes Benchmark 检查项里含审计策略与日志后端配置，`--check 3.*` 只看控制面审计相关项。
- **kubeaudit**：`kubeaudit all -n <ns>` 从配置侧查 Pod 安全项，判断临时容器/特权容器能否落地。
- **audit2rbac**：从审计日志反推「哪个 ServiceAccount 实际用了哪些权限」，反向确认哪些子资源被真实调用过。
- **etcdctl**：`--endpoints`、`--cacert/--cert/--key`；`get --prefix /registry/pods` 直读对象，用于验证 etcd 旁路是否成立。
- **crictl**：`--runtime-endpoint unix:///run/containerd/containerd.sock`；`ps`/`exec`/`inspect` 全部本地，节点侧的「安静执行」入口。
- **aws cli**：`aws eks describe-cluster --query cluster.logging`、`aws cloudtrail lookup-events`，用于确认 EKS 日志类型与配置变更。
- **az cli**：`az monitor diagnostic-settings show`，确认 AKS 是否只开了 `kube-audit-admin`。
- **gcloud**：`gcloud logging read 'logName:"cloudaudit.googleapis.com"' --limit 5`，确认 Data Access 是否为空。
- **Falco / Sysdig**：`k8s_audit` 插件消费 apiserver 审计 webhook，规则侧能补「exec 带 shell」这类语义；节点侧 `execve` 探针补容器内执行。

下面脚本只做体检：统计审计日志里各子资源的记录完整度，指出「有动作无命令」「有 patch 无后续」的缺口。

```python
#!/usr/bin/env python3
# k8s 审计完整性体检：按子资源统计级别、命令可见性与阶段覆盖
import json
import sys
from collections import defaultdict

SUB = ("exec", "attach", "portforward", "proxy", "log", "ephemeralcontainers")

def main(path):
    stat = defaultdict(lambda: {"n": 0, "with_cmd": 0, "with_body": 0,
                                "stages": set(), "users": set()})
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue  # 轮转文件末尾常见半行
        ref = ev.get("objectRef") or {}
        sub = ref.get("subresource")
        if sub not in SUB:
            continue
        s = stat[sub]
        s["n"] += 1
        s["stages"].add(ev.get("stage"))
        s["users"].add((ev.get("user") or {}).get("username"))
        uri = ev.get("requestURI") or ""
        # exec 的命令只在 URI 查询串里；body 为空是正常现象
        if "command=" in uri:
            s["with_cmd"] += 1
        if ev.get("requestObject"):
            s["with_body"] += 1
    for sub, s in sorted(stat.items()):
        rate = s["with_cmd"] / s["n"] if s["n"] else 0
        print(f"{sub:22s} n={s['n']:5d} cmd_visible={rate:5.1%} "
              f"body={s['with_body']:4d} stages={sorted(x for x in s['stages'] if x)} "
              f"users={sorted(u for u in s['users'] if u)}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "audit.log")
```

判读：`cmd_visible` 接近 0 说明策略停在 `Metadata` 或 URI 被截断；`body=0` 且 `sub=ephemeralcontainers` 说明镜像不可见；`stages` 只有 `ResponseComplete` 说明 `ResponseStarted`/`RequestReceived` 被 omit，长连接会话的时间分辨率变差。

## 易错点与验证

| 现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 审计里只有 `ResponseComplete`，没有 `RequestReceived` | 策略 `omitStages` 显式砍掉早期阶段 | 读 policy 文件确认 `omitStages`；对被拒请求（403）测一条，看是否有任何阶段留下 |
| `kubectl exec` 命令在日志里全是 `null` | 级别是 `Metadata`，命令只在 `requestURI` 查询串 | `jq -r .requestURI` 直接看；若 URI 也无 `command=`，查 `--audit-log-truncate-max-event-size` |
| 明明开了审计却查不到 Secret 读操作 | 托管侧只开 `kube-audit-admin`（裁剪 get/list），或 GKE Data Access 未开 | 反过来测一条 `kubectl get secret`，再对诊断设置/日志类别 |
| `apiserver_audit_event_total` 有增长但日志文件大小不变 | `batch` 模式队列丢弃，或日志盘满 | 看 `apiserver_audit_requests_rejected_total` 与节点磁盘；切 `blocking` 复测（会阻塞请求，慎用） |
| 临时容器 patch 事件里没有镜像名 | `Metadata` 级别不记录 `requestObject` | 用 `Request` 级别重试一次 patch；或从 Pod spec 的 `ephemeralContainers` 反查（对象本身可见） |
| 节点 `crictl exec` 后 apiserver 完全无事件 | CRI 不经 apiserver，这是设计而非缺陷 | 在节点上开 `execve` 探针复测，确认节点侧可见而控制面不可见 |
| etcd 里能读到对象但审计无记录 | 直连 etcd 绕过 apiserver 鉴权与审计 | 查 etcd 证书使用日志/2379 的连接记录；确认 apiserver 审计是否只覆盖 API 请求 |
| 关掉日志后以为「全隐身」 | 关日志本身是管理事件（`UpdateClusterConfig`/`StopLogging`） | 用 CloudTrail 反查该事件名，确认它必然存在 |

## 进阶方向

- **ValidatingAdmissionPolicy 的审计注解**：CEL 策略能否在 `level: None` 的资源上补一条审计注解，取决于版本与 `auditAnnotations` 支持度，主流 1.30 级别可用但字段覆盖需实测（未验证）。
- **聚合 API 的审计边界**：kube-apiserver 对聚合请求记录 `objectRef` 的粒度、扩展 apiserver 自身的日志是否留存，在 metrics-server 与自建 APIService 上表现不同，缺少公开的系统性对比（未验证）。
- **`kubectl debug --copy-to` 与临时容器的审计差异**：前者产生新 Pod（`create` 事件含完整 spec），后者只 patch，两者在 SIEM 里的可关联性差别很大，值得单独建检测规则。
- **托管集群审计的保留期与采样**：EKS/AKS/GKE 在日志量过大时是否有服务端采样或截断，官方文档未给出统一定量结论，需按账户实测（未验证）。
- **etcd 审计日志的可用性**：etcd 3.5 起具备审计日志能力，但托管集群不暴露；自建集群开启后的性能代价与字段完整度缺少公开基准（未验证）。

## 参考来源

- [Kubernetes Docs — Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) （访问于 2026-12-14）
- [Kubernetes API Reference — audit.k8s.io/v1](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) （访问于 2026-12-14）
- [Kubernetes Docs — Debug Running Pods（kubectl debug / ephemeral containers）](https://kubernetes.io/docs/tasks/debug/debug-application/debug-running-pod/) （访问于 2026-12-14）
- [Kubernetes Docs — Admission Controllers Reference](https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/) （访问于 2026-12-14）
- [Kubernetes Docs — kubelet reference（10250/10255 与认证参数）](https://kubernetes.io/docs/reference/command-line-tools-reference/kubelet/) （访问于 2026-12-14）
- [Amazon EKS User Guide — Control plane logging](https://docs.aws.amazon.com/eks/latest/userguide/control-plane-logs.html) （访问于 2026-12-14）
- [GKE Docs — Using Cloud Audit Logs](https://cloud.google.com/kubernetes-engine/docs/how-to/audit-logs) （访问于 2026-12-14）
- [MITRE ATT&CK — Containers Matrix](https://attack.mitre.org/matrices/enterprise/containers/) （访问于 2026-12-14）
