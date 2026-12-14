---
title: "CTF Forensics - K8s audit policy 删除与 level 降低"
categories: ["forensics"]
topics:
  - "audit policy 结构与 level 语义"
  - "静态 Pod 清单修改与 apiserver 重启痕迹"
  - "直连 kubelet 10250 绕过 API server audit 的边界"
  - "缺口判据：计数器、日志尾巴与请求缺失"
  - "etcd、容器运行时与网络面的补位证据"
signals:
  - "`process_start_time_seconds` 与 `apiserver_audit_event_total` 同时归零"
  - "`/etc/kubernetes/manifests/kube-apiserver.yaml` 的 mtime 落在缺口起点前 1–2 分钟"
  - "`pods/exec` 审计条目消失，但节点 journal 里仍有 kubelet 的 exec 会话"
  - "audit 日志按 `--audit-log-maxbackup` 轮转，缺口前最后一个文件以半行 JSON 截断"
  - "规则从 `RequestResponse` 降为 `Metadata`，`requestObject`/`responseObject` 整体消失"
  - "policy 的 `userGroups` 出现 `system:masters`，该组请求一条不剩"
  - "`apiserver_request_total` 正常而 `apiserver_audit_event_total` 斜率骤降"
  - "托管集群的 audit 日志类别（CloudWatch / Cloud Audit / kube-audit）被关"
load_when: "怀疑 K8s 审计策略被删改、或需要判断直连 kubelet 是否绕过 apiserver 审计时加载本文"
---

# CTF Forensics - K8s audit policy 删除与 level 降低
> **适用版本**：`audit.k8s.io/v1` 策略（Kubernetes 1.13 GA 起）与 kube-apiserver 审计后端；kubeadm 静态 Pod、托管集群（EKS/GKE/AKS）与 k3s/RKE2 的差异单独标注。
> **最后更新**：2026-12-14
> **覆盖**：删 policy、降 level、裁规则、改日志路径与轮转、关 webhook 后端，以及直连 kubelet 造成的审计盲区与对应补证。
> **参考**：文末 8 条 Kubernetes 官方文档；托管集群行为以各云厂商当期文档为准。
> **边界**：与 `knowledge/forensics-k8s-audit.md` 分工——那边写审计日志字段与通用取证流程，本文只写「让审计消失」的原语与反推；容器层见 `knowledge/forensics-container-overlay.md`，Falco 侧见 `knowledge/forensics-falco-config-tamper.md`。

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

K8s 审计缺口的关键特征是「审计流断了，但业务流没断」。API server 仍然正常服务，`apiserver_request_total` 照常增长，只有审计事件消失。先把「审计被摘」与「没人访问」区分开，再谈谁改的。

| 观察点 | 说明 |
| --- | --- |
| `apiserver_audit_event_total` 计数器在 T 处归零、`process_start_time_seconds` 同步重置 | apiserver 重启且新配置没启用审计，或 level 全为 None |
| 静态 Pod 清单 mtime 落在 T 前 1–2 分钟 | 直接改 `/etc/kubernetes/manifests/kube-apiserver.yaml`，kubelet 随即重建容器 |
| 审计日志最后一行是半截 JSON | 进程被 kill 或文件被截断，不是正常轮转收尾 |
| 轮转文件数少于 `--audit-log-maxbackup`，且最老文件时间很新 | `maxbackup` 被调小或 `maxsize` 被调小，历史被快速覆盖 |
| `pods/exec`、`pods/portforward` 事件消失，`pods` 的 get/list 还在 | 规则按 subresource 裁剪，只摘了高价值动作 |
| `requestObject` 字段整体缺失但 `verb`、`user` 还在 | level 从 `RequestResponse`/`Request` 降到 `Metadata` |
| `userGroups` 里出现 `system:masters` 或 `system:nodes` 排除项 | 定向豁免特权组，管理员自己的操作不留痕 |
| 托管集群的 audit 日志组/类别停止写入，但集群仍健康 | 关的是日志导出，不是审计本身；EKS 看 CloudWatch，AKS 看诊断设置 |
| kubelet 侧出现 `/exec` 会话而 apiserver 无 `pods/exec` | 直连 10250，绕过 API server 审计 |
| `subjectaccessreviews` 在 T 后突然增多、内容指向 exec | kubelet 的 webhook 授权在向 apiserver 发 SAR，是旁路的间接证据 |

一个常见误判：看到审计日志文件还在、只是变小了，就以为「还在记」。`--audit-log-maxsize` 单位是 MB，默认 100；把它改成 1 之后，每次轮转只留很少内容，文件存在但历史被覆盖得很快。

## 核心知识点

### policy 结构与 level 语义：丢的是哪一层

`audit.k8s.io/v1` 的 Policy 由 `rules[]` 组成，每条规则匹配 `users`、`userGroups`、`verbs`、`resources`（含 `group`、`resources`、`resourceNames`）、`namespaces`、`nonResourceURLs`，并指定 `level`。四个 level 的增量关系是：

| level | 记录内容 | 丢了什么 |
| --- | --- | --- |
| `None` | 不记录 | 全部 |
| `Metadata` | `auditID`、`stage`、`requestURI`、`verb`、`user`、`sourceIPs`、`userAgent`、`objectRef`、`responseStatus`、时间戳 | 请求体、响应体 |
| `Request` | 追加 `requestObject` | 响应体 |
| `RequestResponse` | 追加 `responseObject` | 基本不丢 |

对 `pods/exec` 来说，`Request` 及以上才能看到 `command`；`Metadata` 只能看到「谁在什么时候 exec 了哪个 Pod」，看不到执行了什么。`omitStages: ["RequestReceived"]` 会把每个请求的事件数减半，`omitManagedFields` 则从对象里去掉 `managedFields`，进一步压缩体积。

降级的典型路径是「全局 `Metadata` + 高价值资源 `RequestResponse`」被改成「全局 `None` + 少数非敏感资源 `Metadata`」。这种改法下审计文件仍有内容（比如 `/healthz`、`/version` 的访问），粗看「有日志」，实际关键动作全丢。

### 改 policy 被谁审计：静态 Pod、kubelet 与控制面日志

审计配置不在 API 里，改它不产生 Kubernetes 审计事件。谁留下痕迹取决于部署方式：

- **kubeadm 静态 Pod**：清单在 `/etc/kubernetes/manifests/kube-apiserver.yaml`，kubelet 监视目录并重建容器。改动痕迹是文件 mtime/ctime、kubelet 日志里的 `Killing container`/`Created container`、容器 `restartCount`、apiserver 启动时间重置。API server 不会为「自己的配置文件被改」写审计事件——审计在配置加载之后才生效。
- **托管控制面**：EKS 的 audit 日志是 CloudWatch 的可选 log type，开关动作记录在 CloudTrail 的 `UpdateClusterConfig`；GKE 的 Admin Activity 走 Cloud Audit Logs（不可关），Data Access 可关；AKS 通过诊断设置的 `kube-audit`/`kube-audit-admin` 类别导出，删除设置的动作在 Activity Log 里。
- **k3s / RKE2**：配置在 `/etc/rancher/<distro>/config.yaml` 或 systemd unit 的 `--kube-apiserver-arg`，没有静态 Pod 清单；痕迹是 unit 文件 mtime 与服务重启时间。
- **GitOps**：如果清单由 Argo CD/Flux 管理，仓库提交历史是独立副本；`kubectl.kubernetes.io/last-applied-configuration` 注解对静态 Pod 无效，但对 ConfigMap 形式的策略（部分发行版）有效。

一句话：**改配置这个动作本身不被 API server 审计**，只被文件系统、kubelet 日志、云控制面审计或 Git 历史记录。取证时必须同时看这四层，缺一层就可能把「改过」误判成「没改」。

### 直连 kubelet 10250：绕过 API server audit 的当前边界

kubelet 暴露 `/pods`、`/logs`、`/metrics`、`/exec/{ns}/{pod}/{container}`、`/run/...`、`/containerLogs/...`、`/attach`、`/portForward`。这些端点直接与容器运行时交互，**不经过 kube-apiserver，因此不产生 `pods/exec` 审计事件**。

前置条件：

1. 能到达节点的 10250（节点网络、Pod 网络或 SSH 隧道）。
2. 有可用凭据：节点上的 `/var/lib/kubelet/pki/kubelet-client-current.pem` 与对应 key，或一个有 `nodes/proxy`/`pods/exec` 权限的 token（token 走 webhook 认证时）。
3. kubelet 的 authn/authz 允许：`--anonymous-auth=false` 时匿名不可用；`--authorization-mode=Webhook`（默认）会把请求转成 `SubjectAccessReview` 发给 apiserver。

当前边界（2026 年仍是这个形状）：

- 用节点客户端证书直连时，证书里的身份通常是 `system:node:<node>`；webhook 授权下，apiserver 的 Node authorizer 允许节点读取与自身 Pod 相关的资源，但 `pods/exec` 这类子资源是否放行取决于 RBAC 与 authorizer 的具体规则，需在目标集群实测（不同发行版差异较大）。
- 走 webhook 授权时，**每次（或每个缓存周期）会产生一条 `subjectaccessreviews` 请求**，这条请求本身可能被审计（取决于 policy 是否覆盖 `authorization.k8s.io` 组、level 是否 ≥ Metadata）。所以「直连完全没有痕迹」是过强的说法：没有 `pods/exec` 事件，但可能有 SAR、网络连接、容器内进程事件。
- kubelet 自身不写审计日志；`journalctl -u kubelet` 只在出错时记录，成功的 exec 通常无日志。
- 10255 只读端口在新版本默认关闭，老集群若仍开着，`/pods` 可直接读，但也只能读。
- 托管集群：EKS/GKE/AKS 的节点仍可 SSH 或通过特权 DaemonSet 进入，kubelet 配置由厂商管理，`--anonymous-auth=false` 是常态；边界取决于节点访问面，而不是 kubelet 本身。

因此，判断是否发生 kubelet 旁路，要找的是「apiserver 无 exec、节点侧有 exec 迹象」的组合：CNI 流日志里到 10250 的连接、容器内 `execve` 的 eBPF/Falco 事件、`crictl` 的容器状态变化、以及 SAR 突增。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `audit.k8s.io/v1`（1.13 GA） | policy 结构与 level 语义 | 仍是主流 API 版本；字段未变 |
| kubeadm 静态 Pod 管理 apiserver | 改清单即重建容器，无 API 审计 | 仍有效；kubeadm 默认生成 audit flag 与 policy 文件 |
| EKS CloudWatch audit log type | 可关导出，CloudTrail 留 `UpdateClusterConfig` | 仍可关；CloudTrail 事件历史 90 天 |
| GKE Admin Activity | 不可关闭，落 `_Required` 400 天 | 未变；Data Access 可关 |
| AKS `kube-audit` 诊断类别 | 可关导出，Activity Log 留删除事件 | 仍可关；与 Azure 诊断设置同一套机制 |
| kubelet 10250 直连 | 无 `pods/exec` 审计 | 仍成立；受 authn/authz 与节点访问面约束 |
| 10255 只读端口 | 默认关闭 | 新集群基本不可用；老集群需单独确认 |
| 审计事件不入 etcd | 删文件即丢，无集群内副本 | 未变；只能靠外部日志管道 |

「以版本窗口为准」的部分主要是托管集群：EKS 的 log type 名称、AKS 的类别名、GKE 的日志桶保留期都可能随厂商调整，写报告时应以当期控制台/API 返回为准。

### 缺口判据：计数器、文件尾巴与请求缺失

三类硬指标可以把「审计被摘」与「流量下降」分开：

1. **计数器**：`apiserver_audit_event_total` 是单调递增计数器，进程重启会归零；`apiserver_request_total` 不会因为审计关闭而下降。两者斜率比突然变化，就是审计层被动过。
2. **文件尾巴**：正常轮转的最后一行是完整 JSON；半行说明进程被 kill 或文件被截断。`stat` 的 mtime 与最后一条事件的 `stageTimestamp` 差值过大，说明写入在更早就停了。
3. **请求缺失**：拿业务侧的已知动作（一次 `kubectl exec`、一次 Secret 读取）去审计里找；找不到而 apiserver 指标显示请求成功，就是审计没记。

补充指标：`apiserver_audit_requests_rejected_total`（审计后端拒绝）、`apiserver_audit_error_total`（写审计失败）。审计后端配置错误时，apiserver 可能拒绝请求（blocking）或静默丢弃（batch），两者的表现完全不同：前者业务报错，后者业务正常但日志缺失。

### 补位：etcd、容器运行时与网络面的旁证

审计日志没有集群内副本，但其它面能补一部分：

- **etcd**：不存审计事件，但存对象历史 revision。若 etcd 未压缩，`etcdctl get /registry/... --rev=<N>` 能还原被改的 ConfigMap/Secret 旧值；`--audit-log-path` 指向的文件不在 etcd 里。
- **容器运行时**：containerd 的 `TaskExec`/`ExecSync` 在 debug 级别有日志；`crictl inspect` 能看到容器启动时间与重启次数；runc 的 `exec` 不留持久记录。
- **eBPF / Falco**：进程执行、文件写入、网络连接是内核事件，不依赖 apiserver 审计；Falco 若还在跑，`exec` 类规则会命中，但 Falco 自身也可能被关（见 `knowledge/forensics-falco-config-tamper.md`）。
- **网络面**：CNI 流日志（Cilium Hubble、Calico flow logs）能看到 Pod/节点到 10250 的连接，是 kubelet 旁路最直接的旁证。
- **云控制面**：EKS 的 CloudTrail、GKE 的 Cloud Audit、AKS 的 Activity Log 都在集群外，改集群内配置动不到它们。

## 攻击链与解题流程

### Step 1 取 apiserver 启动参数与 policy 内容

**目的**：确认审计是否启用、policy 路径、level 与轮转参数。

**命令**：

```bash
# 静态 Pod 的 command 就是 apiserver 的启动参数
kubectl -n kube-system get pod -l component=kube-apiserver \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{.spec.containers[0].command}{"\n"}{end}'

# 节点上直接看进程与文件
sudo ps -ef | grep '[k]ube-apiserver'
sudo tr '\0' '\n' < /proc/$(pgrep -f kube-apiserver | head -1)/cmdline | grep -i audit
sudo stat -c '%y %n' /etc/kubernetes/audit-policy.yaml /etc/kubernetes/manifests/kube-apiserver.yaml
sudo sed -n '1,120p' /etc/kubernetes/audit-policy.yaml
```

**失败分支**：托管集群拿不到 apiserver Pod（控制面不在你的节点上），改查云侧日志配置；kubeadm 之外的发行版 policy 路径不同（k3s 在 `/var/lib/rancher/k3s/server/audit.yaml` 一类位置），先 `grep -r audit-policy /etc`；`pgrep` 匹配到多个进程时取第一个可能不是 apiserver，用 `ps -eo pid,args` 确认。

### Step 2 判断 level 变化与事件缺失

**目的**：确认是「少记了字段」还是「整类事件没了」。

**命令**：

```bash
# 最后 2000 行里按资源统计事件数
sudo tail -n 2000 /var/log/kubernetes/audit/audit.log \
  | jq -r 'select(.stage=="ResponseComplete") | [.verb, (.objectRef.resource // "-"), (.objectRef.subresource // "-")] | @tsv' \
  | sort | uniq -c | sort -rn | head -30

# 有没有 requestObject（判断是否降到 Metadata）
sudo tail -n 500 /var/log/kubernetes/audit/audit.log \
  | jq -r 'select(.stage=="ResponseComplete") | has("requestObject")' | sort | uniq -c
```

**失败分支**：日志被轮转掉时 `tail` 只能看到最近一段，需先 `ls -lt` 找最老文件；`jq` 遇到半行会报 `parse error`，用 `tail -c` 截取完整行或 `jq -c . 2>/dev/null`；`--audit-log-format=legacy` 时不是 JSON，`jq` 全部失败，需要先确认格式。

### Step 3 计算缺口窗口

**目的**：把「什么时候断的」精确到分钟，供后续关联。

**命令**：

```bash
kubectl get --raw /metrics | grep -E 'apiserver_audit_event_total|process_start_time_seconds'
kubectl -n kube-system get pod -l component=kube-apiserver \
  -o jsonpath='{range .items[*]}{.metadata.name}{" restarts="}{.status.containerStatuses[0].restartCount}{"\n"}{end}'
sudo ls -lt /var/log/kubernetes/audit/ | head
sudo stat -c '%y %s %n' /var/log/kubernetes/audit/audit.log
```

**失败分支**：`/metrics` 需要 `nonResourceURLs` 权限，403 时改用节点上 `curl -k https://127.0.0.1:6443/metrics` 加证书；指标只保留当前进程生命周期，重启前的值看不到，需要用 Prometheus 历史；容器 restartCount 在静态 Pod 重建后会归零，不能当作唯一依据。

### Step 4 找 kubelet 旁路与运行时旁证

**目的**：确认是否存在「apiserver 没记但确实执行了」的动作。

**命令**：

```bash
# 节点上：kubelet 端口与凭据
sudo ss -lntp | grep -E '10250|10255'
sudo ls -l /var/lib/kubelet/pki/kubelet-client-current.pem

# 用 kubelet.conf 里的客户端证书直连（只读端点，验证可达性）
sudo sed -n '1,40p' /etc/kubernetes/kubelet.conf
sudo kubectl --server=https://127.0.0.1:10250 \
  --kubeconfig /etc/kubernetes/kubelet.conf \
  --insecure-skip-tls-verify get --raw /pods | head -c 300

# 运行时与内核侧
sudo journalctl -u kubelet --since "2026-12-01" | grep -iE 'exec|start container' | tail
sudo crictl ps -o json | jq -r '.containers[] | [.id, .state, .createdAt] | @tsv' | head
```

**失败分支**：证书路径因发行版而异（`/var/lib/kubelet/pki/` 下可能有多个轮转文件）；10250 返回 403 说明 webhook 授权拒绝，正好说明 SAR 路径存在；`crictl` 需要 root 与正确的 runtime endpoint，containerd 默认 `/run/containerd/containerd.sock`。

### Step 5 出报告并列出可恢复副本

**目的**：给出缺口范围、旁路证据与可恢复来源。

**命令**：

```bash
cat > audit_gap.md <<'EOF'
| 项 | 值 |
| --- | --- |
| 缺口起点 | 最后一次完整事件 / 进程启动时间 |
| 缺口原因 | policy None / level 降级 / 后端失效 / 文件轮转 |
| 缺失事件类 | pods/exec, secrets get, ... |
| 旁路证据 | 10250 连接、SAR、Falco exec |
| 可恢复副本 | 云审计、SIEM、etcd revision、Git 历史 |
EOF
```

**失败分支**：不要用「审计文件最后修改时间」直接当缺口起点（轮转也会改 mtime）；`process_start_time_seconds` 只能证明重启，不能证明改的是审计配置，需要与清单 mtime 联合；报告里把「未验证」的推断单独列一节。

## 常见变体与绕过

1. **全局 level 改成 None**：审计文件还在写（健康检查之类），但业务事件全无；`apiserver_audit_event_total` 不会归零（仍有事件），只有内容变了，最容易被忽略。
2. **只降 `secrets` 的 level**：Secret 读取不再有 `requestObject`，但 `get` 事件还在；凭据窃取的时间线因此断掉。
3. **`userGroups` 排除 `system:masters`**：管理员组的操作一条不记，普通用户照记；`system:masters` 是内置组，排除后几乎无法从审计里发现管理员动作。
4. **`--audit-log-path=/dev/null`**：审计「开着」，全写进黑洞；文件大小为 0 或不存在，指标正常。
5. **调小 `--audit-log-maxbackup`/`maxsize`**：历史被快速轮转覆盖，文件仍在，取证窗口缩短到小时级。
6. **webhook 后端指向不可达地址**：`blocking` 模式下 API 会变慢甚至失败（容易被发现），`batch` 模式下静默丢事件（更隐蔽）。
7. **直接摘掉 audit 相关 flag**：kubeadm 重新生成清单，apiserver 重启后完全没有审计；重启痕迹是唯一线索。
8. **policy 文件替换但保留 mtime**：`touch -r` 把 mtime 改回旧值，静态 Pod 不会因此重启（内容变了但 kubelet 只看文件变化），需要比对 hash 或 etcd/Git 副本。
9. **kubelet 直连 exec**：不经 apiserver，没有 `pods/exec` 事件；见「核心知识点」的边界分析。
10. **ephemeral containers**：`kubectl debug` 走 `pods/ephemeralcontainers` 子资源，容易被只覆盖 `pods/exec` 的规则漏掉。
11. **托管集群关日志导出**：EKS 关 CloudWatch log type、AKS 删诊断设置、GKE 关 Data Access；审计本身可能还在，但你看不到。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 备注 |
| --- | --- | --- |
| `kubectl -n kube-system get pod` | 取 apiserver 静态 Pod 与 command | 托管集群不可用 |
| `kubectl get --raw /metrics` | 审计计数器与启动时间 | 需要 nonResourceURL 权限 |
| `jq` | 解析 audit JSON | 半行会报错 |
| `journalctl -u kubelet` | 静态 Pod 重建痕迹 | 需要节点权限 |
| `crictl ps/inspect` | 容器状态与重启 | 需 root |
| `etcdctl get --rev` | 对象历史版本 | 依赖未压缩 |
| `ss -lntp` | 10250/10255 监听 | 判断旁路可达性 |
| `curl --cert ...` | 验证 kubelet 端点 | 只读端点优先 |
| `kubectl auth can-i` | 权限边界 | 不能证明审计存在 |
| `kubectl get --show-managed-fields` | ConfigMap 改动者 | 1.18+ |
| `audit2rbac` | 从审计反推 RBAC | 只读分析 |
| `falco` | 内核侧 exec 事件 | 依赖 Falco 存活 |

只读巡检脚本（bash，全部为读操作，不改集群）：

```bash
#!/usr/bin/env bash
#只读：汇总 apiserver 审计配置与缺口线索
set -uo pipefail

echo "== apiserver flags =="
kubectl -n kube-system get pod -l component=kube-apiserver \
  -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{.spec.containers[0].command}{"\n"}{end}' 2>/dev/null |
  tr ',' '\n' | grep -i audit || echo "no apiserver pod (managed control plane?)"

echo "== audit metrics =="
kubectl get --raw /metrics 2>/dev/null |
  grep -E '^apiserver_audit_(event|error|requests_rejected)_total' || echo "metrics unavailable"

echo "== audit policy file =="
for f in /etc/kubernetes/audit-policy.yaml /var/lib/rancher/k3s/server/audit.yaml; do
  [ -f "$f" ] && { echo "$f"; sha256sum "$f"; stat -c '%y' "$f"; }
done

echo "== audit log tail =="
LOG=/var/log/kubernetes/audit/audit.log
if [ -f "$LOG" ]; then
  stat -c '%y %s' "$LOG"
  tail -n 1 "$LOG" | head -c 200; echo
fi

echo "== kubelet ports =="
ss -lntp 2>/dev/null | grep -E '10250|10255' || echo "not listening / no permission"
```

脚本只读，可在比赛现场直接对控制面节点执行；输出用于判断「审计是否启用、断在哪、是否可旁路」。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把「有审计文件」当「审计正常」 | level 为 None 时文件仍可能有健康检查事件 | 统计 `objectRef.resource` 分布，看关键资源是否为 0 |
| 用文件 mtime 当缺口起点 | 轮转也会更新 mtime | 用最后一条完整事件的 `stageTimestamp` |
| 认为改配置会被审计 | apiserver 不审计自己的启动参数 | 查清单 mtime、kubelet 日志、云控制面 |
| 把 kubelet 直连当「完全无痕」 | SAR、网络流、内核事件仍可能留痕 | 查 `subjectaccessreviews`、CNI 流日志、Falco |
| 忽略 `--audit-log-format` | legacy 格式下 `jq` 全失败 | 先看首行是否 `{` |
| 把 CloudTrail 当审计日志 | 只记录 `UpdateClusterConfig`，不含请求内容 | 区分控制面操作与 K8s 审计事件 |
| 认为 etcd 有审计副本 | etcd 只有对象，没有审计事件 | `etcdctl get` 找不到 audit 路径 |
| 忽略 ephemeral containers | 只查 `pods/exec` 会漏 `pods/ephemeralcontainers` | 统计 subresource 分布 |
| 把 apiserver 重启当唯一证据 | 升级、OOM 也会重启 | 与清单 mtime、policy hash 联合判断 |

## 进阶方向

- **审计后端的丢弃语义**：`batch` 模式下缓冲区满会丢事件，`blocking` 模式下会阻塞请求；两种模式在指标上的表现不同，值得做对照实验（未验证具体阈值）。
- **静态 Pod 的写入者**：kubelet 只监视目录，谁写的文件取决于节点上的进程；容器内的写操作可能来自特权 Pod 的 hostPath 挂载，这条链需要节点侧 eBPF 才能闭合（未验证）。
- **托管控制面的日志保留**：EKS CloudWatch 日志组的保留期由用户设置，默认可被改短；GKE 的 `_Required` 400 天是硬下限；AKS 取决于 LA 保留期。
- **审计与 admission 的顺序**：审计在 admission 之后记录 `ResponseComplete`，被 admission 拒绝的请求仍有事件；若某类请求完全消失，可能是 admission 层被改而不是审计。
- **`subjectaccessreviews` 的审计覆盖**：多数默认 policy 不覆盖 `authorization.k8s.io`，导致 kubelet 旁路的 SAR 也看不到；这是检测侧可以直接补的规则。

## 参考来源

- [Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) （访问于 2026-12-14）
- [kube-apiserver Audit Configuration (v1)](https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/) （访问于 2026-12-14）
- [Kubelet authentication/authorization](https://kubernetes.io/docs/reference/access-authn-authz/kubelet-authn-authz/) （访问于 2026-12-14）
- [kube-apiserver command line reference](https://kubernetes.io/docs/reference/command-line-tools-reference/kube-apiserver/) （访问于 2026-12-14）
- [Controlling Access to the Kubernetes API](https://kubernetes.io/docs/concepts/security/controlling-access/) （访问于 2026-12-14）
- [Encrypting Data at Rest](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/) （访问于 2026-12-14）
- [Authorization Overview](https://kubernetes.io/docs/reference/access-authn-authz/authorization/) （访问于 2026-12-14）
- [Nodes](https://kubernetes.io/docs/concepts/architecture/nodes/) （访问于 2026-12-14）
