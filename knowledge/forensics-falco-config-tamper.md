---
title: "CTF Forensics - Falco ConfigMap 与规则篡改"
categories: ["forensics"]
topics:
  - "规则加载链：ConfigMap、volume 与 falcoctl"
  - "ConfigMap/DaemonSet 改动的 API 审计与 managedFields"
  - "Helm release Secret 与回滚历史"
  - "sidecar 与 DaemonSet 的覆盖差异"
  - "告警真空期与 Falco 自身存活证据"
signals:
  - "`falco-rules` ConfigMap 的 `resourceVersion`/`managedFields.time` 晚于缺口起点"
  - "DaemonSet `falco` 的 `generation` 增加，而 Pod 模板里只是规则文件变化"
  - "`falco` 容器 `restartCount` 递增，`falcoctl` init 容器日志出现规则同步"
  - "规则出现 `enabled: false`，或 `exceptions` 精确指向某个 `container.image.repository`"
  - "Falco 输出从 JSON 变文本，SIEM 的 `output_fields` 字段整体缺失"
  - "`falco-exporter` 的告警计数在 T 后归零，而集群其它指标正常"
  - "Helm release Secret 多出一个 revision，`helm history` 时间与缺口对齐"
  - "`falcoctl` 配置的 OCI artifact 指向非官方 registry 或旧 tag"
load_when: "怀疑 Falco 规则被禁用、配置被改或告警管线被切断，需要判断改动者与补证路径时加载本文"
---

# CTF Forensics - Falco ConfigMap 与规则篡改
> **适用版本**：Falco 0.3x 线（2024–2026）与 falcosecurity Helm chart；规则格式、`falco.yaml` 键与 `falcoctl` 行为随小版本演进，以目标集群实际版本为准。
> **最后更新**：2026-12-14
> **覆盖**：改规则、关规则、改输出通道、摘 DaemonSet/sidecar、换 OCI artifact，以及这些动作在 API 审计、managedFields、Helm 历史与节点文件层留下的痕迹。
> **参考**：文末 8 条 Falco 官方文档与 chart/仓库链接；具体配置项名称以对应版本文档为准。
> **边界**：与 `knowledge/forensics-k8s-audit.md` 分工——那边写 API server 审计本身，本文写 Falco 这一层的规则与告警缺口；容器层见 `knowledge/forensics-container-overlay.md`，K8s 审计降级见 `knowledge/forensics-k8s-audit-downgrade.md`。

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

Falco 的缺口有两种：**规则被改**（还在跑，但不再告警）和**进程没了**（DaemonSet 被删、Pod 崩了、输出断了）。前者在 API 对象里留痕，后者在工作负载状态里留痕。先看 Falco 是否还活着，再看规则是否还是原来那份。

| 观察点 | 说明 |
| --- | --- |
| `falco-rules` ConfigMap 的 `managedFields[].time` 落在 T 附近，`manager` 是 `kubectl-edit` | 有人手工改规则；`manager` 是 `helm` 则是发布引入 |
| ConfigMap 的 `data` 里规则条数变少，或出现 `enabled: false` | 定向禁用；比删 ConfigMap 隐蔽 |
| `condition` 里多了 `and not proc.name in (...)` 或 `exceptions` 指向特定镜像 | 白名单式放行，规则本身还在 |
| `falco.yaml` 的 `json_output` 变 `false`，或 `priority` 调高 | 输出被降级，SIEM 解析失败或只留高危 |
| `file_output.filename` 指向 `/dev/null`，或 `http_output` 指向不可达地址 | 输出被引流，Falco 仍正常跑 |
| DaemonSet `generation` 增加、`kubectl rollout history` 多一版 | 规则通过模板变更下发；`change-cause` 可能为空 |
| `falco` Pod 的 `restartCount` 在 T 后递增且 `Last State` 是 `Completed`/`Error` | 规则改坏导致重启，或人为重启加载新规则 |
| `falco-exporter`/metrics 的告警计数在 T 后归零，节点与容器指标正常 | 告警管线断，不是集群静默 |
| Helm release Secret 出现新 revision，`helm history` 显示 `superseded` | 通过 `helm upgrade` 改配置，旧值仍在 Secret 里 |
| `falcoctl` 配置的 registry/tag 变化 | 规则从 OCI 拉取，ConfigMap 可能根本没动 |

最常见的误判是「ConfigMap 没变，所以规则没变」。如果部署使用 `falcoctl` init container 或 sidecar follow，规则可能在 Pod 启动时从 OCI 拉取并写入 `emptyDir`，ConfigMap 只是初始值；此时真正的规则来源是 `falcoctl.yaml` 与镜像 tag。

## 核心知识点

### 规则加载链：ConfigMap → volume → falco 进程

Falco 启动时按 `rules_files` 顺序加载规则文件，后面的文件可以覆盖前面的规则（同名规则以最后加载为准）。Helm chart 的典型链路是：

1. ConfigMap 存 `falco.yaml`、`falco_rules.yaml`（有时还有 `falco_rules.local.yaml`、`application_rules.yaml`）。
2. kubelet 把 ConfigMap 以 volume 形式挂到 `/etc/falco`，投影卷通过 `..data` 符号链接原子切换。
3. 容器内 `falco` 进程读取文件；**改 ConfigMap 不会自动让运行中的 Falco 重载规则**，通常要重启 Pod（部分版本支持向进程发信号热加载，以版本窗口为准）。
4. 若 chart 启用了 `falcoctl` init container，规则先由 `falcoctl artifact install` 拉到 `emptyDir`，Falco 从那里读；ConfigMap 里的规则可能只是兜底。

这条链决定了三个可动手的位置：ConfigMap（K8s 对象层）、挂载文件（节点层）、OCI artifact（供应链层）。三者的取证入口完全不同：ConfigMap 看 API 审计与 `managedFields`，文件看 mtime 与 inode，artifact 看 registry 与 `falcoctl` 配置。

规则覆盖的语义也要注意：`falco_rules.local.yaml` 默认在列表末尾，攻击者只要在 local 文件里重定义同名规则，就能覆盖官方规则，而 `falco_rules.yaml` 看起来完全没动。

### 改配置这个动作被谁审计：API 审计、managedFields 与 Helm 三份记录

改 Falco 配置至少有三种路径，留下的证据不同：

- **`kubectl edit/patch` ConfigMap**：写入 `configmaps` 资源，kube-apiserver 审计里是一条 `update`/`patch`，`objectRef.namespace=falco`。level 为 `Metadata` 时能看到 `user.username`、`sourceIPs`、`userAgent`；level 为 `RequestResponse` 时还能看到 `requestObject` 的完整 diff（这也是为什么攻击者常先把审计降级）。
- **`helm upgrade`**：渲染后的清单写入 API，`managedFields` 的 `manager` 通常是 `helm`；Helm 3 把每次 release 的完整 manifest 与 values 存进 `sh.helm.release.v1.<release>.v<revision>` Secret，`helm get manifest --revision N` 可以还原任意一版。
- **改节点上的文件**：直接编辑 `/etc/falco/falco_rules.yaml` 或 hostPath 挂载的规则文件，绕过 API 审计；痕迹是文件 mtime/ctime、inode 变化、Falco 容器重启。若规则来自只读 ConfigMap 卷，节点层改的是投影文件，kubelet 下一次同步会覆盖回去，所以这种手法通常配合 `emptyDir` 或 hostPath。

`managedFields` 是对象内的「最后写入者」记录：`manager`、`operation`（`Update`/`Apply`）、`time`、`fieldsV1`。它可以被 server-side apply 改写，也可以被 `kubectl apply --server-side --field-manager=<name>` 伪装成任意 manager，因此它只能作为线索，不能作为定论。

### sidecar 与 DaemonSet：两种部署的缺口形状

| 维度 | DaemonSet（chart 默认） | sidecar |
| --- | --- | --- |
| 覆盖 | 每个节点一个 Falco，覆盖全部 Pod | 只覆盖注入了 sidecar 的 Pod |
| 规则来源 | ConfigMap + `falcoctl` init/follow | Pod spec 里的 volume/args，随应用发布 |
| 权限 | hostPID、hostPath、eBPF/kmod | 共享 Pod 命名空间，权限更小 |
| 篡改入口 | ConfigMap、DaemonSet、节点文件 | 应用 Deployment/Pod 模板 |
| 审计落点 | `configmaps`/`daemonsets` 更新 | `deployments`/`pods` 更新 |
| 缺口特征 | 全集群告警消失 | 只有部分业务 Pod 静默，容易被当成「没事件」 |

sidecar 的隐蔽性更高：攻击者只需要改一个应用的 Deployment，把 sidecar 容器删掉或把规则 volume 换成空目录，影响面仅限该应用，而集群级监控看不到「Falco 掉线」。反过来说，sidecar 的改动一定在应用发布历史里，`kubectl rollout history` 与镜像 tag 是强证据。

### 时效性：当前版本窗口与失效分层

| 版本 / 机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Falco 0.3x 线（2024–2026） | 规则 YAML 结构、`falco.yaml` 键 | 基本稳定，小版本有键位调整；以 `falco --version` 与 chart 为准 |
| modern eBPF 驱动（0.35 起） | 无内核模块，容器内加载 | 2026 主流；kmod 仍可使用 |
| `k8s_audit` 插件 | 依赖 apiserver audit webhook | 仍有效；apiserver 审计关掉即失明 |
| `falcoctl` OCI 分发 | 规则可绕过 ConfigMap 热更新 | 仍有效；需显式启用 follow |
| `managedFields`（1.18+） | 记录 manager/time/operation | 仍可用；SSA 可伪造 manager |
| Helm 3 release Secret | 保留历史 revision（默认上限 10） | 仍可用；超限后旧 revision 被清 |
| 规则热加载 | 多数部署需重启 Pod | 部分版本支持信号重载，未验证全部版本 |

「时效性」在 Falco 上体现为配置键的漂移：`engine.kind` 的取值、`k8s_audit` 插件是内置还是外置、`falcoctl` 的 artifact 名称都随版本变过。写检测规则时不要硬编码某个键名，先看目标版本的 `falco --help` 与 `/etc/falco/falco.yaml`。

### 告警真空期：怎么证明 Falco 曾经活着又停止

「没有告警」本身不是证据，要证明「本该有告警」。三个层次：

1. **存活证据**：Falco 启动日志会打印版本、驱动类型、加载的规则数与规则文件列表；`falco` Pod 的 `startTime`、`restartCount`、`lastState` 能还原重启；`falco-exporter` 的 `/metrics` 有进程与规则指标。
2. **基线事件**：选一条高频、低误报的规则（例如「容器内启动 shell」），在正常时段应当周期性命中；缺口期间该规则计数为 0，而同类容器仍在运行，就是真空期。
3. **输出链路**：Falco 的 `json_output`、`file_output`、`http_output`、`grpc_output` 任一环被改，都会让「事件产生了但没送达」。检查顺序是「Falco 进程 → 输出配置 → 下游 collector/SIEM」。

真空期的长度 = 从最后一次可信告警到恢复告警的时间。注意 Falco 的 `priority` 过滤发生在输出前：把 `priority` 从 `notice` 调到 `critical`，低优先级规则仍然匹配、仍然计数（部分 metrics 会体现），但不会输出——这类「半静默」最难判断。

### 矛盾点：规则没变但行为变了

以下组合说明改动不在规则文本里：

- ConfigMap 的 `data` 与 Git 里的版本一致，但 Pod 挂载的是 `emptyDir`，实际规则来自 `falcoctl` 拉取的 artifact → 查 `falcoctl.yaml` 与 registry。
- 规则文本一致，但 `falco.yaml` 的 `rules_files` 顺序变了，`local` 文件覆盖了官方规则 → 比对渲染后的完整文件列表。
- 规则与配置都一致，但 Falco 进程启动参数里多了 `--disable-source` 或 `-o` 覆盖项 → 查 DaemonSet 的 `args` 与 `env`。
- 一切一致，但输出下游的 ConfigMap（fluent-bit/syslog-ng）被改 → Falco 侧无异常，SIEM 侧断流。

对账时把「规则 hash、配置 hash、启动参数、输出目标」四样一起比，任何一样不同都足以解释行为变化。

## 攻击链与解题流程

### Step 1 固定部署形态与规则来源

**目的**：先确认 Falco 是 DaemonSet 还是 sidecar、规则来自 ConfigMap 还是 OCI。

**命令**：

```bash
NS=falco
kubectl -n "$NS" get ds,deploy,cm,pods -o wide
kubectl -n "$NS" get ds falco -o jsonpath='{.spec.template.spec.containers[*].name}{"\n"}{.spec.template.spec.containers[*].image}{"\n"}'
kubectl -n "$NS" get ds falco -o jsonpath='{.spec.template.spec.containers[?(@.name=="falco")].args}{"\n"}'
kubectl -n "$NS" get cm -o custom-columns=NAME:.metadata.name,AGE:.metadata.creationTimestamp
helm -n "$NS" history falco 2>/dev/null || echo "not helm-managed"
```

**失败分支**：release 名不叫 `falco` 时 `helm history` 为空，用 `helm list -A` 找；Falco 可能是 Operator 管理的（`Falco` CRD），此时要看 operator 的 `Falco` 资源而不是 DaemonSet；sidecar 模式没有独立 DaemonSet，改查应用的 Deployment。

### Step 2 比对规则与官方 artifact

**目的**：确认规则是「被改过」还是「版本本来就旧」。

**命令**：

```bash
# 渲染后的规则内容与 hash
kubectl -n falco get cm falco-rules -o jsonpath='{.data.falco_rules\.yaml}' | sha256sum
kubectl -n falco get cm falco-rules -o jsonpath='{.data.falco_rules\.yaml}' | grep -nE 'enabled: false|exceptions:' | head

# 规则加载日志（启动时打印规则数与文件）
kubectl -n falco logs ds/falco --tail=100 | grep -iE 'rules|loaded|version'

# OCI 侧（若启用 falcoctl）
kubectl -n falco get cm falcoctl-config -o yaml 2>/dev/null | grep -E 'registry|refs|tag'
```

**失败分支**：ConfigMap 名因 chart 版本而异（`falco`/`falco-config`/`falco-rules`），先用 `kubectl get cm` 列全；`jsonpath` 里带点的键要转义；`falcoctl` 未启用时没有相关 ConfigMap，不能据此判断「规则一定来自 ConfigMap」。

### Step 3 用 API 审计与 managedFields 定位改动者

**目的**：找到「谁在什么时候改了哪个对象」。

**命令**：

```bash
# 对象内的最后写入者
kubectl -n falco get cm falco-rules -o yaml --show-managed-fields | sed -n '/managedFields:/,/^[^ ]/p'

# API 审计（若落在节点文件里）
sudo grep -h '"resource":"configmaps"' /var/log/kubernetes/audit/audit.log \
  | jq -r 'select(.objectRef.namespace=="falco") | [.stageTimestamp,.verb,.user.username,.objectRef.name,.sourceIPs[0]] | @tsv' \
  | tail -20

# Helm 侧还原
helm -n falco get manifest falco --revision 1 | grep -A20 'name: falco-rules'
```

**失败分支**：审计 level 为 `Metadata` 时没有 `requestObject`，看不到 diff；审计已被降级/关闭时只能靠 `managedFields` 与 Helm 历史；`managedFields` 被 SSA 改写后 `manager` 可能是伪造值，需要与 `helm history`、Git 提交交叉。

### Step 4 找告警真空期

**目的**：证明「本该有告警的时间段没有告警」。

**命令**：

```bash
# 进程与规则加载状态
kubectl -n falco get pods -o jsonpath='{range .items[*]}{.metadata.name}{" restarts="}{.status.containerStatuses[0].restartCount}{" start="}{.status.startTime}{"\n"}{end}'

# metrics（Falco 自带或 exporter；label 以实际部署为准）
POD=$(kubectl -n falco get pod -l app.kubernetes.io/name=falco -o name | head -1)
kubectl -n falco port-forward "$POD" 8765:8765 >/dev/null 2>&1 &
sleep 1; curl -s localhost:8765/metrics | grep -iE 'falco|rule' | head

# 期望事件：在业务 Pod 里执行一条会被规则命中的命令（仅授权环境）
kubectl -n default exec deploy/demo -- sh -c 'echo probe'
```

**失败分支**：Falco 未开 metrics 时 8765 无响应，改看日志与 exporter；`kubectl exec` 本身会被 API 审计记录，做「期望事件」实验时注意别把测试动作混进证据；生产环境不要执行探测命令，改用历史基线。

### Step 5 出报告并给出恢复路径

**目的**：固化「改动点、改动者、真空期、恢复方式」。

**命令**：

```bash
cat > falco_gap.md <<'EOF'
| 项 | 值 |
| --- | --- |
| 部署形态 | DaemonSet / sidecar / Operator |
| 规则来源 | ConfigMap / OCI artifact / hostPath |
| 改动对象 | cm/falco-rules, ds/falco, ... |
| 改动者 | managedFields.manager + audit user |
| 真空期 | 最后告警 → 恢复告警 |
| 恢复 | helm rollback / 重装规则 / 修输出 |
EOF
```

**失败分支**：`helm rollback` 会生成新 revision，覆盖前先 `helm get manifest` 备份当前状态；若规则来自 OCI，回滚 Helm 不一定能恢复规则，需要重新 pin artifact；报告里区分「已确认的改动」与「推断的真空期」。

## 常见变体与绕过

1. **单条规则 `enabled: false`**：只关掉最关键的几条（容器逃逸、写敏感路径），其余照常，告警量只下降一点；判据是规则条数与规则名 diff。
2. **`condition` 收窄**：加 `and not proc.name in (sh, bash)` 或限定 `container.image.repository`，规则仍在但永不命中；文本 diff 才能发现。
3. **`exceptions` 放行**：Falco 原生支持 exceptions，攻击者加一条匹配自己镜像/用户的例外，规则列表看起来完全正常。
4. **`falco_rules.local.yaml` 覆盖**：local 文件在加载顺序末尾，重定义同名规则即可覆盖官方版本，官方文件 hash 不变。
5. **`rules_files` 清空或指向空目录**：Falco 启动成功但零规则；启动日志里的规则数是最直接线索。
6. **`priority` 调高**：只输出 `critical`，低优先级规则静默；事件仍在内核层匹配，metrics 可能仍有计数。
7. **`json_output: false`**：输出变文本，SIEM 解析失败，看起来「没有告警」；下游 parser 报错是旁证。
8. **`file_output.filename: /dev/null`**：输出写黑洞，Falco 自身无异常；文件大小与 inode 是线索。
9. **删 DaemonSet 或 `helm uninstall`**：Falco 完全消失；`helm history` 有 `uninstalled` 记录，节点上容器消失。
10. **sidecar 摘除**：改应用 Deployment 删掉 sidecar 容器，只影响该应用；`rollout history` 与 Pod 模板 diff 是证据。
11. **OCI artifact 换源**：把 `falcoctl.yaml` 的 registry/tag 指向自己的规则包，ConfigMap 完全不动；供应链层证据在 registry 访问日志与镜像 digest。
12. **节点文件直改**：hostPath 或 `emptyDir` 场景下直接改 `/etc/falco/falco_rules.yaml`，绕过 API 审计；mtime 与 inode 是唯一线索。

## 工具与脚本模板

| 工具 / 命令 | 用途 | 备注 |
| --- | --- | --- |
| `kubectl -n falco get ds/cm/pods` | 部署形态与规则来源 | 先看 `args` 与 volume |
| `kubectl get --show-managed-fields` | 最后写入者 | 可被 SSA 伪造 |
| `kubectl rollout history` | 模板变更历史 | 需要 `change-cause` 才有语义 |
| `helm history/get manifest` | release 历史与旧清单 | 旧 revision 存在 Secret 里 |
| `helm get values` | 发布参数 | 可看出规则开关 |
| `falcoctl artifact info` | OCI 规则元数据 | 参数以版本帮助为准 |
| `falco --validate` | 校验规则文件 | 只读 |
| `falco -L` | 列出已加载规则 | 需在容器内执行 |
| `kubectl logs ds/falco` | 启动规则数与错误 | 最直接的存活证据 |
| `curl :8765/metrics` | Falco 自身指标 | 需开启 metrics |
| `jq` | 解析审计与 managedFields | 注意字段缺失 |
| `cosign verify` | 校验 artifact 签名 | 依赖签名配置，未验证全链路 |

只读巡检脚本（bash，全部为 get/logs，不改集群）：

```bash
#!/usr/bin/env bash
#只读：汇总 Falco 部署、规则 hash、改动者与存活状态
set -uo pipefail
NS="${1:-falco}"

echo "== workload =="
kubectl -n "$NS" get ds,deploy,pods -o wide 2>/dev/null || true

echo "== rule configmaps =="
for cm in $(kubectl -n "$NS" get cm -o name 2>/dev/null | cut -d/ -f2); do
  case "$cm" in
    *falco*)
      echo "-- $cm"
      kubectl -n "$NS" get cm "$cm" -o json |
        jq -r '.data // {} | to_entries[] | [.key, (.value | length)] | @tsv'
      ;;
  esac
done

echo "== managedFields (falco-rules) =="
kubectl -n "$NS" get cm falco-rules -o json --show-managed-fields 2>/dev/null |
  jq -r '.metadata.managedFields[]? | [.manager, .operation, .time] | @tsv'

echo "== falco args =="
kubectl -n "$NS" get ds falco -o jsonpath='{.spec.template.spec.containers[?(@.name=="falco")].args}' 2>/dev/null; echo

echo "== pods restarts =="
kubectl -n "$NS" get pods -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.containerStatuses[*].restartCount}{" "}{.status.startTime}{"\n"}{end}' 2>/dev/null

echo "== helm =="
helm -n "$NS" history falco 2>/dev/null || echo "no helm release"
```

脚本只读，可直接在比赛现场对目标集群执行；输出用于判断「Falco 是否还在、规则是否被换、谁改的」。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把「ConfigMap 没变」当「规则没变」 | 规则来自 OCI 或 local 覆盖 | 看 `falcoctl` 配置与 `rules_files` 顺序 |
| 只看规则文件不看启动参数 | `-o` 覆盖项或 `--disable-source` 改变行为 | 读 DaemonSet `args`/`env` |
| 把 `managedFields` 当铁证 | SSA 可伪造 `manager` | 与 Helm 历史、Git 提交交叉 |
| 把「无告警」当「无事件」 | 输出通道被改，事件仍在 | 查 Falco 日志、metrics、下游 collector |
| 忽略 sidecar 模式 | 集群级 DaemonSet 正常，个别应用静默 | 看应用 Pod 模板与 rollout 历史 |
| 把 `priority` 过滤当规则删除 | 规则仍匹配，计数仍在 | 对比规则列表与输出量 |
| 用 Helm 回滚恢复 OCI 规则 | 回滚后规则仍是旧的 | 重新 pin artifact tag 并重启 |
| 把 `helm uninstall` 当无痕 | history 里有 uninstalled 记录 | `helm history` 与 Secret 列表 |
| 审计降级后仍指望看到 diff | 只有 Metadata，无 `requestObject` | 从 Helm Secret 或 Git 还原旧值 |

## 进阶方向

- **Falco Operator 的 CRD 层**：`Falco` 资源与 `FalcoProfile` 可能成为新的改动入口，审计落点是 `falco.org` 组的 CRD 而不是 ConfigMap；目前资料较少（未验证）。
- **规则签名与供应链**：`falcoctl` 与 cosign 的签名校验能挡住换源，但启用率低；验证方式是检查 `falcoctl` 配置与镜像 digest。
- **输出链路下游**：Falco → fluent-bit → SIEM 的每一跳都有独立配置，缺口可能出现在任意一跳；建议按「进程 → 文件 → 网络 → 下游」四段排查。
- **eBPF 侧证据**：即使 Falco 被关，内核 eBPF 程序（若还有其它 agent）仍可能记录 exec；这是 Falco 之外的补位，需要确认节点上还有什么在跑。
- **规则热加载**：部分版本支持信号重载，攻击者改完规则不必重启，`restartCount` 不会变化；具体版本行为需实测（未验证）。

## 参考来源

- [Falco Documentation](https://falco.org/docs/) （访问于 2026-12-14）
- [Falco Rules](https://falco.org/docs/concepts/rules/) （访问于 2026-12-14）
- [Falco on Kubernetes](https://falco.org/docs/setup/kubernetes/) （访问于 2026-12-14）
- [Falco Daemon Configuration Options](https://falco.org/docs/reference/daemon/config-options/) （访问于 2026-12-14）
- [Kubernetes Audit Events source](https://falco.org/docs/concepts/event-sources/k8s-audit/) （访问于 2026-12-14）
- [falcosecurity/falco (GitHub)](https://github.com/falcosecurity/falco) （访问于 2026-12-14）
- [Falco event sources and drivers](https://falco.org/docs/event-sources/drivers/) （访问于 2026-12-14）
- [helm history](https://helm.sh/docs/helm/helm_history/) （访问于 2026-12-14）
