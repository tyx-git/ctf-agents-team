---
title: "CTF Forensics - Kubernetes 审计日志与集群取证"
categories: ["forensics"]
topics:
  - "audit policy 的 level 与四个事件阶段"
  - "requestResponse 级记录的字段语义与行为映射"
  - "etcd bbolt 快照、mvcc revision 与被删除对象回溯"
  - "Secret/ConfigMap 的 encryption at rest 前缀与解密前提"
  - "Pod 生命周期、kubelet 与容器日志落点"
  - "托管集群（EKS/AKS/GKE）审计日志的去向差异"
signals:
  - "文件头出现 magic 0xED0CDAED，或目录下同时存在 member/、snap/、db"
  - "单行 JSON 同时含 auditID、stage、requestURI、objectRef 四个键"
  - "出现 audit.k8s.io/v1 的 Policy 对象，或 apiserver 启动参数含 --audit-log-path"
  - "键名带 /registry/secrets/ 前缀，或值以 k8s:enc:aescbc:v1: 开头"
  - "路径形如 /var/log/pods/namespace_pod_uid/container/0.log"
  - "CloudWatch 日志组 /aws/eks/cluster-name/cluster，或 AKS 的 kube-audit-admin 类别"
  - "etcd 快照里存在 compact_rev_key，或读 --rev 时报 required revision has been compacted"
load_when: "题目给出 k8s 审计日志、etcd 快照、节点磁盘镜像或云上集群日志，需要还原谁在何时对哪个对象做了什么时加载本文"
---

# CTF Forensics - Kubernetes 审计日志与集群取证

> **适用版本**：Kubernetes 1.19–1.33（audit.k8s.io/v1，v1beta1 在 1.24 后基本绝迹）；etcd 3.4/3.5 的 bbolt 数据文件；containerd/CRI-O 的 CRI 日志格式
> **最后更新**：2026-12-13
> **覆盖**：审计策略与事件阶段、requestResponse 字段判读、etcd bbolt/mvcc 深度解析、Secret 静态加密前缀、Pod 日志路径、删除对象的 revision 回溯
> **参考**：Kubernetes Auditing 官方文档、apiserver-audit.v1 API 参考、Encrypting Confidential Data at Rest、etcd bbolt 项目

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

### 判读信号（看到 X 说明 Y）

- 目录下 `member/`、`snap/`、`db` 三件套齐全，`db` 偏移 16 字节之后是 `0xED0CDAED` → 这是 etcd v3 的 bbolt 单文件数据库，可以完全离线打开，不需要集群。
- 一行一个 JSON、含 `auditID`/`stage`/`requestURI`/`objectRef` → kube-apiserver 审计日志（audit.k8s.io/v1 的 Event），行序即时间序，不保证严格有序。
- 同一 `auditID` 出现多条而 `stage` 只有 `RequestReceived` → 响应阶段被 `omitStages` 丢弃或请求未完成；**不能**据此断言操作成功。
- `responseStatus.code` 为 200/201 但 `requestObject` 为空 → 策略只到 `Metadata` 或 `Request` 级，请求体没有落盘，必须换证据源。
- `objectRef.subresource` 是 `exec`、`attach`、`portforward` 或 `proxy` → 交互式进入容器；`?command=` 的 query 往往在 `requestURI` 里，这是拿命令原文的最近路径。
- `user.username` 形如 `system:serviceaccount:<ns>:<sa>` → 工作负载身份被用于调 API；配合 `sourceIPs` 落在节点网段外即为凭证外泄。
- `impersonatedUser` 非空 → 请求经过 impersonation，`user.username` 是代理者，真实操作者在 `impersonatedUser.username`，只看前者会抓错人。
- etcd 里 Secret 的值以 `k8s:enc:` 开头 → 启用了 encryption at rest，`base64 -d` 一定失败，必须先拿 provider 配置里的密钥材料。
- 存在 `/var/log/pods/<ns>_<pod>_<uid>/<container>/0.log` 且 `/var/log/containers/*.log` 是软链 → CRI 运行时；软链目标可能已被 GC，真实路径才是铁证。
- 节点上找不到 `/etc/kubernetes/manifests/kube-apiserver.yaml` 却有集群 → 托管控制面，审计日志在云侧（CloudWatch/Log Analytics/Cloud Audit Logs），节点上没有。

### 决策表（看到 X → 下一步）

| 手上的证据 | 第一个动作 | 为什么 |
| --- | --- | --- |
| 只有 `db` 单文件 | `etcdutl snapshot status db` + `bbolt buckets db` | 先确认是快照还是裸数据目录，再决定用 etcdctl 还是 bbolt 直读 |
| 只有审计日志 | `jq -r .verb` 统计后过滤 `exec/delete/create` | 高频 `get/list/watch` 会淹没关键事件，先聚合再下钻 |
| 审计日志 + etcd 快照 | 用 `objectRef.uid` 把两边对起来 | uid 是 Pod/Secret 在审计、etcd、日志目录三处的唯一公共键 |
| 只有节点磁盘镜像 | 先 `/var/lib/kubelet/pods/<uid>/`，再 `/var/log/pods` | 前者给 Pod 规格与卷，后者给容器 stdout |
| 云上 EKS | CloudWatch 日志组 `/aws/eks/<cluster>/cluster` | 控制面审计只投这里，节点上没有 apiserver 日志 |
| Secret 是密文 | 找 apiserver 的 `--encryption-provider-config` 文件 | 密钥在 EncryptionConfiguration 里，不在 etcd 里 |

### 补测清单（按序执行，命中即止）

1. `jq -r '.verb' audit.log | sort | uniq -c | sort -rn` —— 先看动词分布，异常动词一眼可见。
2. `jq -r 'select(.objectRef.subresource!=null) | "\(.verb) \(.objectRef.resource)/\(.objectRef.subresource)"' audit.log | sort | uniq -c` —— 找 exec/attach/portforward。
3. `jq -r 'select(.responseStatus.code>=400) | "\(.responseStatus.code) \(.verb) \(.objectRef.resource) \(.user.username)"' audit.log | sort | uniq -c` —— 403 密集处就是踩点或权限探测。
4. `grep -a -o '/registry/[a-z]*/[^[:cntrl:]]*' db | sort -u | head -50` —— 直接看 etcd 里有什么对象。
5. `find /var/log/pods -maxdepth 3 -name '*.log' -newermt '2026-12-13 00:00' 2>/dev/null` —— 按时间窗缩容器日志。
6. `journalctl -u kubelet --since '2026-12-13 00:00' | grep -Ei 'kill|oom|start|fail'` —— kubelet 侧的容器启停。

## 核心知识点

### audit policy 的四个阶段与 level

- Policy 是 `audit.k8s.io/v1` 的对象，字段只有 `rules`、`omitStages`；每条 rule 用 `level` 加匹配器。
- `level` 四档：`None`（丢弃）、`Metadata`（无 body）、`Request`（含 `requestObject`）、`RequestResponse`（再加 `responseObject`），粒度递增、体积也递增。
- 规则**顺序匹配、首条命中生效**，最后一条通常是 `- level: Metadata` 兜底；没有兜底会导致未匹配请求被静默丢弃。
- 四个 stage：`RequestReceived`（handler 收到、尚未处理）、`ResponseStarted`（响应头已发、body 未完，watch 类长连接主要靠它）、`ResponseComplete`（正常完成）、`Panic`（handler panic）。
- 每个 stage 单独一条 Event，`auditID` 相同，用 `auditID` + `stage` 才能拼出完整请求生命周期。
- `omitStages: [RequestReceived]` 是最常见的裁剪，用来把日志量砍半；此时 `requestReceivedTimestamp` 与 `stageTimestamp` 相等。
- 文件后端启动参数：`--audit-log-path`、`--audit-log-maxsize`（MB）、`--audit-log-maxbackup`、`--audit-log-maxage`、`--audit-log-format=json|legacy`。
- webhook 后端是**批量**投递：`--audit-webhook-config-file`、`--audit-webhook-batch-buffer-size`，落盘后是 `EventList` 而不是逐行 JSON。
- 只有配了 `--audit-policy-file` 才会真正产生审计事件；只给 `--audit-log-path` 不生效，这是「日志为空」的第一嫌疑。
- `requestReceivedTimestamp`、`stageTimestamp` 都是带微秒的 UTC RFC3339，日志里没有本地时区字段，任何时区换算都得自己做。
- 早期集群可能见到 `AuditSink` 动态审计对象，该特性已从主线移除；看到 `kind: AuditSink` 说明集群版本很老。

### requestResponse 级字段速查

| 字段 | 含义 | 取证价值 |
| --- | --- | --- |
| `auditID` | 请求级 UUID | 串联同请求的多个 stage，也是与外部 SIEM 对齐的键 |
| `stage` | 事件阶段 | 判断请求是「收到」还是「完成」，决定能否断言成功 |
| `verb` | get/list/watch/create/update/patch/delete/deletecollection | 行为分类的第一维，`create` + subresource 就是交互入口 |
| `objectRef` | resource/namespace/name/apiGroup/apiVersion/subresource/uid | 定位对象；`uid` 是跨证据源的锚点 |
| `user.username` | 认证身份 | `system:serviceaccount:`、`system:node:` 前缀直接暴露身份来源 |
| `sourceIPs` | 客户端 IP 数组 | 首元素通常是真实来源，后续可能含代理链 |
| `responseStatus.code` | HTTP 状态码 | 401/403 密集＝探测；2xx 才是既遂 |
| `requestObject` | 请求体 | 创建 Pod 时的镜像、命令、挂载；创建 RoleBinding 时的 roleRef |
| `responseObject` | 响应体 | 创建成功后的完整对象，常含 `metadata.uid` 与 `resourceVersion` |
| `annotations` | `authorization.k8s.io/decision`、`reason` | 判定 RBAC 放行/拒绝及拒绝原因 |

```bash
# 按行为聚合，找交互式入口与批量删除
jq -r 'select(.verb=="create" and (.objectRef.subresource=="exec" or .objectRef.subresource=="attach"))
       | [.requestReceivedTimestamp, .user.username, .objectRef.namespace, .objectRef.name, .requestURI] | @tsv' audit.log
```

- `pods/exec` 的 `requestURI` 形如 `/api/v1/namespaces/ns/pods/pod/exec?command=sh&stdin=true`，命令原文就在 query 里。
- `pods/log` 的 `get` 是「读日志」行为，本身常被攻击者用来找 flag。
- 删除类 `deletecollection` 一次性清空整个 namespace 资源，比单条 `delete` 更值得警惕。

### etcd bbolt 文件与 mvcc 布局

- bbolt 文件按页组织，默认 `pageSize=4096`；page 头 16 字节（id 8 + flags 2 + count 2 + overflow 4）。
- meta page 的 magic 是 `0xED0CDAED`，version=2；有两个 meta page（page 0、page 1）交替写，比较 `txid` 取大的那个才是当前状态。
- 顶层 bucket 关键有 `key`、`meta`、`lease`、`auth`；用户数据**不在**独立 bucket 里，而是作为 `key` bucket 中 mvcc 记录的 `key` 字段。
- 因此 `strings -a db | grep '/registry/'` 这种粗暴办法往往直接命中，不需要写完整解析器。
- 键前缀 `/registry/` 是 apiserver 的固定根，下分 `/registry/pods/<ns>/<name>`、`/registry/secrets/<ns>/<name>`、`/registry/configmaps/<ns>/<name>`、`/registry/serviceaccounts/<ns>/<name>`。
- 集群级资源没有 namespace 段：`/registry/clusterrolebindings/<name>`、`/registry/nodes/<name>`、`/registry/namespaces/<name>`。
- mvcc 记录包含 `key`、`create_revision`、`mod_revision`、`version`、`value`、`lease`；`version` 是改了几次，`mod_revision` 是最后一次改的 revision。
- 删除不会立刻抹掉旧 mvcc 记录，而是写一条「key 为空」的墓碑记录；`mod_revision` 等于删除发生的 revision。
- 读历史值靠 `--rev`：只要该 revision 未被压缩，`etcdctl get <key> --rev=N` 就能取回旧凭证。
- 压缩由 `--etcd-compaction-interval`（默认 5 分钟）驱动，压缩点记录在 `compact_rev_key`；超过它的 revision 会报 `mvcc: required revision has been compacted`。
- `snap/db` 就是可直接打开的 bbolt 文件，`snap/*.snap` 才是 WAL 快照；把两者搞混是最常见的开局错误。

```python
# 从裸 bbolt / 快照里枚举 /registry 键与加密前缀（依赖：标准库，无需 libleveldb）
import re, sys
data = open(sys.argv[1], "rb").read()
keys = sorted(set(m.group(0) for m in re.finditer(rb"/registry/[\x20-\x7e]{1,180}", data)))
for k in keys[:200]:
    print(k.decode("utf-8", "replace"))
enc = re.findall(rb"k8s:enc:[a-z0-9]+:v[12]:[^:\x00]{0,40}", data)
print("enc-prefixes:", sorted(set(x.decode() for x in enc))[:10])
```

### encryption at rest 前缀与解密前提

- `EncryptionConfiguration` 的 `apiVersion` 是 `apiserver.config.k8s.io/v1`，`kind: EncryptionConfiguration`，按 `resources` 分组给 provider 列表。
- provider 列表里**第一个用于写**，其余只用于读；`identity` 放在第一位等于明文写盘，这是审计里最常见的配置错误。
- 密文前缀形如 `k8s:enc:aescbc:v1:<keyName>:`、`k8s:enc:aesgcm:v1:<keyName>:`、`k8s:enc:secretbox:v1:<keyName>:`、`k8s:enc:kms:v1:...` / `k8s:enc:kms:v2:...`。
- `aescbc` 的载荷是 16 字节随机 IV 接 AES-256-CBC 密文（PKCS#7 padding），key 来自配置里 `secret` 字段的 base64。
- `secretbox` 的载荷是 24 字节 nonce 接 XSalsa20-Poly1305 密文，同样从配置取 key。
- `kms` 类 provider 的 DEK 由云 KMS 保护，离线拿不到主密钥；CTF 里遇到 kms v2 前缀基本只能转找明文备份或可用凭证。
- 改配置不会自动重写存量对象，必须显式 `kubectl get secrets -A -o json | kubectl replace -f -` 才会重新加密。
- 所以同一份快照里「一半明文一半密文」是合法状态，也是判断迁移中途的强判据。
- 明文 Secret 的值是 protobuf 序列化的 `v1.Secret`，`strings` 能看到 base64 后的 `data` 值，再 base64 解一次就是原文。
- 判断是否加密只需看前 40 字节：`etcdctl get /registry/secrets/<ns>/<name> --print-value-only | head -c 40 | xxd`。

```bash
# 明文 Secret：先取 protobuf 原文，再抽 base64 值
etcdctl get /registry/secrets/default/flag --print-value-only | strings | tail -5
# 密文 Secret：先认前缀，再去 EncryptionConfiguration 找同名 key
etcdctl get /registry/secrets/default/flag --print-value-only | head -c 48 | xxd
```

### Pod 生命周期与容器日志落点

- CRI 运行时（containerd/CRI-O）的容器日志固定在 `/var/log/pods/<namespace>_<pod>_<uid>/<container>/<restartCount>.log`。
- `/var/log/containers/<pod>_<ns>_<container>-<containerID>.log` 是 kubelet 建的软链，指向上面那个文件；Pod 删除后软链变悬空。
- 老版 dockershim 走 `/var/lib/docker/containers/<id>/<id>-json.log`，每行是 JSON 包着 `log` 字段。
- CRI 日志行格式为 `2026-12-13T10:00:00.000000000Z stdout F <payload>`，时间戳 UTC；`F` 表示整行，`P` 表示长行切分。
- `/var/lib/kubelet/pods/<uid>/` 下有 `volumes/`、`plugins/`、`etc-hosts`、`containers/`，Pod 规格可以通过 `pod.yaml` 或容器内的 `config.v2.json` 还原。
- kubelet 自身日志在 systemd journal 里，`journalctl -u kubelet` 能拿到 `SyncLoop`、`PLEG`、镜像拉取失败等记录。
- Static Pod 清单在 `/etc/kubernetes/manifests/`，kubeadm 部署的 apiserver/etcd 都以静态 Pod 形式存在。
- kubeadm 的审计策略示例写 `/var/log/kubernetes/audit/audit.log`，抓节点镜像时优先看这个路径。
- `metadata.uid` 是唯一能把「审计日志的 objectRef.uid」「etcd 键」「/var/log/pods 目录名」三处串起来的标识。
- 容器被 kill 后日志文件仍在，只有 Pod 对象被删且 GC 触发后才清理；`restartCount` 递增会生成 `1.log`、`2.log`。

### 被删除对象的残留与 revision 回溯

- 对象删除后 `/registry/...` 键消失，但 `key` bucket 的墓碑记录保留 `mod_revision`，能回答「何时删的」。
- 墓碑里 `key` 与 `value` 字段为空，所以只能拿到时间点，拿不回内容；恢复内容要找更早的 revision。
- 自动压缩默认开启时窗口很短（分钟级），只有关掉压缩或刚备份完的快照才有可回溯的历史。
- `etcdctl endpoint status -w json` 里的 `header.revision` 是当前 revision，`compact_rev_key` 是压缩下界，两者夹出可用区间。
- 带 `deletionTimestamp` 又有 `finalizers` 的对象会长期停在 Terminating，仍能在 etcd 里读到完整规格。
- Event 对象有 TTL（kubelet/apiserver 的 `--event-ttl`，默认 1h），通常比被删对象活得久一点，是补时间线的好材料。
- 节点侧 `/var/lib/kubelet/pods/<uid>` 由 kubelet GC，但 kubelet 崩溃、磁盘满或节点下线时会长期残留。
- Secret 轮换场景下，旧凭证就在旧 revision 里；还原「上一版密码」比破解当前密文容易得多。
- `resourceVersion` 与 etcd 的 `mod_revision` 同源但不保证数值相等，跨源比对要用 uid + 时间窗而不是硬等。

## 攻击链与解题流程

### Step 1 定性证据类型并锁定时间窗

**目的**：确定手上是 etcd 数据文件、审计日志还是节点文件系统，给出统一的时间基准（全部转 UTC）。

**命令**：`file db && xxd -l 32 db && etcdutl snapshot status db -w json && jq -r '.stage' audit.log | sort | uniq -c`

**失败分支**：magic 不是 `0xED0CDAED` 时不要继续按 bbolt 解析——可能是 WAL 段（`*.wal`）或 gzip 包，先 `binwalk`/`file` 判定，再退回 `strings -a | grep /registry` 的粗筛路线。

### Step 2 从审计日志重建请求时间线

**目的**：把散落的 stage 按 `auditID` 聚合成「一次操作」，得到主体、动作、对象、结果四元组。

**命令**：`jq -s 'group_by(.auditID) | map({id:.[0].auditID, t:(map(.requestReceivedTimestamp)|min), u:.[0].user.username, v:.[0].verb, r:(.[0].objectRef|"\(.resource)/\(.name)"), c:(map(.responseStatus.code)|max)}) | sort_by(.t)' audit.log > timeline.json`

**失败分支**：`jq -s` 在超大日志上会 OOM，改用 `jq -c` 流式输出后 `sort -k1` 排序；若日志是 webhook 的 `EventList`，先 `.items[]` 展平再按同一逻辑聚合。

### Step 3 定位高危动作与可疑身份

**目的**：从时间线中筛出 exec/attach、secret 读取、RBAC 绑定、namespace 级删除collection 四类行为，并区分人类账号与服务账号。

**命令**：`jq -r 'select((.objectRef.subresource=="exec") or (.objectRef.resource=="secrets" and .verb=="get") or (.objectRef.resource|test("rolebinding"))) | [.requestReceivedTimestamp,.user.username,(.impersonatedUser.username//"-"),.verb,.objectRef.namespace,.objectRef.name] | @tsv' audit.log`

**失败分支**：策略只到 `Metadata` 拿不到命令时，用 `requestURI` 的 query 串补；连 `requestURI` 都被裁掉时，转 Step 5 从容器日志和 shell history 反查。

### Step 4 从 etcd 取回对象内容（Secret/ConfigMap/Pod 规格）

**目的**：把审计日志里的 `objectRef` 变成真实数据，尤其是 Secret 的凭据与 Pod 的 command/env。

**命令**：`etcdctl get /registry/secrets/<ns>/<name> --print-value-only | strings`，历史版本用 `--rev=<mod_revision-1>`。

**失败分支**：值以 `k8s:enc:` 开头时，先在节点上找 `--encryption-provider-config` 指向的文件；若 provider 是 `kms`，离线解密不可行，改走「找明文备份 / 找仍有权限的 kubeconfig 在线 `kubectl get secret -o json`」路线。

### Step 5 闭环到容器文件层，取出 flag 或还原被删证据

**目的**：把「谁 exec 进了哪个 Pod」落到具体容器文件系统，找到写入的 flag、下载的工具或被删日志。

**命令**：`grep -a -l 'FLAG{' /var/log/pods/*/*/*.log; find /var/lib/kubelet/pods/<uid>/volumes -type f | head`

**失败分支**：日志被 `rm` 掉时，查同一目录的 `*.log.1` 轮转残留与 overlay2 的 `upperdir`（`/var/lib/docker/overlay2/<id>/diff`）；仍无则对节点内存镜像跑 Volatility3 的文件扫描插件。

## 常见变体与绕过

- **webhook 批量日志**：审计走 webhook 落到文件时是 `{"kind":"EventList","items":[...]}` 整体对象；判据是首行以 `{"kind":"EventList"` 开头而不是单个 Event，必须 `.items[]` 展平后再 `jq`。
- **只导出 admin 类别（AKS）**：AKS 的 `kube-audit-admin` 类别会剔除 get/list/watch，日志里几乎看不到 `verb=get`；缺 read 行为不代表没人读过 Secret。
- **审计被整体关闭**：apiserver 有 `--audit-log-path` 但 policy 全是 `level: None`，或压根没有 policy 文件；判据是整份日志只剩 system 组件的心跳类事件（`system:apiserver` 的健康检查）。
- **只保留 RequestReceived**：`omitStages` 写了 `ResponseComplete`，同一 `auditID` 只有一条且 `responseStatus` 全空；此时「是否成功」只能从 etcd 里对象是否存在反推。
- **时间戳被改写**：`requestReceivedTimestamp` 晚于 `stageTimestamp`，或两条相邻事件时间倒挂超过时钟漂移量级；这是日志伪造的直接判据。
- **半加密迁移态**：同一快照中部分 Secret 是明文 protobuf、部分带 `k8s:enc:` 前缀；说明配置改过但没重写存量，明文那批就是突破口。
- **impersonation 掩盖主体**：`impersonatedUser` 非空而 `user.username` 是高权限聚合层账号；判据是同一 `sourceIPs` 下 `impersonatedUser` 频繁切换，看真实操作者必须读后者。
- **快照被压缩裁剪**：只有 `snap/db` 没有 WAL，`--rev` 直接报 `mvcc: required revision has been compacted`；退路是找 `snap/*.snap` 或用墓碑的 `mod_revision` 只做时间线不做内容恢复。
- **托管控制面在节点上无痕**：节点镜像里 `/etc/kubernetes/manifests/` 只有 kubelet 配置、没有 apiserver/etcd 清单；判据成立就要立刻转向云侧日志，别在节点上死磕。
- **审计日志被轮转截断**：`--audit-log-maxbackup` 很小，最早的攻击窗口已被覆盖；判据是首行时间晚于镜像时间戳，转用 etcd 快照的 revision 或容器日志补早期行为。

## 工具与脚本模板

- `etcdutl snapshot status db -w json`：读快照的 revision/hash/总键数，判断快照新旧与是否可回溯。
- `etcdctl get <key> --print-value-only --rev=N`：按 revision 取历史值，压缩点之前的 N 会直接报错。
- `etcdctl endpoint status -w json`：拿 `header.revision` 与 `dbSize`，确定当前 revision 上界。
- `bbolt buckets db` / `bbolt keys db key` / `bbolt get db key <rev>`：不依赖 etcd server 直接遍历 bucket，适合只有单文件的场景。
- `strings -a -n 8 db | grep -a '/registry/'`：最省事的对象枚举，先出清单再精确解析。
- `jq` 的 `select`/`group_by`/`@tsv`：审计日志聚合的主力，`-c` 流式模式能吃掉 GB 级日志。
- `audit2rbac --filename audit.log --user <name>`：从审计日志反推某身份实际用到的权限，判断是否越权。
- `kubectl auth can-i --list --as=<user>`：在线验证权限边界，配合 `--as-group` 复现 impersonation。
- `kubectl get events --field-selector involvedObject.name=<pod>`：事件比对象活得久，Pod 删了事件可能还在。
- `lnav audit.log`：按 JSON 字段做时间轴浏览与过滤，比裸 `less` 高效得多。
- `plaso`/`log2timeline.py`：把审计日志、容器日志、文件系统 mtime 合成一条超级时间线。
- `trivy k8s --report summary cluster` / `kubescape scan`：评估集群配置面（含审计是否开启），适合作为取证前的环境画像。

```python
# 审计日志 → 按身份统计高危动作（依赖：标准库；用法 python stat.py audit.log）
import json, sys, collections
HOT = {("create", "pods/exec"), ("create", "pods/attach"), ("get", "secrets"),
       ("create", "clusterrolebindings"), ("deletecollection", "pods")}
cnt = collections.Counter()
with open(sys.argv[1], encoding="utf-8", errors="replace") as fh:
    for line in fh:
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        ref = e.get("objectRef") or {}
        key = (e.get("verb"), ref.get("resource") + ("/" + ref["subresource"] if ref.get("subresource") else ""))
        if key in HOT:
            who = (e.get("impersonatedUser") or e.get("user") or {}).get("username", "?")
            cnt[(who, key[0], key[1])] += 1
for (who, v, r), n in cnt.most_common(30):
    print(f"{n:5d}  {v:18s} {r:22s} {who}")
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `etcdctl get` 报 `required revision has been compacted` | 自动压缩已清理历史 mvcc 记录 | 改用墓碑 `mod_revision` 只做时间线；或找更早的 `snap/*.snap` |
| `jq` 解析审计日志报 `Invalid numeric literal` | 文件是 webhook 的 `EventList` 整体对象或 legacy 文本格式 | 先看首字节：`{` 且含 `items` 就展平，legacy 则用 `--audit-log-format=json` 重取 |
| Secret 解出来是乱码 | 值被 `k8s:enc:` 加密，或直接当 JSON 解了 protobuf | 先看前 8 字节前缀；protobuf 要用 `strings` 或 protoc 解码，不能直接 base64 |
| 审计里查不到 exec 命令 | 策略只到 `Metadata`/`Request` 级，`requestObject` 缺失 | 用 `requestURI` 的 query 串；再不行从容器日志/shell history 反查 |
| 容器日志路径存在但打不开 | `/var/log/containers/*.log` 是悬空软链 | 用 `ls -l` 找到真实目标 `/var/log/pods/...`，直接读目标文件 |
| 时间线整体偏移 8 小时 | 把 UTC 的 `requestReceivedTimestamp` 当本地时间读了 | 全链路统一用 UTC；只在展示层做时区换算，脚本里禁止隐式 `localtime` |
| 快照里搜不到目标 Pod | Pod 属 namespaced 资源，键在 `/registry/pods/<ns>/<name>`，不是 `/registry/pods/<name>` | 用 `grep -a '/registry/pods/[^/]*/<name>'` 的通配形式搜索 |
| 误把 `system:node:` 当人为操作 | kubelet 身份会自动上报节点状态，产生大量写操作 | 只保留 `sourceIPs` 非节点网段或 `userAgent` 非 kubelet 的记录再判读 |

- 验证：`etcdutl snapshot status` 输出的 `revision` 与 `bbolt` 里最大 `mod_revision` 一致，才算快照与解析结果自洽。
- 验证：同一 `auditID` 的 `RequestReceived` 与 `ResponseComplete` 两条记录时间差为正且 `responseStatus.code` 非空，才算拿到完整请求。
- 验证：`/var/log/pods/<ns>_<pod>_<uid>` 里的 uid 与审计日志 `objectRef.uid` 逐字符相同，才算把日志和对象对上。
- 验证：Secret 明文解出的 `data` 键值与 `kubectl get secret -o json` 的 base64 值可互相还原，才算解密链路正确。
- 验证：`grep -a 'k8s:enc:'` 在整库中命中数与 `encryption-provider-config` 的启用时间吻合，才算解释清楚「为什么有的能读有的不能」。

## 进阶方向

- 用 bbolt 页级解析替代正则粗筛：还原 `key` bucket 的完整 mvcc 记录（含已被删除的 `create_revision`），做「对象生命周期表」。
- 研究 `--audit-log-format=legacy` 与 json 的字段差异，写一个双格式兼容的归一化器，避免换集群就换脚本。
- 追踪 etcd WAL（`*.wal`）与 snapshot 的一致性：`consistent_index` 与 `term` 如何决定「哪些 entry 已落盘」，用于判断证据是否被人为裁剪。
- 对 kms v2 场景做可行性验证：KMS 插件是否缓存 DEK、`--encryption-provider-config` 里 `cachesize` 会不会让明文短暂落盘。
- 把审计日志与 VPC Flow / 云 LB 访问日志对齐，验证「API 调用来自集群外」这类结论，而不是只靠 `sourceIPs`。
- 构造一个仅 `Metadata` 级策略的集群，实测能否通过 `requestURI` + `etcd` 组合还原完整攻击链，形成策略等级的取证能力矩阵。

## 参考来源

- Kubernetes 官方文档：Auditing（审计策略、阶段、后端配置），https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/ （访问于 2026-12-13）
- Kubernetes API 参考：apiserver-audit.v1（Event/Policy/Level 字段定义），https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/ （访问于 2026-12-13）
- Kubernetes 官方文档：Encrypting Confidential Data at Rest（EncryptionConfiguration 与 provider 顺序），https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/ （访问于 2026-12-13）
- Kubernetes 官方文档：Logging Architecture（节点/容器日志路径与轮转），https://kubernetes.io/docs/concepts/cluster-administration/logs/ （访问于 2026-12-13）
- Kubernetes 官方文档：RBAC Authorization（RoleBinding/ClusterRoleBinding 语义），https://kubernetes.io/docs/reference/access-authn-authz/rbac/ （访问于 2026-12-13）
- Kubernetes 官方文档：Good practices for Kubernetes Secrets，https://kubernetes.io/docs/concepts/security/secrets-good-practices/ （访问于 2026-12-13）
- etcd 项目仓库（bbolt 数据文件与 mvcc 实现），https://github.com/etcd-io/etcd （访问于 2026-12-13）
- bbolt 项目仓库（页格式、bucket 遍历工具），https://github.com/etcd-io/bbolt （访问于 2026-12-13）
