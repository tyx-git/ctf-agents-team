---
title: "CTF Forensics - 容器逃逸后的宿主机日志缺口"
categories: ["forensics"]
topics:
  - "内核/运行时/编排三层日志的归属划分"
  - "pid 归因错位：NSpid、cgroup 与 audit 的 pid"
  - "逃逸原语在每一层留下的可见面"
  - "缺口定位矩阵与补采顺序"
  - "cgroup、mountinfo 与 conntrack 的残留锚"
signals:
  - "宿主机 audit 的 `pid=` 在宿主 `/proc` 里对应另一个进程，或根本不存在"
  - "`/proc/<pid>/status` 的 `NSpid:` 有三层而 `ps -o pid` 只有一层"
  - "`cgroup.procs` 里某 pid 打不开，而 `cgroup.events` 仍为 `populated 1`"
  - "kube-apiserver 审计有 `pods/exec` 且 `responseStatus.code` 为 `101`，但没有任何命令内容"
  - "`/var/log/pods/<ns>_<pod>_<uid>/<ctr>/0.log` 的条目数远少于 `crictl logs`"
  - "`audit` 的 `auid=4294967295` 且 `loginuid` 未设置"
  - "`conntrack -L` 仍有 pod IP 的条目，而 `iptables -t nat -L` 的 `KUBE-*` 链已空"
  - "`/proc/<pid>/mountinfo` 有 `overlay` 的 `upperdir=/var/lib/containerd/...` 而 `/proc/mounts` 里没有"
load_when: "现场出现「宿主机有进程但编排层无记录」或「编排层有 exec 但内核层无执行」的单侧证据时，用本文定位缺口在哪一层、如何用另一层补采，并区分轮转丢失、命名空间错位与主动清理"
---

# CTF Forensics - 容器逃逸后的宿主机日志缺口
> **适用版本**：Kubernetes 1.24–1.32、containerd 1.6–2.0、CRI-O 1.24+；内核 5.4–6.12；cgroup v2 参照 systemd 247+ 的 unified 默认
> **最后更新**：2026-12-14
> **覆盖**：三层日志的字段级定位、pid 归因的三条锚、逃逸原语的可见面、缺口矩阵、cgroup/mountinfo/conntrack 的补采
> **参考**：Kubernetes 审计与安全文档、containerd 仓库、man7 的 namespaces(7)/cgroups(7)/auditctl(8)
> **边界**：`forensics-container-overlay` 讲 overlay2 的层与快照恢复，`forensics-k8s-audit` 讲审计事件的字段级解析；本文只讨论「逃逸动作在哪些层留下缺口、缺口如何被判读与补齐」，不复述两文的镜像层与事件解析细节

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

| 看到 | 说明 | 首查 |
| --- | --- | --- |
| audit 里 `pid=` 在宿主 `/proc` 对不上 | audit 的 pid 取自 `task_tgid_vnr()`，在容器进程里是**容器内编号** | `grep NSpid /proc/<host_pid>/status` |
| 宿主 `ps` 有进程，`NSpid` 有三层 | 进程在嵌套 pid ns 内，宿主视角的 pid 与容器内 pid 不同 | `readlink /proc/<pid>/ns/pid` |
| 编排层无 `exec` 记录，宿主却多了进程 | 动作不经过 apiserver（走 kubelet 直连、docker.sock、或本地执行） | 查 kubelet `10250` 与运行时 socket |
| `pods/exec` 有记录但 `code=101` | SPDY/WebSocket 协议升级，审计**只记「连上了」不记命令** | `grep '"code":101'` 再看 `sourceIPs` |
| `crictl logs` 有条目而 `/var/log/pods` 少 | 日志文件被删/被轮转，kubelet 仍写向已删 inode | `ls -l /proc/<kubelet_pid>/fd \| grep deleted` |
| `auid=4294967295` | 容器进程没经过 PAM 的 `pam_loginuid`，`loginuid` 未设置 | `cat /proc/<pid>/loginuid` |
| `conntrack` 有 pod IP，`iptables` 链空 | 网络规则被清，连接跟踪表仍在独立存续 | `conntrack -L -s <pod_ip>` |
| `mountinfo` 有 `upperdir` 而 `/proc/mounts` 无 | 两套渲染路径不一致，或读的是不同 namespace | `stat -f -c %T /proc/<pid>/root` |
| 事件在 `init` 容器名下而非业务容器 | init 容器生命周期短，日志目录独立 | `ls /var/log/pods/<ns>_<pod>_<uid>/` |
| `kubectl debug` 起了临时容器 | 审计里是 `pods/ephemeralcontainers` 子资源，不在 `pods/exec` | 审计策略是否覆盖该子资源 |

核心判断不是「日志有没有」，而是**「这一层本来该不该有」**：apiserver 审计永远看不到容器内的命令内容；auditd 永远看不到 apiserver 的鉴权；CRI 日志永远不记录内核态动作。把期望值先写对，缺口才有意义。

## 核心知识点

### 三层日志的归属与各自的字段

| 层 | 生产者 | 落点 | 关键字段 |
| --- | --- | --- | --- |
| 内核 | auditd / eBPF 采集器 | `/var/log/audit/audit.log` | `type=SYSCALL`、`pid=`、`ppid=`、`auid=`、`uid=`、`exe=`、`comm=`、`syscall=`、`success=`、`exit=` |
| 内核 | printk | `journalctl -k` / `dmesg` | `audit(`、`overlayfs`、`cgroup`、`apparmor="DENIED"` |
| 运行时 | containerd / CRI-O / kubelet | `/var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log` | CRI 格式四段：`RFC3339Nano` 时间、`stdout`/`stderr`、`F`/`P` 标记、内容 |
| 运行时 | Docker（若有） | `/var/lib/docker/containers/<id>/<id>-json.log` | JSON 的 `log`、`stream`、`time` |
| 编排 | kube-apiserver | `--audit-log-path` 指定的文件 | `stage`、`verb`、`requestURI`、`user.username`、`sourceIPs`、`objectRef`、`responseStatus.code` |

三层之间没有共享主键，必须自己造锚：**cgroup 路径**（内核与运行时都认）、**容器 id**（运行时与编排都认）、**pod uid**（编排与日志目录都认）。任何一个跨层对照都要先落在这三个锚之一上，否则 pid 数字一定会把人带偏。

CRI 日志的时间戳是纳秒级 RFC3339，且**只有 stdout/stderr**——容器内写文件、内核态 rootkit、宿主侧 `nsenter` 都不会出现在这里。这是「日志缺口」最常见的误解来源：不是被删，是本来就不记。

### pid 归因错位：三条锚与一处断点

- **`NSpid:` 字段**：`/proc/<host_pid>/status` 里的 `NSpid:` 行按「从 init ns 到当前 ns」逐层列出 pid。三层即宿主 / 外层容器 / 内层容器。这是唯一无歧义的翻译表。
- **cgroup 路径**：v2 下形如 `/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod<uid>.slice/cri-containerd-<container_id>.scope`，路径里直接带 pod uid 与容器 id，不依赖任何 pid。
- **`/proc/<pid>/ns/pid` 的 inode**：`readlink` 得到 `pid:[4026531836]`，同 ns 共享，跨采集点可比。
- **断点**：audit 的 `pid=` 来自 `task_tgid_vnr(current)`，其数值按产生该记录的进程所在 pid namespace 解释。容器里的进程在宿主 audit 日志中常表现为 `pid=1` 一类的容器内编号，**与宿主 `/proc` 直接对照必然错位**（具体取值以版本窗口为准）。同理 `loginuid` 在容器内通常是 `4294967295`（`-1`，未设置），因为 `pam_loginuid` 没有参与容器进程的创建；`auid` 因此失去「哪个登录用户」的归因能力，只能退到 `uid` 与 cgroup。

这也是为什么容器场景下的 audit 事件必须**同时**带上 cgroup 或 `NSpid` 才能落地：单看 pid，几乎一定会把宿主上另一个无辜进程当成嫌疑对象。

### 逃逸原语与各自的可见面

不写 payload，只写每类原语在各层留下的痕迹：

| 原语 | 前置条件 | 内核层痕迹 | 运行时/编排层痕迹 |
| --- | --- | --- | --- |
| `nsenter` 进宿主 pid/mnt ns | `hostPID`、`CAP_SYS_ADMIN` 或 privileged | `setns` 默认无审计规则；宿主侧多出子进程，`NSpid` 层级变化 | 无（不进 apiserver） |
| `mount` 宿主块设备或 `/proc/1/root` | privileged 或 `CAP_SYS_ADMIN` | `type=SYSCALL` 的 `syscall=165`（`mount`）仅在规则覆盖时记录 | 无 |
| 写 `/proc/sys/kernel/core_pattern` | privileged + 宿主 `/proc` 可见 | `sysctl` 写操作默认无审计，需显式 `-w` 规则 | 无 |
| cgroup v1 `release_agent` | 必须 v1 + `notify_on_release` | `cgroup` 相关 printk | 无 |
| 挂载 `docker.sock` / `containerd.sock` | `hostPath` 挂载 | 仅 `connect` 到 unix socket，默认不审计 | 新容器由运行时直接创建，apiserver 看不到 |
| `hostPath` 写宿主 `/etc/cron.d` | 任意 pod 均可（若策略允许） | 文件写入无审计（除非有 `-w` 路径规则） | 只有 pod 创建事件，无写文件事件 |
| 覆盖宿主二进制 / 写 `ld.so.preload` | privileged 或 `/proc/1/root` 可写 | 无 | 无 |

共同点：**逃逸动作本身大多不产生编排层事件**。apiserver 只在 `exec`/`attach` 建立连接时记一条，之后在容器内发生的一切（包括进宿主 ns）都不经过它。所以「编排层没有记录」不能推出「没有逃逸」，只能推出「没走 API」。

### 缺口定位矩阵

三个问题按顺序问，答案组合直接定位层：

| 内核层 | 运行时层 | 编排层 | 结论 |
| --- | --- | --- | --- |
| 有 | 有 | 有 | 事件完整，缺的只是「内容」（exec 的命令体永远没有） |
| 有 | 有 | 无 | 动作没走 API：kubelet 直连、`docker.sock`、或节点本地执行 |
| 有 | 无 | 有 | 容器日志被删/轮转，或进程不是该容器的主进程（如 `nsenter` 后） |
| 有 | 无 | 无 | 完全在宿主侧发生：宿主本地 shell、cron、或宿主机上的独立进程 |
| 无 | 有 | 有 | 内核审计缺失：规则未覆盖该 syscall，或 auditd 停止 |
| 无 | 有 | 无 | 运行时自己起的（`crictl run`、`ctr run`），不经过编排 |
| 无 | 无 | 有 | 只有 API 调用成功，实际执行失败或发生在别处（被调度到别的节点） |
| 无 | 无 | 无 | 该事件在这三层都不被记录（如容器内纯内存操作），需要第四层（eBPF/镜像） |

矩阵的价值在于**把「没日志」变成「哪一层欠账」**。第 8 行是最难的一类：容器内的纯内存操作（`memfd` 加载、`process_vm_writev`）在 CRI 日志与 apiserver 审计里天然没有，只有 eBPF 或内存镜像能补。

### cgroup、mountinfo 与 conntrack 的残留

- **cgroup v2**：`cgroup.procs` 是进程粒度，`cgroup.threads` 是线程粒度；容器内主进程退出后目录不会立刻消失，`cgroup.events` 的 `populated` 才会归零。`cgroup.stat` 的 `nr_descendants` 能看出「曾经有过多少子 cgroup」——即便子 cgroup 已删，父级的计数回落也可作为时间线索。
- **mountinfo**：`/proc/<pid>/mountinfo` 的 `root` 与 `mount point` 字段能区分「容器 rootfs」与「hostPath 挂载」；overlay 的 `upperdir=/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/<n>/fs` 直接指向快照编号，可反查容器 id 与层。`/proc/<pid>/mounts` 没有 `mnt_id`，两者条数天然不等，别当篡改。
- **conntrack**：`conntrack -L` 的表独立于 iptables/nftables 规则存在。清空 `KUBE-*` 链后，已建立的连接仍在表里直到超时，`--orig-src`/`--reply-src` 能还原 pod IP 与对端。反过来，`conntrack` 被清而 iptables 计数不为零，则是另一种矛盾。
- **overlay 层**：容器内新增文件落在 `upperdir`，`/proc/<pid>/root` 是 merged 视图。取快照编号后可在宿主直接读 `upperdir`，绕过容器内的任何 hook。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| cgroup v1 `release_agent` | 逃逸原语依赖 v1 与 `notify_on_release` | v2 无此接口，主流发行版已 unified，该原语基本失效 |
| Kubernetes 1.25 移除 dockershim | 节点不再通过 docker 跑 k8s 容器 | 容器日志统一在 `/var/log/pods`，`/var/lib/docker` 只剩镜像与残留 |
| `pods/ephemeralcontainers`（1.23 beta、1.25 GA） | `kubectl debug` 走独立子资源 | 审计策略未覆盖该子资源时，会漏掉整条调试链 |
| `audit.k8s.io/v1`（1.12+） | 审计事件结构稳定 | 仍是编排层唯一官方证据 |
| `loginuid=4294967295` | 容器进程无登录 uid，`auid` 失效 | 至今未变，必须靠 cgroup/NSpid 补 |
| CRI 日志轮转（默认 10Mi × 5） | 旧行被删，`kubectl logs` 变短 | kubelet 默认未变，不能当删除证据 |
| `CAP_BPF`/`CAP_SYS_ADMIN` 拆分（5.8+） | 容器内加载 eBPF 采集器更难 | 采集器应挂在宿主侧，容器内只能看本 ns |
| runc 默认 capability 集 | 默认不含 `CAP_SYS_ADMIN` | 至今；`privileged: true` 才全给，这是最关键的策略判据 |

## 攻击链与解题流程

### Step 1：先固定三层证据清单

**目的**：在可能被清理的机器上，先把三层各自「现在有什么」抓成不可变快照，后续所有判断都以它为基线。

**命令**：

```bash
journalctl -k --since '-6h' --no-pager > /tmp/kernel.log
ls -l /var/log/pods > /tmp/pods_ls.txt; find /var/log/pods -name '*.log' -printf '%p %s\n' >> /tmp/pods_ls.txt
crictl ps -a -o json > /tmp/crictl_ps.json
crictl info -o json > /tmp/crictl_info.json
grep -c '"verb"' /var/log/kubernetes/audit/audit.log 2>/dev/null
auditctl -l > /tmp/audit_rules.txt; ausearch -m CONFIG_CHANGE -ts recent > /tmp/audit_conf.txt
```

**失败分支**：审计日志路径要以 apiserver 的 `--audit-log-path` 为准，常见默认是 `/var/log/kubernetes/audit/` 或 `/var/log/kube-apiserver-audit.log`，读不到时先 `ps -ef | grep kube-apiserver` 拿实参；`crictl` 需 `--runtime-endpoint`，查 `/etc/crictl.yaml`；审计被送到 webhook 而非文件时，只有远端副本。

### Step 2：把 pid 归因到容器

**目的**：用 `NSpid` 与 cgroup 两条锚，把 audit 里的容器内 pid 翻译成宿主 pid 与容器 id。

**命令**：

```bash
ps -eo pid,ppid,comm,cgroup --sort=pid | grep -i kubepods | head
for p in $(pgrep -f . ); do awk '/^NSpid:/{print FILENAME": "$0}' /proc/$p/status 2>/dev/null; done | head -20
crictl inspect <container_id> | jq '.info.pid, .status.labels'
grep -o 'cri-containerd-[0-9a-f]\{64\}' /proc/<pid>/cgroup | head -1
```

**失败分支**：`NSpid` 只在嵌套 ns 下出现，单层时没有该行，属正常；`crictl inspect` 的 `.info.pid` 在容器已退出时为 0，改用 `status.startedAt` 与日志时间对齐；容器 id 在 cgroup 路径里是 `cri-containerd-<id>.scope`（containerd）或 `crio-<id>.scope`（CRI-O），正则要分别写。

### Step 3：补内核层——审计规则与执行链

**目的**：确认「执行」这件事在内核层是否被记录，以及规则是否被中途改过。

**命令**：

```bash
ausearch -m EXECVE -ts today --success yes | head -60
ausearch -m SYSCALL -sc mount -ts today | head -20
ausearch -m CONFIG_CHANGE -ts today | head -20
auditctl -s; cat /proc/sys/kernel/audit_enabled
bpftool prog show | grep -E 'tracepoint|kprobe' | head
dmesg -T | grep -Ei 'overlay|cgroup|apparmor|selinux' | tail -20
```

**失败分支**：默认 auditd 规则集通常**只覆盖少量 syscall**，`execve` 未被覆盖时 `ausearch -m EXECVE` 为空不代表没执行；`auditctl -l` 为空即「没有任何规则」，属于配置缺失而非清理。`ausearch` 对跨天查询要用 `-ts` 的绝对时间；`audit_enabled=0` 说明审计在内核里被关掉了，此时 `journalctl -k` 也补不回来。

### Step 4：补编排层——把 `exec` 链读全

**目的**：从 apiserver 审计里把「谁在什么时候连进了哪个 pod」拉出来，并识别协议升级与非 API 路径。

**命令**：

```bash
jq -c 'select(.objectRef.subresource=="exec") | {t:.requestReceivedTimestamp, u:.user.username, ns:.objectRef.namespace, p:.objectRef.name, c:.responseStatus.code, ip:.sourceIPs}' /var/log/kubernetes/audit/audit.log
jq -c 'select(.objectRef.subresource=="ephemeralcontainers")' /var/log/kubernetes/audit/audit.log | head
jq -r 'select(.verb=="create") | [.requestReceivedTimestamp,.objectRef.resource,.objectRef.name] | @tsv' /var/log/kubernetes/audit/audit.log | tail -30
```

**失败分支**：`code=101` 是协议升级的正常返回，不是错误，也不能据此判断命令成败；`--audit-policy-file` 里 `level: None` 会把某些子资源整体丢弃，先读策略文件再判断「没有记录」的含义；审计日志轮转（`--audit-log-maxbackup`）后旧段在 `.gz` 里，`zcat` 再 `jq`。

### Step 5：结论矩阵与镜像侧补采

**目的**：把三层结果填进矩阵，对「三层皆无」的事件转到内存/镜像层取证。

**命令**：

```bash
crictl logs --since 6h <container_id> 2>&1 | wc -l
wc -l /var/log/pods/<ns>_<pod>_<uid>/<ctr>/0.log
ls -l /proc/$(pgrep -x kubelet)/fd 2>/dev/null | grep -c deleted
python3 -m volatility3 -f mem.raw linux.pslist | wc -l
python3 -m volatility3 -f mem.raw linux.proc.Maps | grep -iE 'memfd|anon' | head
```

**失败分支**：`crictl logs` 已退出容器会报 `not found`，只能读落盘日志；kubelet 的 fd 表里 `deleted` 计数大于 0 说明有被删日志文件仍被写入，可尝试 `/proc/<kubelet>/fd/<n>` 直接读回；镜像侧节点内存往往几十 GB，先按 pid 范围裁剪再 `Maps`。

## 常见变体与绕过

1. **只 `exec` 不进宿主 ns**：缺口是「本来就没有逃逸」，结果是所有层都有记录但内容为空；判断「有没有逃逸」不能靠 exec 事件，要看宿主侧是否新增进程、是否出现新的 mount。
2. **`hostPID` + `nsenter` 到 pid 1**：`setns` 默认无审计规则，宿主 audit 里只会看到一串「来源不明」的子进程，`ppid` 指向容器内 pid，形成 pid 归因的断点。
3. **privileged 容器内 `mount` 宿主盘**：`mount` syscall 是否记录完全取决于是否配了 `-S mount` 规则；默认规则集往往不含，于是内核层无痕，只剩 `dmesg` 里可能的 overlay 提示。
4. **`hostPath` 写 `/etc/cron.d`**：文件写入不产生 exec 事件，`cron` 只在自己执行时记 `CRON` 行；整条链在「写文件」与「cron 执行」之间是断的，中间没有事件。
5. **删 `/var/log/pods` 下的 CRI 日志**：kubelet/运行时仍持有已删文件的 fd 继续写入，文件在目录里消失但 inode 还活着；`/proc/<pid>/fd` 的 `(deleted)` 标记是反证。
6. **`kubectl debug` 起 ephemeral container**：审计落在 `pods/ephemeralcontainers` 子资源，多数默认策略只关注 `pods/exec`，直接漏掉；且临时容器用完即弃，`/var/log/pods` 里只有一个短命目录。
7. **直连 kubelet 的 10250 `/exec` 端点**：需要用节点凭据（`/var/lib/kubelet/pki` 或 `system:nodes` 证书），请求不经 apiserver，编排层完全没有事件；只能在 kubelet 自身日志与网络连接里找。
8. **用挂进来的 `docker.sock` 起特权容器**：新容器由 dockerd 直接创建，既没有 apiserver 事件，也不在 CRI 的 `/var/log/pods` 下，日志在 `/var/lib/docker/containers/`。
9. **动作放在 init container**：init 容器在主容器之前跑完即退，日志目录是同 pod 下的独立子目录，只按主容器名去找必然漏。
10. **清 iptables 但不清 conntrack**：网络规则被清空后，已建立连接的 conntrack 条目仍在，`--orig-src` 保留了 pod IP 与端口，可作为「曾经有过通信」的证据；反过来只清 conntrack 而规则在，则连接会被重新建立并再次入表。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读性 | 备注 |
| --- | --- | --- | --- |
| `kubectl get events -A` | 编排层事件（非审计） | 只读 | 保留期短，常已过期 |
| `kubectl auth can-i --list` | 复现某身份的权限面 | 只读 | 判断「理论上能不能」 |
| `crictl ps -a -o json` | 容器全量（含已退出） | 只读 | `-a` 才含退出 |
| `crictl inspect` | 容器 pid/labels/镜像 | 只读 | `.info.pid` 是宿主 pid |
| `crictl logs --since` | 运行时日志 | 只读 | 已退出容器不可用 |
| `ctr -n k8s.io containers ls` | 绕过 CRI 直查 containerd | 只读 | 能看到 CRI 之外的对象 |
| `ctr -n k8s.io tasks ls` | 运行中的 task 与 pid | 只读 | 与 `crictl` 交叉 |
| `journalctl -k` | 内核 printk | 只读 | 补 `dmesg` 的权限限制 |
| `ausearch -m EXECVE/SYSCALL` | 审计事件 | 只读 | 依赖规则覆盖 |
| `auditctl -l` / `-s` | 规则与内核审计状态 | 只读 | `-s` 看 backlog 与丢失计数 |
| `bpftool prog show` | eBPF 采集器是否存在 | 只读 | 判断「有没有第四层」 |
| `conntrack -L` | 连接跟踪残留 | 只读 | 需 `conntrack` 工具 |
| `nft list ruleset` / `iptables-save` | 网络规则 | 只读 | 与 conntrack 对账 |
| `falco`/`tracee` 的告警输出 | 运行时安全事件 | 只读 | 依赖部署 |
| `volatility3 linux.pslist` | 节点镜像补位 | 只读 | 三层皆无时的兜底 |

下面这段 bash 只读执行，给定容器 id 或 pod uid，把「cgroup 路径 → 全部 pid → NSpid → CRI 日志」串成一条可核对的链：

```bash
#!/usr/bin/env bash
# 只读：按容器 id 或 pod uid 输出归因链，不写任何系统路径
# 用法: ./trace.sh <container_id_prefix | pod_uid>
set -uo pipefail

KEY="${1:?需要容器 id 前缀或 pod uid}"
CG="/sys/fs/cgroup"

# 1) 定位 cgroup：v2 直接 grep，v1 需要逐控制器查
echo "=== 1. cgroup 定位 ==="
if [ -f "$CG/cgroup.controllers" ]; then
    find "$CG" -maxdepth 4 -type d -name "*${KEY}*" 2>/dev/null | head -5
else
    for d in /sys/fs/cgroup/*/; do
        [ -d "$d" ] && ls -d "$d"*"$KEY"* 2>/dev/null
    done | head -5
fi

# 2) 从 cgroup.procs 取宿主 pid（v2 只列进程；线程在 cgroup.threads）
echo "=== 2. 宿主 pid 与 NSpid ==="
CGPATH="$(find "$CG" -maxdepth 4 -type d -name "*${KEY}*" 2>/dev/null | head -1)"
if [ -n "${CGPATH:-}" ] && [ -r "$CGPATH/cgroup.procs" ]; then
    while read -r pid; do
        [ -d "/proc/$pid" ] || { echo "  pid=$pid 已不存在（cgroup 未回收）"; continue; }
        nspid="$(awk '/^NSpid:/{ $1=""; print }' "/proc/$pid/status" 2>/dev/null)"
        comm="$(cat "/proc/$pid/comm" 2>/dev/null)"
        echo "  host_pid=$pid comm=$comm NSpid:${nspid:-  <单层>}"
    done < "$CGPATH/cgroup.procs"
    echo "  populated=$(grep -h '^populated' "$CGPATH/cgroup.events" 2>/dev/null || echo 'n/a(v1)')"
else
    echo "  未找到可读的 cgroup.procs"
fi

# 3) CRI 日志规模：条目数与首末时间戳，用于判断「被删」还是「本来少」
echo "=== 3. CRI 日志 ==="
for f in $(find /var/log/pods -maxdepth 3 -path "*${KEY}*" -name '*.log' 2>/dev/null | head -10); do
    lines=$(wc -l < "$f")
    first=$(head -1 "$f" | cut -c1-30)
    last=$(tail -1 "$f" | cut -c1-30)
    echo "  $f lines=$lines first='$first' last='$last'"
done

# 4) 被删除但仍被写入的日志文件（kubelet/运行时持 fd）
echo "=== 4. 已删但仍打开的日志 ==="
for p in $(pgrep -f 'kubelet|containerd|crio' 2>/dev/null); do
    ls -l "/proc/$p/fd" 2>/dev/null | grep -i 'deleted' | grep -E '\.log' | head -3
done
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把容器内 pid 当宿主 pid | audit `pid=1` 在宿主是 systemd | `awk '/^NSpid:/' /proc/<p>/status` 逐层对照 |
| 把 `kubectl logs` 空当没日志 | 容器已退出或已轮转 | `crictl logs`、`/var/log/pods` 落盘文件、`ls -l /proc/<kubelet>/fd` |
| 把 `code=101` 当命令成功 | 审计只记协议升级 | 看 `responseStatus.status` 与后续事件，命令体永远不可见 |
| 把 `auid=4294967295` 当异常 | 容器进程无 login uid | `cat /proc/<pid>/loginuid`，属预期 |
| 把 `cgroup.procs` 空当进程已退出 | 线程可能仍在 `cgroup.threads` | `cat cgroup.threads` 与 `cgroup.events` |
| 把 `crictl ps` 空当无容器 | 默认只列 running | 加 `-a`；再用 `ctr -n k8s.io containers ls` 交叉 |
| 把 kubelet 日志轮转当主动删除 | 文件大小到 10Mi 触发轮转 | 看 `containerLogMaxSize/Files` 配置与文件名序号 |
| 只看 `/var/log/pods` 漏掉 docker | dockershim 已移除但节点可能仍有 docker 容器 | `ls /var/lib/docker/containers` 再判断是否 k8s 托管 |

判断顺序建议固定：**先问「这一层本应记录吗」→ 再问「记录的保留期到了吗」→ 最后才问「是否被删」**。前两问能解释掉大半「缺口」，把精力留给真正的第三问。

## 进阶方向

1. **kubelet 自身审计的可用性**：不同版本对 `--audit-log-path` 一类参数的支持差异很大，需按版本实测（未验证：1.2x 之后的行为）。
2. **eBPF 采集器在容器视角下的 attach 模式**：在宿主侧挂 `tracepoint/syscalls` 与在容器内挂，看到的 pid 语义不同，跨 ns 的 `bpf_get_current_pid_tgid` 取的是哪一层（未验证）。
3. **`fanotify` 补文件层**：`FAN_OPEN_PERM` 需 `CAP_SYS_ADMIN`，能否替代 audit 的 `-w` 路径监控，以及它对 overlay 上层的可见性。
4. **apiserver 审计的分片与轮转**：`--audit-log-maxsize/maxbackup/maxage` 组合出的保留窗口，与「事件缺失」的边界计算。
5. **`hostPID` 关闭后的 pid 归因**：没有 `NSpid` 多层的场景下，仅靠 cgroup 路径能否唯一确定容器（未验证：pod 重建后 cgroup 路径复用）。
6. **节点内存镜像中的容器边界**：同一台节点上多个容器的页混在一起，如何按 `mm_struct` 与 `cgroup` 归属切分。

## 参考来源

- [Auditing — Kubernetes Documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) （访问于 2026-12-14）
- [Linux Kernel Security Constraints for Pods and Containers — Kubernetes](https://kubernetes.io/docs/concepts/security/linux-kernel-security-constraints/) （访问于 2026-12-14）
- [namespaces(7) — Linux manual page](https://man7.org/linux/man-pages/man7/namespaces.7.html) （访问于 2026-12-14）
- [cgroups(7) — Linux manual page](https://man7.org/linux/man-pages/man7/cgroups.7.html) （访问于 2026-12-14）
- [auditctl(8) — Linux manual page](https://man7.org/linux/man-pages/man8/auditctl.8.html) （访问于 2026-12-14）
- [containerd — GitHub repository](https://github.com/containerd/containerd) （访问于 2026-12-14）
- [Open Container Initiative runtime-spec](https://github.com/opencontainers/runtime-spec) （访问于 2026-12-14）
- [kubernetes — GitHub repository](https://github.com/kubernetes/kubernetes) （访问于 2026-12-14）
- [proc(5) — Linux manual page](https://man7.org/linux/man-pages/man5/proc.5.html) （访问于 2026-12-14）
