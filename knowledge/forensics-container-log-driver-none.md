---
title: "CTF Forensics - 容器日志驱动 none 与节点日志清理"
categories: ["forensics"]
topics:
  - "Docker log driver none 的落盘差异"
  - "containerd CRI 日志路径与 kubelet 轮转"
  - "journald 文件删除与序列号断口"
  - "kubectl logs 的读取边界与旁路"
  - "容器日志缺口的交叉验证"
signals:
  - "docker inspect 的 LogPath 为空且 LogConfig.Type 为 none"
  - "/var/log/pods/<ns>_<pod>_<uid>/ 下只有目录没有 0.log"
  - "kubectl logs 报 not found 但 Pod 仍为 Running"
  - "journalctl --verify 报文件损坏或 __SEQNUM 跳号"
  - "containerd-shim 持有 (deleted) 的日志文件描述符"
  - "kube-apiserver 审计里 pods/exec 的 requestURI 带 command="
  - "/var/log/journal 目录 crtime 明显晚于节点装机时间"
  - "日志 shipper 的 checkpoint 有 offset 但后端没有对应流"
load_when: "样本出现容器日志缺失、kubectl logs 不可用、节点日志被清理或 journald 序列号断裂的迹象，需要判断缺口发生在驱动层、文件层还是采集层时加载本文"
---

# CTF Forensics - 容器日志驱动 none 与节点日志清理
> **适用版本**：Docker Engine 20.10 起至 2026 年现行版本；containerd 1.7–2.x；Kubernetes 1.24（移除 dockershim）起至 2026 年现行版本
> **最后更新**：2026-12-14
> **覆盖**：stdout/stderr 采集链（dockerd 日志驱动、containerd CRI、kubelet 轮转）、none 驱动的前置条件、节点 journald 清理的残留、kubectl logs 与 docker logs 的能力边界及旁路取证
> **参考**：见文末「参考来源」，均为官方文档或可复核页面，不引用无法验证的二手结论
> **边界**：本文只讨论日志采集与删除造成的证据缺口；容器可写层与 overlay 结构见 `forensics-container-overlay`，镜像历史与层内容见 `misc-docker-image-forensics`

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

容器日志的「消失」有四个层次：驱动层不写、文件层被删、轮转层被挤出、采集层没送出去。先定位层次，再谈恢复；层次判断错误会导致在空目录里反复取证。

| 观察到的现象 | 更可能的原因 | 首选验证 |
| --- | --- | --- |
| `docker logs` 报 configured logging driver does not support reading | 容器或守护进程使用 none 驱动 | `docker inspect -f '{{.HostConfig.LogConfig.Type}}'` |
| `LogPath` 为空字符串但容器 Running | none 驱动下不存在日志路径 | `config.v2.json` 的 `State.StartedAt` 与 `LogPath` |
| `/var/log/pods/...` 目录存在但 `0.log` 缺失 | 文件被 unlink，或容器 stdout 被重定向到 /dev/null | `lsof +L1` 查 shim 是否仍持有 fd |
| `kubectl logs` 返回 not found，Pod 仍 Running | CRI 日志文件路径不存在 | `crictl logs` 与 `/var/log/containers/*.log` 软链 |
| `journalctl --verify` 报 damaged 或序列号不连续 | vacuum、手工删除或文件系统损坏 | `journalctl --header` 对比各文件首尾 Seqnum |
| 节点 `/var/log/journal` 目录 crtime 晚于装机 | 日志目录被重建 | ext4 `debugfs stat` 或 xfs `stat` 取 crtime |
| 审计里有 `pods/exec` 的 command，却找不到应用输出 | 输出从未落盘，命令在容器内执行 | 对照 `LogConfig` 与容器内 shell history |
| 日志文件 inode 变了但大小归零 | truncate 而非 unlink | `stat` 的 inode、ctime 与 mtime |
| 同一 Deployment 仅个别副本无日志 | 只对目标容器关闭采集 | 对比各副本的 LogConfig 与 Pod annotations |
| shipper checkpoint 有 offset，后端无流 | 本地日志被读过之后删除 | Fluent Bit tail DB 与 Loki/ES 查询 |
| 容器可写层有应用日志文件，宿主日志为空 | 应用写文件而非 stdout | `overlay2/<id>/diff` 或 snapshotter 目录 |

## 核心知识点

### 1. 容器日志的三段落盘路径

必须先分清「谁写文件」：runc 不管日志，日志由 shim 之上的运行时组件落盘。

- Docker：`/var/lib/docker/containers/<cid>/<cid>-json.log`，轮转文件为 `<cid>-json.log.1`；容器元数据在 `config.v2.json` 与 `hostconfig.json`，其中 `LogConfig`、`LogPath`、`State.StartedAt` 是判据。
- containerd CRI：`/var/log/pods/<namespace>_<pod>_<uid>/<container>/<restart>.log`，`/var/log/containers/<pod>_<ns>_<container>-<cid>.log` 是指向它的软链。
- CRI 日志行格式为 `<RFC3339Nano> <stdout|stderr> <F|P> <payload>`；`F` 是完整行，`P` 是长行分片。分片标记在取证上可用于区分「应用自己截断」与「采集中断」。
- kubelet 轮转：默认 `--container-log-max-size=10Mi`、`--container-log-max-files=5`；轮转时把 `0.log` 改名为 `0.log.<时间戳>`，再新建 `0.log`。
- 关键边界：日志驱动只接管 stdout/stderr。应用若把日志写进容器内文件，`docker logs` 与 `kubectl logs` 永远是空的，但数据仍在可写层，删容器前都可读。
- docker 的 `attach` 走运行时 stdio，不经过日志驱动；因此 none 驱动下 `docker logs` 失败，`docker attach` 仍能看到实时输出。这个差异本身是重要判据。

### 2. none 之后，还有谁记录了这次运行

「日志驱动设成 none」只消除内容，不消除生命周期事件。攻击方视角要理解：每一个动作都有另一个组件在记账。

- dockerd 把容器 create/start/die/attach/detach/exec_create/exec_start 写入 `docker events` 流；事件带容器 ID、镜像名与时间，`--since/--until` 可回放。
- dockerd 自身的运行日志进 journald 的 `docker.service`（部分发行版用 `--log-destination` 落到 `/var/log/docker.log`），包含容器 ID 与错误。
- containerd 进 `containerd.service`；CRI 插件会记录 `StartContainer` 与容器 ID，shim 进程 stderr 也进 journald。
- 运行时状态目录：`/run/containerd/io.containerd.runtime.v2.task/<namespace>/<id>/`，内含 `config.json`、`address`（shim socket）、`log`（FIFO）。目录在容器存活期间存在，删日志不会删它。
- kubelet 日志（journald 的 `kubelet.service`）记录 Created/Started container 与镜像拉取，不含应用输出。
- kube-apiserver 审计：`pods/exec`、`pods/attach`、`pods/log` 都是审计对象；exec 的 `requestURI` 带 `command=` 参数，能还原攻击者执行了什么，但拿不到输出内容。
- etcd 里的 Pod 状态与 Event 有保留窗口（Event 默认 1 小时），跨小时后只能靠审计与运行时日志。
- cgroup 路径（`docker-<id>.scope`、`cri-containerd-<id>.scope`）与 `/proc/<pid>/cmdline` 能证明进程曾经存在，即便容器已停。

### 3. 节点日志清理的残留面

节点侧清理通常针对 journald 与 `/var/log/pods`，两类动作的残留不同。

- `journalctl --vacuum-time=1s` 或 `--vacuum-size` 会删除归档文件；`journalctl --header` 保存每个文件的首尾 Seqnum 与 File ID，删除后出现序列号缺口。
- 直接 `rm /var/log/journal/<machine-id>/*.journal*` 时，systemd-journald 仍持有文件描述符；`/proc/<journald pid>/fd` 可见 `(deleted)`，在进程重启前可复制。
- journald 的 FSS（Forward Secure Sealing）需要事先 `journalctl --setup-keys`，默认不启用；未启用时 `--verify` 只能发现结构损坏，不能证明内容未被改写。
- `Storage=volatile` 把日志放 `/run/log/journal`（tmpfs），重启即失；这既是「反取证配置」，也是取证方判断节点是否被加固过的信号。
- rsyslog/syslog-ng 的转发队列与远端副本是常见旁路；`/var/spool/rsyslog` 与 `logrotate` 状态文件 `/var/lib/logrotate/status` 会留下轮转时间线。
- auditd 若配置了 `-w /var/log/pods -p wa`，删除动作会进 audit.log；若攻击者先停 auditd，`systemctl` 的启停记录又进 journald，形成互相指认。
- ext4 删除目录项后，`debugfs -R "lsdel"` 可枚举已删 inode；ext4 journal（jbd2）可能保留最近的目录项与小块数据，XFS 则要看日志与空闲空间布局。
- 同一个 journal 文件内部条目损坏时，`--verify` 会给出偏移；跨文件缺口则说明整份归档被删，两者结论不同，不能混为一谈。

### 4. kubectl logs 能做什么、不能做什么

`kubectl logs` 不是「查容器的日志缓冲区」，而是「让 kubelet 去读一个文件」。

- 链路：apiserver 代理到 kubelet 的 `/containerLogs/`，kubelet 调 CRI `GetContainerLogs`，containerd 按路径打开文件。文件不存在就失败，与容器是否运行无关。
- `--previous` 读的是轮转出来的旧文件；旧文件被删后同样失败。
- shim 持有已删除文件的 fd，但 CRI 每次按路径 `open`，所以 `kubectl logs` 仍然报错；只有宿主上从 `/proc/<shim pid>/fd` 复制才能拿到尾部内容。
- `kubectl exec -- cat /proc/1/fd/1` 读的是容器 init 进程的 stdout 管道，可能阻塞，而且 exec 本身进审计，等于自曝。
- `kubectl attach` 会生成 `pods/attach` 审计事件；Docker 侧对应 `attach` 事件。用实时流替代日志文件，会留下比读文件更明显的痕迹。
- 日志后端（Loki、Elasticsearch、CloudWatch）里的历史副本不受节点删除影响，但受 retention 与 shipper 断点影响；shipper 的 tail DB 记录 inode 与 offset，是判断「是否读过」的关键。
- `kubectl logs --tail` 只改变返回行数，不改变读取来源；把 tail 当成「只读了末尾」会误判 shipper 的 offset，需回到文件实际长度。

### 5. 四个断口的判据

把「没有日志」变成「日志在哪一层被掐断」，需要四个独立判据互相约束。

- 驱动判据：`LogConfig.Type=none` 或 `docker info` 的 `Logging Driver: none`；配置文件 `config.v2.json` 的 mtime 应早于容器启动。
- 文件判据：日志目录 crtime、`0.log` 的 inode、软链目标；目录在而文件不在，优先怀疑 unlink。
- 序列判据：journald 每个文件的 `__SEQNUM` 首尾连续性与 `journalctl --verify` 结果；跨文件缺口说明归档被删。
- 行为判据：`State.StartedAt` 与首条日志时间之差；一个持续输出的服务在启动数秒内没有任何日志行，比「日志文件缺失」更可疑。
- 交叉判据：审计里的 exec/attach 时间点若落在「无日志区间」内，说明有人在缺口里操作过，缺口不是自然形成。
- 配置判据：`daemon.json` 与 `config.v2.json` 的 mtime 差；守护进程配置在容器创建之后才改，老容器不会回填，因此「新配置 + 老容器」是人为操作的迹象。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| Docker none 驱动（1.x 起） | 只关闭 stdout/stderr 落盘，`docker inspect` 仍留 LogConfig | 仍受支持；`config.v2.json` 是稳定残留点 |
| Docker json-file/local 驱动 | local 为二进制格式但仍支持 `docker logs` | 默认仍是 json-file，local 需显式配置 |
| Kubernetes CRI 日志路径（1.10 起） | 路径固定为 `/var/log/pods`，没有 none 等价物 | 仍固定；只能把应用输出重定向到 /dev/null 或压小文件 |
| kubelet 轮转参数（1.10 起） | 默认 10Mi×5，超出即覆盖 | 仍为默认值，可用 `containerLogMaxFiles` 调整 |
| Kubernetes 1.24 移除 dockershim | 节点不再产生 `/var/lib/docker/containers` 日志 | CRI 路径是唯一入口，旧路径只存在于老节点 |
| containerd 2.0（2024） | CRI 配置结构迁移，旧字段兼容性变化 | 2.x 为主；具体字段以对应版本文档为准 |
| journald FSS | 需预置密钥，删除可被 `--verify` 发现 | 生产默认未开启，多数节点无密封 |
| journald `Storage=volatile` | 日志落 tmpfs，重启即失 | 精简节点镜像常见，取证时先看 `journalctl --disk-usage` |
| kubeadm 默认审计策略 | `pods/exec` 等记录到 Metadata 级，`requestURI` 含 command | 仍有效；自建集群常被改成 None 级 |

## 攻击链与解题流程

### Step 1 确定日志本应落在哪一层

**目的**：先分清 Docker 还是 CRI 路径，避免在错误目录里找证据。

**命令**：

```bash
docker info --format '{{.LoggingDriver}}'
docker inspect -f '{{.HostConfig.LogConfig.Type}}|{{.LogPath}}|{{.State.StartedAt}}' <cid>
kubectl get pod <pod> -o jsonpath='{.metadata.uid}{"\n"}'
ls -l /var/log/pods/<ns>_<pod>_<uid>/<ctr>/
```

**失败分支**：宿主机无 docker socket 或权限不足时改用 `crictl info` 与 `crictl ps`；Pod 已删除则 uid 目录已回收，转 Step 4 用审计与 journald 重建。

### Step 2 判定截断点在驱动还是文件

**目的**：区分「从未写」与「写了又删」，两者的恢复策略相反。

**命令**：

```bash
jq '.HostConfig.LogConfig, .State, .LogPath' /var/lib/docker/containers/<cid>/config.v2.json
grep -E 'log-driver|log-opts' /etc/docker/daemon.json
crictl inspect <cid> | jq '.info.runtimeSpec.annotations'
```

**失败分支**：`config.v2.json` 被一并删除时，用 `docker events --since` 的 create 事件属性反推镜像与名称；镜像层里若带 `HEALTHCHECK` 或启动脚本，可证明容器确实运行过。

### Step 3 抢在释放前固定已删除但仍打开的文件

**目的**：在 shim 或 journald 退出前，把 unlink 但仍可读的内容复制出来。

**命令**：

```bash
lsof +L1 | grep -E 'containerd|docker|journal'
ls -l /proc/<pid>/fd | grep deleted
cp /proc/<pid>/fd/<n> /evidence/recovered-$(date +%s).bin
```

**失败分支**：容器已停、shim 已退出时 fd 关闭，只能转文件系统层恢复；ext4 用 `debugfs -R "lsdel"` 与 journal 回放，成功率取决于写入量，需在结论中标注「低置信」。

### Step 4 用旁路时间线补齐缺口

**目的**：在没有应用输出的情况下，仍能证明「何时、谁、做了什么」。

**命令**：

```bash
journalctl -u docker -u containerd -u kubelet --since '2026-12-13 00:00' --utc -o short-iso
docker events --since '2026-12-13T00:00:00' --until '2026-12-14T00:00:00' --filter type=container
ausearch -k podlogs -ts recent
grep -h 'pods/exec' /var/log/kubernetes/audit/*.log | jq -c '.requestURI'
```

**失败分支**：journald 已 vacuum 且无远端转发时，只剩 audit 与容器配置；此时应明确说明「内容不可恢复，只可证明生命周期」，不要把推断写成事实。

### Step 5 交叉验证并给出缺口结论

**目的**：把四条判据对齐到同一 UTC 时间轴，定位缺口区间与责任人。

**命令**：

```bash
stat -c '%n %w %y %z %i' /var/log/pods/<ns>_<pod>_<uid>/<ctr>/
journalctl --header | grep -E 'File ID|Seqnum|State'
journalctl --verify 2>&1 | tail -20
```

**失败分支**：节点与容器时区不一致时，先把所有时间统一到 UTC；`StartedAt` 与日志时间相差数小时，多半是时区而非篡改，需在报告中注明换算过程。

## 常见变体与绕过

1. 全局 `daemon.json` 设 `"log-driver": "none"`：只影响之后新建的容器，老容器 `config.v2.json` 仍保留原驱动，形成「新旧不一致」的破绽。
2. 单容器 `--log-driver none`：只藏一个容器，daemon 默认值不变；`docker info` 与单容器配置的矛盾是最快判据。
3. 应用层把 stdout 重定向到 `/dev/null`：CRI 日志文件仍被创建但恒为 0 字节，目录与文件都在，容易被误判为「没有输出」。
4. 删除 `/var/log/pods/<ns>_<pod>_<uid>` 整个目录：kubelet 不会立即重建，直到容器重启；期间 `kubectl logs` 全失败。
5. `journalctl --vacuum-*` 加手工删文件：序列号断口无法掩盖，`--header` 的首尾 Seqnum 会跳。
6. `Storage=volatile`：日志在 tmpfs，重启后连断口都不存在，只剩「目录 crtime 晚于装机」这一条。
7. 调大 `containerLogMaxFiles` 后狂写：旧内容被轮转挤出，磁盘上只剩最近窗口，看似「日志很短」。
8. 用 sidecar 把日志转发到远端后删本地：本地干净，但 shipper 的 checkpoint 与后端 retention 仍在。
9. 应用写容器内文件而非 stdout：`kubectl logs` 永远为空，但可写层有完整文件；删容器前都能取。
10. `truncate -s 0` 清空日志：inode 不变、ctime 变新，`kubectl logs` 仍能读但内容为空，和 unlink 的判据不同。
11. 修改 `log-opts`（如 `max-size`）后重建容器：新容器日志窗口变小，旧容器的 json 文件仍在，形成两代证据。
12. 只读挂载宿主目录让应用直接写盘，再由外部脚本删除：容器日志为空，但宿主目录的 inode、audit 与备份快照仍能指认。

## 工具与脚本模板

| 工具/命令 | 用途 | 关键点 |
| --- | --- | --- |
| `docker inspect` | 读 LogConfig 与 LogPath | `-f` 直接取字段，避免整份 JSON |
| `docker events` | 回放容器生命周期 | `--since/--until` 与 `--filter type=container` |
| `docker info` | 看守护进程默认驱动 | 与单容器配置比对 |
| `crictl inspect` | CRI 容器元数据 | 看 runtimeSpec 与 annotations |
| `crictl logs` | 直接读 CRI 日志文件 | 与 kubectl logs 结果对比 |
| `ctr` | containerd 原生视图 | `ctr -n k8s.io containers list` |
| `journalctl` | 节点服务日志 | `--header`、`--verify`、`-o short-iso` |
| `ausearch` | 审计事件检索 | 按 key 或 syscall 过滤 |
| `lsof +L1` | 找已删除仍打开的文件 | 关注 containerd-shim 与 journald |
| `debugfs` | ext4 删除 inode 枚举 | `lsdel`，只读挂载更稳 |
| `kubectl` | 审计与日志入口 | `--previous` 依赖轮转文件 |
| `stern` | 多容器日志聚合 | 只读，适合现场同时抓多个 Pod |
| `Fluent Bit` | 日志转发与 checkpoint | tail DB 记录 inode 与 offset |
| `stat` | 取 inode/crtime/ctime | `%w` 是 birth time，需文件系统支持 |

下面脚本只读扫描本机 Docker 容器配置，输出驱动类型、启动时间与日志文件大小，用于快速找「配置说 none 但容器在跑」的矛盾。

```python
#!/usr/bin/env python3
#只读：枚举 Docker 容器日志配置与落盘状态，不写任何文件
import glob
import json
import os

ROOT = "/var/lib/docker/containers"

def main():
    for cfg_path in sorted(glob.glob(os.path.join(ROOT, "*", "config.v2.json"))):
        try:
            with open(cfg_path, "r", encoding="utf-8", errors="replace") as fh:
                cfg = json.load(fh)
        except (OSError, ValueError):
            continue
        cid = os.path.basename(os.path.dirname(cfg_path))[:12]
        log_cfg = cfg.get("HostConfig", {}).get("LogConfig", {}) or {}
        state = cfg.get("State", {}) or {}
        log_path = cfg.get("LogPath") or ""
        size = os.path.getsize(log_path) if log_path and os.path.exists(log_path) else -1
        #driver=none 时 LogPath 为空、size=-1；容器仍 Running 即为可疑组合
        print(f"{cid} driver={log_cfg.get('Type')} running={state.get('Running')} "
              f"started={state.get('StartedAt')} log={log_path or '-'} size={size}")

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `kubectl logs` 失败当成容器没有输出 | Pod Running 但日志报 not found | 到节点看 `/var/log/pods` 与 `crictl logs` |
| 认为删文件就立即释放 | 磁盘空间不降，`lsof` 有 deleted 项 | `lsof +L1` 与 `/proc/<pid>/fd` |
| 把 journald vacuum 当成彻底删除 | 序列号出现缺口 | `journalctl --header` 对比首尾 Seqnum |
| 用容器内时间做时间线 | 与宿主差 8 小时 | 统一 UTC，核对 `StartedAt` 的时区 |
| 只看本地日志 | 后端其实有完整副本 | 查 Loki/ES 与 shipper checkpoint |
| 忽略 `pods/exec` 审计 | 命令执行无输出却有审计 | `requestURI` 里的 `command=` |
| 把 0 字节日志当 none | 文件存在但为空 | `LogConfig.Type` 与文件 inode |
| 容器重启后仍找旧日志 | 旧文件已被轮转覆盖 | 看 `0.log.<时间戳>` 与重启计数 |

## 进阶方向

1. 用 eBPF（Tetragon/Falco）捕获 `openat`/`unlink` 对 `/var/log/pods` 的访问，把「删日志」变成实时告警而不是事后推断。
2. 节点冷取证镜像：同时固定 `/run/containerd`、`/var/lib/containerd` 与 `/var/log/pods`，三者时间戳互相校验。
3. 日志后端的 retention 与对象存储残留：Loki 的 chunk 删除后，S3 版本控制与生命周期规则可能仍留有副本（未验证具体云厂商默认行为）。
4. Windows 容器场景下 ETW 与 `docker logs` 的差异，需按 Windows 容器运行时单独建模（未验证）。
5. 让日志落到远端不可变存储（对象锁），从架构上消除「本地删干净」的可行性。
6. 把 journald 与 CRI 日志接入同一纳秒时间轴，量化删除动作与容器启停的因果（跨组件时钟偏差量级未验证）。

## 参考来源

- [Docker Docs - Configure logging drivers](https://docs.docker.com/engine/logging/configure/) （访问于 2026-12-14）
- [Kubernetes - Logging Architecture](https://kubernetes.io/docs/concepts/cluster-administration/logging/) （访问于 2026-12-14）
- [Kubernetes - Auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) （访问于 2026-12-14）
- [Kubernetes - kubelet configuration API](https://kubernetes.io/docs/reference/config-api/kubelet-config.v1beta1/) （访问于 2026-12-14）
- [containerd - CRI plugin and runtime](https://github.com/containerd/containerd) （访问于 2026-12-14）
- [systemd - Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/) （访问于 2026-12-14）
- [journalctl manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) （访问于 2026-12-14）
- [Open Container Initiative - Runtime Specification](https://github.com/opencontainers/runtime-spec) （访问于 2026-12-14）
