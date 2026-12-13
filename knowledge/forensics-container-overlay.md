---
title: "CTF Forensics - 容器 overlay2 层与运行时取证（whiteout/layerdb/containerd）"
categories: ["forensics"]
topics:
  - "overlay2 目录布局与 chainID 推导"
  - "whiteout 与 opaque 的判读"
  - "容器可写层定位与 runtime 元数据"
  - "日志驱动与落盘位置"
  - "删除容器后的层残留与恢复"
  - "containerd/CRI 与 Pod 日志路径"
signals:
  - "存在 /var/lib/docker/overlay2/l/ 下的短链符号链接"
  - "目录内含 diff/、work/、link、lower 四个元素而无 merged/"
  - "出现 diff/.wh.<name> 或 trusted.overlay.opaque 属性"
  - "存在 /var/lib/docker/image/overlay2/layerdb/sha256/<chainID>/diff"
  - "config.v2.json 含 GraphDriver.Data 与 UpperDir 字段"
  - "存在 /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/"
  - "路径形如 /var/log/pods/<ns>_<pod>_<uid>/<container>/0.log"
  - "mountinfo 中出现 lowerdir=...upperdir=...workdir=..."
load_when: "拿到容器宿主目录/镜像层/运行时目录，需要还原容器内文件变更与删除痕迹时加载本文"
---

# CTF Forensics - 容器 overlay2 层与运行时取证（whiteout/layerdb/containerd）

> **适用版本**：Docker Engine 18.09–27.x（overlay2 默认）、containerd 1.4–2.x、Kubernetes 1.20–1.31（CRI 日志布局）
> **最后更新**：2026-12-13
> **覆盖**：overlay2 布局与 chainID、whiteout/opaque/xattr、可写层定位、元数据与日志落盘、删除残留恢复、containerd 与 Pod 侧
> **参考**：Docker 官方文档 Storage driver / overlay2、OCI Image Spec、containerd 文档、Kubernetes 日志架构文档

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

- 看到 `/var/lib/docker/overlay2/<64hex>/` 下有 `diff/`、`work/`、`link`、`lower` 而没有 `merged/`，说明这是**未挂载的层目录**；`merged/` 只在容器运行或镜像被挂载时存在，`docker run` 结束即消失。
- 看到 `/var/lib/docker/overlay2/l/<短名>` 是符号链接且指向 `../<64hex>/diff`，说明这是 lowerdir 的短名索引；短名把长路径压成 1–2 字符，用来绕开 mount 选项 4096 字节上限，重建 lower 链时必须先解引用。
- 看到 `diff/` 下存在名为 `.wh.<name>` 的字符设备（`c--------- 0, 0`）或普通文件，说明该层"删除了"同名条目；这是 overlayfs 的 whiteout，不是残留垃圾。
- 看到 `diff/<dir>/` 的 xattr 含 `trusted.overlay.opaque=y`（或 `user.overlay.opaque=y`），说明该目录是 opaque 目录，其下所有来自 lower 的内容都被遮蔽，`ls` 看不到但 lower 里仍在。
- 看到 `image/overlay2/layerdb/sha256/<chainID>/` 下有 `diff`、`parent`、`size`、`cache-id`、`tar-split.json.gz`，说明这是镜像层的元数据目录；`cache-id` 内容就是对应的 `overlay2/<id>` 目录名。
- 看到 `image/overlay2/layerdb/mounts/<containerID>/mount-id`，说明这是容器的可写层映射；`mount-id` 内容即 upperdir 的目录名，这是把"容器 ID"翻译成"目录名"的唯一可靠路径。
- 看到 `/var/lib/docker/containers/<id>/config.v2.json`，说明拿到了容器完整配置：`Config.Env`、`Config.Cmd`、`MountPoints`、`State`、`Created`、`GraphDriver.Data.UpperDir`；这是比 `docker inspect` 更原始的来源。
- 看到 `containers/<id>/<id>-json.log`，说明日志驱动是 `json-file`（默认），每行是 `{"log":"...","stream":"stdout","time":"2024-01-05T12:34:56.789012345Z"}`；这是容器内输出唯一默认落盘的位置。
- 看到 `/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/<N>/fs`，说明宿主用的是 containerd 而非 dockerd 直管；快照编号是递增整数，不是内容哈希。
- 看到 `/var/log/pods/<namespace>_<pod>_<uid>/<container>/0.log`，说明是 Kubernetes CRI 日志；`0.log` 是当前文件，轮转后为 `0.log.<YYYYMMDD-HHMMSS>`，符号链接 `0.log` 指向最新。

**看到 X → 下一步**

- 需要"某文件在容器里被改过没有"→ 从 `mount-id` 找到 upperdir，直接 `diff/` 下比对路径；改动过则 upperdir 有副本，未改动则只在某个 lowerdir。
- 需要"容器删了什么"→ `find diff -name '.wh.*'` 列出 whiteout，再回到 lower 链找被遮蔽的原文件。
- 需要"容器启动命令与环境变量"→ 读 `config.v2.json` 的 `Config.Cmd`/`Entrypoint`/`Env`，比 `docker inspect` 更抗"容器已删"。
- 需要"容器输出/是否执行过某命令"→ 读 `*-json.log`，注意 `log` 字段末尾自带 `\n`，且 stdout/stderr 分 `stream`。
- 需要"镜像怎么构建出来的"→ `docker history --no-trunc` 或读 `image/overlay2/imagedb/content/sha256/<digest>` 的 `history[].created_by`。
- 容器已 `docker rm`→ 先找孤儿 upperdir（有 `diff`/`link` 但 layerdb 无引用），再考虑 ext4 层恢复与快照驱动。

**按序补测清单（命中即止）**

1. `docker info | grep -i 'storage driver'` 确认 overlay2（还可能是 btrfs/zfs/vfs/devicemapper）。
2. `cat /var/lib/docker/image/overlay2/layerdb/mounts/*/mount-id` 建 containerID→目录名映射表。
3. `find /var/lib/docker/overlay2 -maxdepth 2 -name diff -newer <参考文件>` 找最近写入的层。
4. `find <upperdir>/diff -name '.wh.*' -o -type c` 找删除痕迹。
5. `getfattr -d -m - <dir>` 抽 opaque/redirect/origin 属性，确定目录语义。

## 核心知识点

### 1. overlay2 磁盘布局与 chainID

| 路径 | 含义 | 取证动作 |
| --- | --- | --- |
| `overlay2/<id>/diff` | 该层的文件内容（只读层=镜像层，可写层=容器增量） | 直接当目录读，镜像层内文件即原始内容 |
| `overlay2/<id>/link` | 该层的短名（与 `l/` 下符号链接同名） | 关联 `l/` 索引，重建 lower 链 |
| `overlay2/<id>/lower` | 冒号分隔的父层短名链 | 逆序读出即"从下到上"的层序 |
| `overlay2/<id>/work` | overlayfs 内部工作目录 | 一般不取证，但可证明该层曾被挂载 |
| `overlay2/<id>/merged` | 挂载点（仅挂载期间存在） | 存在即说明容器此刻在跑或镜像被挂载 |
| `overlay2/l/<短名>` | → `../<id>/diff` 的符号链接 | `readlink` 解引用得到真实目录 |
| `image/overlay2/layerdb/sha256/<chainID>/diff` | → `../../<id>/diff` | 由 chainID 找内容目录 |
| `image/overlay2/layerdb/mounts/<cid>/mount-id` | 容器可写层目录名 | 容器 ID → upperdir 的桥梁 |
| `image/overlay2/repositories.json` | `repo:tag` → 顶层 layer 列表 | 反查镜像名对应哪些层 |
| `image/overlay2/imagedb/content/sha256/<digest>` | 镜像 config JSON（含 `history`） | 读构建命令与创建时间 |

- chainID 的推导：把镜像 config 的 `rootfs.diff_ids` 依次拼接成 `sha256:d1 sha256:d2 ...`（空格分隔）再做一次 SHA256，得到的就是 `layerdb/sha256/<chainID>` 的目录名；这是"链式 ID"，与单层 diffID 不同。
- `repositories.json` 里每个 `repo:tag` 对应的是**顶层** layer 的 chainID 列表，从顶层沿 `parent` 文件一路读可以还原完整链；`parent` 内容即父层 chainID。
- `cache-id` 文件内容就是 `overlay2/` 下的 64 位十六进制目录名；容器可写层不走 `layerdb/sha256`，而是走 `layerdb/mounts`，两者的区别是"镜像层有 cache-id，容器层有 mount-id"。
- 层目录名（64hex）是随机 ID，与内容哈希无关；层内容的身份由 `diff` 链与 `tar-split.json.gz` 决定，后者记录 tar 头与文件边界的对应关系，可用于从层目录反向重建原始 tar。
- `l/` 下的短名通常由 `link` 文件内容决定（如 `ABCDEF` 六位大写），并不总是 1–2 字符；判据是 `l/` 条目数等于层数，多出来的短名指向已被引用的同一层。
- `overlay2` 的 `lower` 文件里短名以 `:` 分隔且**从左到右是上到下**（第一个是最直接的父层），而 `mount` 时 `lowerdir=` 的顺序则是"最上层在前"，两者语义一致但重建时要统一。

```bash
# 建 containerID -> upperdir 映射
for m in /var/lib/docker/image/overlay2/layerdb/mounts/*; do
  cid=$(basename "$m"); mid=$(cat "$m/mount-id")
  echo "$cid -> /var/lib/docker/overlay2/$mid/diff"
done
# 解引用短名链，打印从下到上的层
while read -r name; do readlink -f "/var/lib/docker/overlay2/l/$name"; done \
  < <(tr ':' '\n' < /var/lib/docker/overlay2/<id>/lower)
```

```python
# 依赖：标准库。用途：由 diff_ids 计算 chainID，验证 layerdb 目录归属
import hashlib, json, sys

cfg = json.load(open(sys.argv[1]))          # image config json
diff_ids = cfg["rootfs"]["diff_ids"]        # ["sha256:...", ...]
chain = ""
for d in diff_ids:
    chain = hashlib.sha256((chain + " " + d).strip().encode()).hexdigest()
    print("layer", d[:19], "-> chainID sha256:" + chain)
```

### 2. whiteout、opaque 与 xattr

- whiteout 的语义是"这一层删除了某个名字"：在 overlay2 磁盘上表现为字符设备 `0:0`、文件名为 `.wh.<原名>`；用 tar 打包时按 OCI 规范保留为同名普通文件，因此"字符设备"与"普通文件"两种形态都可能出现。
- opaque 的语义是"这一层把目录整体替换"：目录上带 `trusted.overlay.opaque=y`，其下 lower 中同名目录的所有内容被隐藏；OCI tar 里用 `.wh..wh..opq` 标记，解包到 overlay2 后转换为 xattr。
- 判据区分：`ls -la` 看到 `.wh.foo` 且 `stat` 报 `character special file` → whiteout；看到目录里既有新文件又有 `.wh..wh..opq` → opaque 目录，旧内容"看不见但还在"。
- xattr 需要 root 且文件系统支持 `trusted.*`；在 `userxattr` 模式下（非特权/rootless）属性名变成 `user.overlay.*`，判据是 `getfattr -m - -d` 输出里前缀是 `user.` 而非 `trusted.`。
- `trusted.overlay.redirect` 出现在"重命名目录"的场景，记录原路径，可用于把改名后的目录映射回原名。
- `trusted.overlay.origin` / `trusted.overlay.metacopy` 出现在镜像层加速（metacopy）与 NFS 场景；`metacopy=on` 时文件内容可能仍在 lower，upper 只有元数据，**只读 upper 会得到空文件**，这是"文件明明被改过但 upper 里是 0 字节"的原因。
- whiteout 只在**当前层**生效；要判断"最终视图里某文件是否存在"，必须从最上层往下逐层应用 whiteout 与 opaque，不能只看某一层。
- 删除后再创建同名文件会同时出现 whiteout 与新文件的情况极少（同一层内先删后建会直接写成新文件），判据是上层有 `.wh.foo` 而下层无 `foo`，说明是纯删除。

```bash
# 列出某层所有删除痕迹（字符设备 + 普通 .wh. 文件）
find /var/lib/docker/overlay2/<id>/diff \( -name '.wh.*' -o -type c \) -printf '%y %p\n'
# 读 xattr（需 root）
getfattr -d -m - /var/lib/docker/overlay2/<id>/diff/some/dir 2>/dev/null
# 只看 opaque 目录
find /var/lib/docker/overlay2/<id>/diff -type d -exec getfattr -n trusted.overlay.opaque {} \; 2>/dev/null
```

### 3. 可写层定位与运行时元数据

- 运行中的容器一定能在 `/proc/*/mountinfo` 里看到 `overlay` 挂载行，形如 `overlay / ... lowerdir=/var/lib/docker/overlay2/l/A:/var/lib/docker/overlay2/l/B,upperdir=/var/lib/docker/overlay2/<id>/diff,workdir=/var/lib/docker/overlay2/<id>/work`；`upperdir` 的父目录名就是可写层 ID。
- 由 `upperdir` 反查容器：`grep -l "<upperdir 的 ID>" /var/lib/docker/image/overlay2/layerdb/mounts/*/mount-id`，命中目录名即容器 ID。
- 由进程反查容器：`cat /proc/<pid>/cgroup`，路径中含 `<cid>`（cgroup v1 为 `docker/<cid>`，v2 为 `docker-<cid>.scope` 或 `kubepods/.../<cid>`）。
- `config.v2.json` 的 `Created` 是 RFC3339Nano（纳秒），`State.StartedAt`/`FinishedAt` 给出运行窗口；`FinishedAt` 为 `0001-01-01T00:00:00Z` 表示未结束（或异常退出未记录）。
- `hostconfig.json` 记录 `LogConfig.Type`（日志驱动）、`Binds`/`Mounts`（宿主挂载，取证重点：卷里的数据独立于层）、`PortBindings`、`Privileged`、`CapAdd`。
- `containers/<id>/` 下还有 `hostname`、`hosts`、`resolv.conf`（容器内三件套的副本）、`checkpoints/`（`docker checkpoint` 产物）、`mounts/`（挂载点元数据）。
- `MountPoints` 里 `Source` 指向宿主路径，`Destination` 指向容器内路径；卷（volume）在 `/var/lib/docker/volumes/<name>/_data`，其内容**不随容器删除而消失**，是恢复用户数据的首选。
- `docker inspect --format '{{json .GraphDriver.Data}}'` 直接给 `LowerDir`/`MergedDir`/`UpperDir`/`WorkDir` 四个路径，是现场最快的一步；但容器被删后 inspect 失效，只能回到 layerdb。
- `docker commit` 会把可写层固化成一个新镜像层，判据是 `docker images` 里出现 `<none>:<none>` 的中间镜像且 `layerdb` 新增 chainID；这本身会改变取证对象，操作前先备份目录。

### 4. 日志驱动与落盘位置

- `json-file`（默认）：`/var/lib/docker/containers/<id>/<id>-json.log`，每行一个 JSON，字段 `log`、`stream`（`stdout`/`stderr`）、`time`（UTC，纳秒精度）；`log` 里保留 `\n` 转义，`docker logs` 只是把它解开。
- `local`：同样在 `containers/<id>/` 下，但是二进制分块格式（含 protobuf 头），不能 `grep`，需要 `docker logs` 或专用解析器。
- `journald`：日志进 systemd journal，`journalctl CONTAINER_NAME=<name>` 或按 `CONTAINER_ID` 过滤；`docker rm` 后日志仍在 journal 里，直到 journal 轮转，这是容器删除后最常被忽略的残留。
- `syslog`/`fluentd`/`gelf`/`awslogs`/`splunk`：日志不发往本地文件，取证要转向对应接收端（rsyslog、EFK、CloudWatch），宿主侧只剩 `containers/<id>/` 的元数据。
- `--log-opt max-size=10m --log-opt max-file=3` 会轮转出 `<id>-json.log.1` 等文件；判据是存在带数字后缀的文件，读取时要按 mtime 排序而不是按文件名排序。
- `docker logs --since/--until` 只能读现有文件，删除容器后命令失效；此时直接用 `jq -r '.time+" "+.log'` 处理原始 json.log。
- 日志的 `time` 是采集时刻（宿主时钟），不是容器内应用打印的时刻；容器内时区设置会影响应用自打印的时间戳，两者可能差数小时。

```bash
# 读原始 json-file 日志，输出 "UTC时间 流 内容"
jq -r '[.time, .stream, (.log|rtrimstr("\n"))] | @tsv' \
  /var/lib/docker/containers/<id>/<id>-json.log | head -20
# 统计每小时的日志量（异常时间点定位）
jq -r '.time[0:13]' <id>-json.log | sort | uniq -c | sort -k2
```

### 5. 删除容器后的残留与恢复

- `docker rm` 删除 `containers/<id>/` 与 `layerdb/mounts/<cid>/`，但可写层目录 `overlay2/<mount-id>/` 在某些版本/异常中断下会残留；判据是某 `overlay2/<id>/` 有 `diff` 与 `link` 却不在任何 `mount-id` 与 `layerdb/sha256/*/cache-id` 中被引用。
- 找孤儿层：把所有 `mount-id` 与 `cache-id` 的值做成集合，再与 `overlay2/` 下的目录名求差集；差集里若 `diff/` 非空，就是"删容器后遗留的增量"。
- 孤儿层里的文件是**活的**：直接 `cat` 即可读；被容器删除的文件不会留在 upperdir（overlayfs 删除 lower 文件只写 whiteout），要恢复得去 lower 层或底层文件系统做 inode 恢复。
- ext4/xfs 上的 inode 恢复：先 `umount` 或只读挂载，用 `debugfs -R 'lsdel'`（ext4）或 `xfs_db` 找已删除 inode；overlay2 的目录结构会放大碎片，恢复成功率低于普通目录。
- 快照型存储驱动（btrfs/zfs）是例外：`docker` 的 btrfs 驱动每层是一个 subvolume，`zfs` 驱动每层是 dataset，删除容器后 subvolume/dataset 可能仍可 `btrfs subvolume list` 或 `zfs list -t snapshot` 找到。
- `docker system prune` / `docker image prune` 会删孤儿层与悬空镜像；判据是 `overlay2` 目录数骤减且 `layerdb/sha256` 条目同步减少，此时只能靠备份或底层文件系统。
- `containers/<id>/` 被删后，`/var/lib/docker/network/files/local-kv.db` 里仍可能留有该容器的网络端点记录（IP、MAC、网络名），可作为"曾存在过该容器"的旁证。

```bash
# 找孤儿可写层：有 diff 但不在 mount-id/cache-id 集合中
comm -23 \
  <(find /var/lib/docker/overlay2 -maxdepth 1 -type d -printf '%f\n' | grep -E '^[0-9a-f]{64}$' | sort) \
  <(cat /var/lib/docker/image/overlay2/layerdb/mounts/*/mount-id \
    /var/lib/docker/image/overlay2/layerdb/sha256/*/cache-id 2>/dev/null | sort -u)
```

### 6. containerd / CRI 与 Pod 侧

- containerd 的 overlayfs 快照器目录：`/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/<N>/fs`（内容）与 `.../snapshots/<N>/work`；编号是自增整数，与镜像 digest 无关。
- 元数据在 bolt 数据库 `/var/lib/containerd/io.containerd.metadata.v1.bolt/meta.db`，bucket 包括 `v1/images`、`v1/snapshots`、`v1/content`、`v1/leases`；`bbolt` 只读打开即可遍历，`ctr -n moby snapshots ls` 是命令行等价物。
- 内容存储：`/var/lib/containerd/io.containerd.content.v1.content/blobs/sha256/<digest>`，同一份数据可能同时存在压缩（`mediaType` 为 gzip）与未压缩两份，digest 不同；镜像配置文件也在其中。
- CRI 日志：`/var/log/pods/<ns>_<pod>_<uid>/<container>/0.log`，格式是 `2016-10-06T00:17:09.669794202Z stdout F <内容>`，第三列 `F` 表示完整行、`P` 表示部分行（多行日志被拆），解析时要按 `P` 拼接。
- kubelet 轮转后的文件名形如 `0.log.20240105-123456`，`0.log` 是符号链接指向当前文件；判据是 `ls -l` 显示 `0.log -> 0.log.20240105-123456`，按目标文件时间排序才是真实顺序。
- `emptyDir` 数据在 `/var/lib/kubelet/pods/<uid>/volumes/kubernetes.io~empty-dir/<name>/`，`hostPath`/PVC 则指向宿主或存储；Pod 删除后 emptyDir 随之删除，但目录可能残留到 kubelet GC。
- `ctr -n moby images ls`、`ctr -n moby containers ls` 在 dockerd 场景下 namespace 是 `moby`；`crictl ps -a` 走 CRI，两者看到的对象集可能不同（containerd 里可能有 CRI 之外的容器）。
- kubelet 的 `--container-log-max-files`/`--container-log-max-size` 决定 CRI 日志保留量；被轮转掉的早期日志只能从宿主的日志采集器（Fluent Bit/Filebeat）或中心存储找回。

## 攻击链与解题流程

### Step 1 确定存储驱动与目录版本

**目的**：先确认是不是 overlay2，避免在 btrfs/zfs/vfs 上套用 overlay2 的目录语义。
**命令**：`docker info 2>/dev/null | grep -iE 'storage driver|docker root dir'`，再 `ls /var/lib/docker/overlay2 | head`、`ls /var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots | head`。
**失败分支**：若 `docker` 命令不可用（宿主已重装/镜像被拷走），直接看目录形态：`/var/lib/docker/vfs/dir` 说明是 vfs（每层全量副本），`/var/lib/docker/btrfs/subvolumes` 说明是 btrfs；若只有 `containerd` 目录，走 Step 5 的 containerd 路线。

### Step 2 建容器与层的映射表

**目的**：把"容器 ID"翻译成"具体目录"，这是所有后续定位的前提。
**命令**：遍历 `image/overlay2/layerdb/mounts/*/mount-id` 生成 `cid -> overlay2/<mid>/diff` 表；运行中的容器再用 `grep -h 'upperdir=' /proc/*/mountinfo` 补一份实时映射。
**失败分支**：若 `layerdb/mounts` 为空但 `overlay2` 有大量目录，说明容器已删或 docker 被重装，转 Step 4 找孤儿层；若 `mountinfo` 行太多，按 `upperdir=/var/lib/docker/overlay2/` 前缀过滤，避免误读其他 overlay 挂载（如 snap）。

### Step 3 读可写层与元数据

**目的**：拿到容器内真实文件变更、启动参数与输出日志。
**命令**：`ls -la <upperdir>/diff`、`find <upperdir>/diff -name '.wh.*'`、`jq '.Config.Cmd,.Config.Env,.State' /var/lib/docker/containers/<cid>/config.v2.json`、`jq -r '.time+" "+.log' /var/lib/docker/containers/<cid>/<cid>-json.log`。
**失败分支**：若 upperdir 里目标文件是 0 字节而 `stat` 显示有 `trusted.overlay.metacopy`，说明内容还在 lower，改用 lowerdir 链里对应层读；若 `config.v2.json` 损坏（半截 JSON），用 `containers/<cid>/hostconfig.json` 与 `image/overlay2/imagedb/content/sha256/<digest>` 交叉重建。

### Step 4 找删除痕迹与残留

**目的**：回答"容器删了什么""容器没了还能捞到什么"。
**命令**：`comm -23 <(列 overlay2 目录名) <(列 mount-id + cache-id)` 得孤儿层；`ls -la <orphan>/diff` 看内容；再 `find / -xdev -newermt '<时间>' -path '*overlay2*'` 限定时间窗。
**失败分支**：若无孤儿层，说明被 `prune` 清过，转底层文件系统：`debugfs -R 'lsdel' /dev/<part>`；若宿主是 btrfs/zfs，用 `btrfs subvolume list /` 或 `zfs list -t all` 找已删子卷/快照；都无则只能靠 `containers/` 残留与 `local-kv.db` 给"存在过"的结论。

### Step 5 补齐 containerd / Pod 侧证据

**目的**：在 dockerd 之外，把 CRI 容器与 Pod 日志纳入时间线。
**命令**：`ctr -n moby snapshots ls`、`ctr -n moby images ls`、`ls -la /var/log/pods/<ns>_<pod>_<uid>/<container>/`，再按 `0.log` 的 `time` 字段排序。
**失败分支**：若 `ctr` 不可用（无 socket），用 `bbolt`/`strings` 读 `meta.db` 的 bucket 键名；若 Pod 日志被轮转掉，查宿主的 Fluent Bit/Filebeat buffer 或 `/var/log/containers/*.log` 符号链接（kubelet 维护的 `pod_container-uid.log` 链接）。

## 常见变体与绕过

- **vfs 驱动**：每层是完整副本，`/var/lib/docker/vfs/dir/<id>` 下就是全量文件；判据是 `docker info` 报 `vfs` 且目录数等于层数，取证时可直接读任一层而不必拼链。
- **btrfs 驱动**：每层一个 subvolume，`btrfs subvolume list /var/lib/docker` 能看到已删容器的层；判据是存在 `subvolumes/<id>` 且 `btrfs subvolume show` 有快照关系。
- **zfs 驱动**：每层一个 dataset（`rpool/var/lib/docker/<id>`），`zfs list -t snapshot` 可能保留删除前的快照；判据是 `zfs list -r` 出现 `docker` 前缀。
- **rootless + userxattr**：xattr 前缀是 `user.overlay.*`，且 `getfattr` 无需 root；判据是非 root 用户能读到 opaque 属性。
- **metacopy 镜像**：upper 文件仅含元数据，内容仍在 lower；判据是 `stat` 报 0 字节但 `trusted.overlay.metacopy` 存在，直接 `cat` 会得到空。
- **docker commit 固化**：容器内变更被写成新镜像层，原 upperdir 内容仍在但归属变了；判据是 `layerdb/sha256` 新增 chainID 且 `repositories.json` 出现 `<none>`。
- **`--rm` 一次性容器**：容器退出即删目录，只剩 `json.log`（若日志驱动为 journald 则进 journal）；判据是 `containers/` 无对应目录但 journal 有 `CONTAINER_ID`。
- **Windows 容器**：不用 overlay2，走 `windowsfilter`，层次结构完全不同；判据是宿主为 Windows 且路径含 `C:\ProgramData\docker\windowsfilter`。
- **k8s 静态 Pod**：日志目录的 `<uid>` 段是 Pod UID 而非容器 ID；判据是 `0.log` 路径里两段哈希，第一段对应 `kubectl get pod -o yaml` 的 `metadata.uid`。

## 工具与脚本模板

- `docker info`：确认存储驱动与 root dir，第一步必跑。
- `docker inspect --format '{{json .GraphDriver.Data}}' <cid>`：一次拿到 Lower/Merged/Upper/Work 四路径。
- `docker history --no-trunc <img>`：读 `created_by`，还原构建命令。
- `docker diff <cid>`：`A`/`C`/`D` 三态对比可写层与镜像层，容器还在时最快。
- `docker cp <cid>:<path> -`：把容器内文件导出到 stdout，避免写盘污染。
- `readlink -f /var/lib/docker/overlay2/l/<短名>`：解引用短名，重建 lower 链。
- `getfattr -d -m - <dir>`：读 opaque/redirect/origin，判目录语义。
- `debugfs -R 'lsdel' /dev/<part>`：ext4 已删 inode 列表，层被 prune 后的兜底。
- `ctr -n moby snapshots ls` / `crictl ps -a`：containerd 与 CRI 两套对象视图。
- `dive <img>`：交互式看镜像每层增删，适合快速定位"哪层删了这个文件"。
- `skopeo copy docker-archive:... oci:...`：把镜像转成 OCI 布局后用 `umoci unpack` 逐层检查。
- `bbolt` 或 `strings meta.db`：无 socket 时读 containerd 元数据。

```bash
# 依赖：bash + coreutils。用途：输出"孤儿层 -> 其中最新文件时间 -> 文件数"
set -u
root=/var/lib/docker
referenced=$(cat "$root"/image/overlay2/layerdb/mounts/*/mount-id \
  "$root"/image/overlay2/layerdb/sha256/*/cache-id 2>/dev/null | sort -u)
for d in "$root"/overlay2/*/; do
  id=$(basename "$d")
  case "$id" in l|link|*) ;; esac
  [ ${#id} -eq 64 ] || continue
  printf '%s\n' "$referenced" | grep -qx "$id" && continue
  [ -d "$d/diff" ] || continue
  newest=$(find "$d/diff" -type f -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -1)
  count=$(find "$d/diff" -mindepth 1 -maxdepth 3 2>/dev/null | wc -l)
  echo -e "$id\tfiles=$count\tnewest=$newest"
done
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `overlay2/<id>/merged` 不存在 | 容器已停止或未挂载 | 不要以为层坏了，`diff/` 才是内容 |
| upper 里文件 0 字节 | metacopy 只存元数据 | 去 lower 链读真实内容 |
| `docker inspect` 找不到容器 | 容器已 `rm` | 回到 layerdb 与孤儿层，inspect 只对存续对象有效 |
| `find` 找不到 `.wh.` 文件 | whiteout 是字符设备，`-name` 默认跳过特殊文件 | 加 `-o -type c`，或用 `find ... -printf '%y %p'` |
| 拼接后的文件系统视图与容器内不一致 | 只应用了部分层的 whiteout/opaque | 从最上层往下逐层应用，别跳层 |
| json.log 时间与容器内日志时间差数小时 | 前者是宿主 UTC，后者是应用本地时区 | 统一到 UTC 再排时间线 |
| `ctr` 报 namespace 不存在 | dockerd 用的是 `moby`，k8s 用的是 `k8s.io` | `-n moby` 与 `-n k8s.io` 分别试 |
| 轮转后的日志顺序错乱 | 按文件名排序不等于按时间排序 | 按 mtime 或首行时间戳排序 |

- 验证：`chainID` 由 `diff_ids` 递推算出后，与 `layerdb/sha256/` 下实际目录名逐一相等，才算链重建正确。
- 验证：对某层执行 `getfattr` 得到的 opaque 目录集合，与 `docker diff` 的 `C` 记录能对应，才算目录语义判读正确。
- 验证：孤儿层的 `diff` 内容能被 `docker export` 或 `tar` 完整打包且无 I/O 错误，才算该层未被破坏。
- 验证：`/proc/<pid>/cgroup` 里的容器 ID 与该进程 `mountinfo` 的 `upperdir` 目录名能通过 `mount-id` 对上，才算进程归属判断成立。
- 验证：Pod 日志 `0.log` 的符号链接目标与轮转文件名时间序列一致，才算日志顺序未被误排。

## 进阶方向

- 用 `tar-split.json.gz` 把某层精确还原成原始 tar 并与 `docker save` 的 layer.tar 比对，验证"层目录 → OCI 层"的可逆性。
- 量化 metacopy 对取证的影响：统计开启/关闭 metacopy 时 upperdir 的可读文件比例，给出"直接读 upper 会漏多少内容"。
- 研究 `overlay2` 与 `fuse-overlayfs`（rootless）在 xattr 与 whiteout 表示上的差异，验证同一镜像在两种模式下取证脚本是否通用。
- 对 btrfs/zfs 驱动的删除恢复做实验：删容器后从子卷/快照恢复文件的成功率与时间窗口。
- 把 `json-file` 与 `journald` 两种日志驱动的保留策略做成对照表，检验"容器删除后日志是否还在"的判据。
- 分析 kubelet 日志轮转与 `--container-log-max-files` 的组合，确定 CRI 日志在 Pod 删除后的最长可恢复窗口。

## 参考来源

- Docker 官方文档：Use the overlay2 storage driver（目录布局、lowerdir/upperdir 语义）：https://docs.docker.com/storage/storagedriver/overlayfs-driver/ （访问于 2026-12-13）
- Docker 官方文档：Configure logging drivers（json-file/local/journald 等）（访问于 2026-12-13）
- Docker 官方文档：`docker inspect`、`docker history`、`docker diff` 命令参考（访问于 2026-12-13）
- OCI Image Spec：Layer、Whiteouts、diff_ids 定义：https://github.com/opencontainers/image-spec/blob/main/layer.md （访问于 2026-12-13）
- containerd 官方文档：snapshotters 与 content store（访问于 2026-12-13）
- Kubernetes 官方文档：Logging Architecture（`/var/log/pods` 布局与轮转）：https://kubernetes.io/docs/concepts/cluster-administration/logging/ （访问于 2026-12-13）
- Linux 内核文档：Overlay Filesystem（whiteout、opaque、metacopy、redirect）：https://docs.kernel.org/filesystems/overlayfs.html （访问于 2026-12-13）
- `dive` 项目文档：镜像层可视化（访问于 2026-12-13）
