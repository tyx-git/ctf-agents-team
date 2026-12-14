---
title: "CTF Forensics - systemd unit/timer 痕迹清除"
categories: ["forensics"]
topics:
  - "journal 中 unit 相关字段与历史名反查"
  - "unit 文件删除后仍存在的五处残留"
  - "daemon-reload 与 start/stop 的时间线锚点"
  - "包管理回执与文件系统 ctime 证据"
  - "timer 的 monotonic 时间与 stamp 文件"
signals:
  - "`journalctl -F _SYSTEMD_UNIT` 里出现某 unit，而 `/etc/systemd/system` 下无对应文件"
  - "`systemctl status <name>` 报 `could not be found`，但 journal 仍有该 unit 的 `Starting`/`Started`"
  - "`/sys/fs/cgroup/system.slice/<unit>.service/` 目录存在且 `cgroup.events` 为 `populated 0`"
  - "`/var/lib/systemd/timers/stamp-<unit>` 存在但无同名 `.timer`"
  - "`/etc/systemd/system/*.wants/` 里有悬空软链指向不存在的 unit"
  - "`/run/systemd/units/invocation:<unit>` 的软链目标与 `_SYSTEMD_INVOCATION_ID` 对不上"
  - "`rpm -Va` 报某 unit 文件 `missing`，而 `/var/log/dpkg.log` 无 remove 记录"
  - "`journalctl --verify` 报段文件损坏或 `seqnum` 不连续"
load_when: "现场出现「有运行痕迹但没有 unit 文件」或「unit 文件在但没有启用记录」的任一侧矛盾时，用本文判断是正常删除、临时 unit、还是日志被裁与被伪造，并补齐时间线与包管理证据"
---

# CTF Forensics - systemd unit/timer 痕迹清除
> **适用版本**：systemd v219–v257（含各发行版回移补丁）；cgroup v2 参照 v247 起的 unified 默认；journald 文件格式自 v189 起稳定
> **最后更新**：2026-12-14
> **覆盖**：unit 与 timer 的删除路径、journal 字段级反查、`daemon-reload` 的语义陷阱、包管理回执、stamp 文件的二进制判读
> **参考**：freedesktop 的 systemd.unit/systemd.timer/journalctl 手册，systemd 仓库源码，man7 的 cgroups(7)
> **边界**：`misc-journald-logs` 讲 journald 的存储格式与通用恢复，`forensics-linux-memory` 讲内核态残留；本文只讲「unit/timer 被删后哪些证据还在、用哪条路径把时间线补回来」，不复述前两者的格式细节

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
| journal 里出现某 unit 名，磁盘上没有该文件 | 文件被删，但 journal 是独立持久化层 | `journalctl -F _SYSTEMD_UNIT \| sort -u` |
| `systemctl status` 说找不到，但进程还在跑 | unit 已从内存卸载，进程成了孤儿，`/proc` 的 cgroup 路径仍指向旧 unit | `systemctl status <name>` 加 `cat /proc/<pid>/cgroup` |
| `systemctl status` 正常，磁盘上没文件 | 删文件后没 `daemon-reload`，unit 仍驻留内存——**这不是伪造** | `systemctl show <name> -p FragmentPath,LoadState` |
| `/sys/fs/cgroup/.../<unit>/` 还在 | 内核 cgroup 对象在进程全部退出后才回收，有延迟 | `cat .../cgroup.events` |
| `stamp-*` 有、`.timer` 没有 | timer 文件被删，最后一次触发时间仍留在 stamp 里 | `xxd /var/lib/systemd/timers/stamp-<unit>` |
| `.wants/` 里悬空链接 | `disable` 没做完或 unit 被手删，链接未清 | `find /etc/systemd -xtype l` |
| `invocation:` 软链与 `_SYSTEMD_INVOCATION_ID` 不符 | unit 被重启过，或软链被手工替换 | `ls -l /run/systemd/units/` |
| `rpm -Va` 报 `missing` 而包日志无 remove | 文件被绕过包管理删除，回执链断裂 | `rpm -Va \| grep -i systemd` |
| `journalctl --verify` 报 corrupt | 段文件被截断或条目被摘，哈希链断裂 | `journalctl --verify` |
| `_BOOT_ID` 与 `/proc/sys/kernel/random/boot_id` 不符 | 拿到的是别的启动的日志，或 journal 目录被替换 | `journalctl --list-boots` |

关键心态：systemd 的「删除」在不同层上不是一个原子动作。文件、内存中的 unit、内核 cgroup、journal、包管理回执、timer stamp 六处各有独立的生命周期，删一处只会在别处制造矛盾。

## 核心知识点

### journal 中与 unit 相关的字段

一条 unit 日志的字段不是「文本里写了什么」，而是结构化属性，删 unit 文件不会删这些属性：

| 字段 | 含义 | 取证用途 |
| --- | --- | --- |
| `_SYSTEMD_UNIT` | 产生该条日志的 unit 名（含 `.service`） | 反查「历史上存在过哪些 unit」 |
| `_SYSTEMD_SLICE` | 所属 slice，通常 `system.slice` 或 `user.slice` | 区分系统级与用户级 |
| `_SYSTEMD_INVOCATION_ID` | 本次运行的 invocation id（32 位 hex） | 与 `/run/systemd/units/invocation:*` 对齐 |
| `_SYSTEMD_CGROUP` | 该进程的 cgroup 路径 | 与 `/sys/fs/cgroup` 现存目录比对 |
| `_SYSTEMD_OWNER_UID` | user unit 的属主 | 定位 `~/.config/systemd/user` |
| `_PID` / `_UID` / `_GID` | 发起进程 | 与 `/proc` 存活状态比对 |
| `_BOOT_ID` | 本次启动的随机 id | 与 `boot_id` 交叉，切分 boot 段 |
| `_SOURCE_REALTIME_TIMESTAMP` | 内核/发送方时间戳（微秒） | 与文件系统时间对账 |
| `_TRANSPORT` | `journal` / `stdout` / `kernel` / `syslog` | 判断日志来源是否被转发替代 |

`journalctl -F <FIELD>` 直接列出该字段的全部去重值，不需要知道 unit 名就能枚举历史——这是「文件已删」场景下最有效的起点。`journalctl -u <不存在的 unit>` 返回空且退出码为 0，**不报错**，所以「查不到」不能当「没发生过」。

journal 文件自身有哈希链与 `seqnum` 序列：条目被摘除、段被截断都会让 `journalctl --verify` 报 `File corruption detected`。启用 FSS（`journalctl --setup-keys` 生成验证密钥）后，链尾还有 HMAC 封印，裁掉尾部可直接被识破。

### unit 消失后仍然存在的五处

1. **内存中的 unit**：`/run/systemd/system` 之外的路径被删后，只要没 `daemon-reload`，manager 里仍有完整 unit 对象，`systemctl start` 照样能起。`systemctl show <name> -p FragmentPath` 会返回一个已不存在的路径——这是最容易误判为「伪造」的一处。
2. **内核 cgroup**：`/sys/fs/cgroup/system.slice/<unit>/` 在最后一个进程退出后才由 cgroup 层回收，期间 `cgroup.events` 显示 `populated 0`、`cgroup.stat` 的 `nr_descendants` 归零。目录本身是内核对象，删 unit 文件动不了它。
3. **运行时状态**：`/run/systemd/units/invocation:<unit>` 保存 invocation id 软链；`/run/systemd/transient/` 存 transient unit；`/run/systemd/propagate/`、`/run/systemd/generator*` 存运行时生成结果。`/run` 是 tmpfs，重启即无——但恰恰因此，**镜像里能看到的 `/run` 内容只对应最后一次启动**。
4. **timer stamp**：`/var/lib/systemd/timers/stamp-<unit>` 记录上次触发时间，供 `Persistent=true` 补跑。删 `.timer` 文件不会删 stamp，于是「有 stamp 无 unit」成为最直接的删除证据。
5. **文件系统元数据**：`/etc/systemd/system` 的目录 `mtime` 会随增删变化，而 `ctime` 无法被用户态回拨（`utimensat` 只能设 atime/mtime）。单位文件被删后，若目录 `ctime` 明显晚于 `mtime`，说明有元数据操作被刻意对齐过。

### `daemon-reload` 与启动时间线

时间线由四个独立来源拼成，任一被改都会与其他三个错位：

- **unit 文件时间**：`stat` 的 `mtime`（可改）与 `ctime`（改了 mtime 就会刷新）。`ctime > mtime` 是「先写后改时间」的稳定指纹。
- **journal 首次出现**：`journalctl _SYSTEMD_UNIT=<name> --reverse` 的最早一条，带微秒时间戳。
- **manager 的 ActiveEnterTimestamp**：`systemctl show <name> -p ActiveEnterTimestamp,ActiveEnterTimestampMonotonic`，后者是 monotonic 微秒，跨重启不可比。
- **boot 起点**：`journalctl --list-boots` 给出每个 boot 的起止；`systemd-analyze` 给出 kernel/initrd/userspace 的分段耗时；`/proc/1/stat` 第 22 个字段是 pid 1 的 starttime（开机后的 clock tick），可反推 boot 时刻。

**`systemctl daemon-reload` 本身不写 journal**。它是一个纯内存重载动作，没有对应的 journal 事件，因此无法用它当时间锚——把「reload 的时间」当作「文件被改的时间」是常见推理错误。想抓 reload，只能靠 `busctl monitor` 观察 manager 的 `Reload` 方法调用，或盯 `/proc/1/...` 的瞬时行为。

### 包管理回执与文件系统残留

- dpkg 侧：`/var/lib/dpkg/info/<pkg>.list` 列出包内文件；`dpkg -S /etc/systemd/system/foo.service` 反查归属；`/var/log/dpkg.log` 与 `/var/log/apt/history.log` 记录 install/remove/upgrade 的时间与版本。
- rpm 侧：`rpm -qf <path>` 反查，`rpm -Va` 校验所有包的完整性——**文件缺失会明确报 `missing`**，这是绕过包管理删除的直接证据；`/var/log/dnf.rpm.log`、`/var/log/yum.log` 记录事务。
- 发行版 unit 的真实位置在 `/usr/lib/systemd/system`（`/lib/systemd/system` 通常是指向它的软链），`/etc/systemd/system` 放管理员覆盖。删 `/etc` 下的覆盖文件不影响包内文件；删 `/usr/lib` 下的会导致 `rpm -Va` 报缺失，代价高得多——所以「删 `/etc` 下自建 unit」是最常见的选择，也是最容易在 journal 里留下名字的选择。
- ext4 上，被删文件若未覆盖，`debugfs -R 'stat <inode>'` 仍能读到 `dtime` 与部分块指针；但 `lsdel` 在启用 extents 的 ext4 上不可靠（以版本窗口为准），不要把它当成必然能用的恢复手段。

### timer 的两种时钟与 stamp 判读

- `OnCalendar=` 走 wall clock（`CLOCK_REALTIME`），受 NTP 跳变影响；`OnBootSec`/`OnStartupSec`/`OnUnitActiveSec`/`OnUnitInactiveSec` 走 monotonic，重启归零。
- 触发器有默认 `AccuracySec=1min`：实际触发时间会在目标时间后一分钟内抖动，所以「时间戳差 30 秒」不构成伪造证据。
- `Persistent=true` 时，systemd 在每次触发后把时间写进 stamp，关机期间错过的触发会在下次启动补跑；这也是「开机后一分钟内突然有一批 unit 动作」的常见来源，别误判为人为批量植入。
- stamp 文件是二进制（realtime 与 monotonic 各 8 字节的双时间戳，具体布局以版本窗口为准），`cat` 出来是乱码，必须用 `xxd`/`od` 读，再与 journal 的 `_SOURCE_REALTIME_TIMESTAMP` 比对。
- `systemctl list-timers --all` 的 `LAST` 列正是从 stamp 读出来的，所以它能显示「上次触发」，但对已删除的 timer 无能为力——那条信息只在 stamp 文件里。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| transient unit（`systemd-run --unit=`，v218 起） | 无 unit 文件，只有 `/run/systemd/transient/` 下的运行时描述 | 仍是「不留文件」的首选，镜像里靠 journal 与 cgroup 找 |
| `journalctl --vacuum-size/--vacuum-time/--vacuum-files`（v190 一代） | 删归档段文件，活动文件保留并加 `~` 后缀 | 仍可用；`--vacuum-time=1s` 会把历史压到接近零，但封印与哈希链仍能指出被裁 |
| FSS 验证密钥（`--setup-keys`） | 可证明日志尾部被裁 | 需事先启用；未启用时 `--verify` 只能查结构损坏（以版本窗口为准） |
| `/run/systemd/units/invocation:*` | 运行时 invocation id 映射 | v235 之后存在，早期版本没有（以版本窗口为准） |
| cgroup v2 unified（v247 起默认） | unit 的 cgroup 路径统一为 `system.slice/<unit>/` | 主流发行版已切换，v1 的多控制器路径判据失效 |
| `/etc/mtab` 静态化 | 与 `/proc/self/mounts` 脱钩 | 新版发行版已改为软链，静态副本本身即异常 |
| `daemon-reload` 无 journal 事件 | 无法用日志给 reload 打点 | 至今未变，只能靠 `busctl monitor` 或行为推断 |
| `AccuracySec=1min` 默认 | timer 触发有分钟级抖动 | 至今默认，判伪造时不能要求秒级一致 |

## 攻击链与解题流程

### Step 1：抓现网 unit 全景与存活状态

**目的**：先固定「现在有什么」，避免后续把运行时驻留误判成磁盘伪造。

**命令**：

```bash
systemctl list-units --all --no-pager --plain
systemctl list-unit-files --no-pager --plain | awk '{print $1, $2}'
systemctl list-timers --all --no-pager
systemctl show <unit> -p FragmentPath,LoadState,ActiveState,ActiveEnterTimestamp,ActiveEnterTimestampMonotonic
systemctl dump --no-pager 2>/dev/null | head -100
```

**失败分支**：`systemctl dump` 需要 root 且输出极大，容器里直接跳过；`list-units` 只显示已加载的，`list-unit-files` 只显示磁盘上的，二者差集本身就是线索——**要么内存里有磁盘没有（删文件未 reload），要么磁盘有内存没有（新装未 reload）**。

### Step 2：从 journal 反查历史 unit 名

**目的**：拿到「曾经存在过」的集合，与 Step 1 的磁盘集合做差。

**命令**：

```bash
journalctl -F _SYSTEMD_UNIT --no-pager | sort -u > /tmp/journal_units.txt
journalctl -F _SYSTEMD_SLICE --no-pager | sort -u
journalctl -u <name> --no-pager --since '-7 days' -o short-precise | head -40
journalctl --verify 2>&1 | tail -20
journalctl --list-boots --no-pager
```

**失败分支**：`journalctl -u <不存在>` 返回空且退出码 0，别当「没有记录」；`Storage=volatile` 时只有 `/run/log/journal`，机器一重启就没了，此时改用 `/var/log/syslog`、`/var/log/messages` 或 journal 转发目标；`--verify` 在超大 journal 上耗时很长，先 `--verify --file` 单文件验证。

### Step 3：文件系统三处对账（含悬空链接）

**目的**：判断文件是「从未存在」还是「存在后被删」，并从目录元数据反推操作时间。

**命令**：

```bash
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system \
     \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) -printf '%TY-%Tm-%Td %TH:%TM %p\n' | sort
find /etc/systemd -xtype l -printf '%p -> %l\n'
stat -c '%n mtime=%y ctime=%z' /etc/systemd/system
grep -rl 'ExecStart' /etc/systemd/system 2>/dev/null | head
```

**失败分支**：`-xtype l` 只查悬空软链，`mask` 到 `/dev/null` 的链接不是悬空（`/dev/null` 存在），需要单独 `readlink` 判 `^/dev/null$`；`/usr/lib` 只读挂载（ostree/不可变发行版）时，删文件的动作不可能发生在那，应转向 `/etc` 与 `/run`。

### Step 4：包管理回执与安装事务

**目的**：区分「自建 unit 被删」与「包内 unit 被删」，后者有更强的事务证据。

**命令**：

```bash
dpkg -S /usr/lib/systemd/system/*.service 2>/dev/null | head
rpm -qf /usr/lib/systemd/system/<unit>.service 2>/dev/null
rpm -Va 2>/dev/null | grep -E '^missing' | head
grep -E ' (install|remove|upgrade) ' /var/log/dpkg.log | tail -20
```

**失败分支**：`dpkg -S` 对 `/etc` 下自建文件返回 `no path found`，这是正常的；`rpm -Va` 会因配置文件差异刷出大量 `5` 标记，用 `grep '^missing'` 收敛；容器镜像常常删掉了 `/var/lib/dpkg/info` 以减小体积，此时退化为看 `/var/log/apt/history.log` 是否存在。

### Step 5：timer stamp 与 boot 锚点闭合

**目的**：把「上次触发」这条唯一残留在时间轴上定位，判断是否与 unit 删除窗口重合。

**命令**：

```bash
ls -l --time-style=full-iso /var/lib/systemd/timers/
xxd -l 32 /var/lib/systemd/timers/stamp-<unit>
journalctl _SYSTEMD_UNIT=<unit>.timer --no-pager -o short-precise | tail -20
journalctl --list-boots --no-pager | tail -5
```

**失败分支**：stamp 布局随版本变化，`xxd` 只能给出候选时间；先用 `systemctl list-timers --all` 里已知 timer 的 stamp 反推字节序与单位（微秒/秒），再套到目标文件上；`/var/lib/systemd/timers` 不存在说明从未有过 persistent timer，此时改用 journal 的 `_SOURCE_MONOTONIC_TIMESTAMP` 定位 boot 内相对时间。

## 常见变体与绕过

1. **删文件但不 `daemon-reload`**：unit 仍驻留内存，`systemctl start` 仍可执行。取证侧如果只看磁盘会判「从未存在」，只看 `systemctl status` 会判「文件在」。两路都查才能定性。
2. **`systemctl mask` 代替删除**：留下指向 `/dev/null` 的软链，`list-unit-files` 显示 `masked`。这不是删除，是「禁止启动」，但常被当作「从没装过」的伪装；`readlink` 一看即破。
3. **`systemd-run --unit=` 起 transient unit**：完全没有文件，只有 `/run/systemd/transient/` 里的运行时描述和 journal 里的记录；重启后两者都消失，只剩 journal（若持久化）。
4. **`@.service` 模板 + 实例名**：文件只有一个 `foo@.service`，实例 `foo@bar.service` 不占独立文件。删实例不影响模板，journal 里却能看到实例名——「名字存在但文件不存在」在这里是正常现象。
5. **把 unit 放在 `/run/systemd/system`**：tmpfs，重启即无，且优先级高于 `/usr/lib`。适合「一次性持久化」，代价是重启后必须重新投放。
6. **用 generator 动态生成**：`/usr/lib/systemd/system-generators/` 下的可执行文件在每次 reload 时生成 unit，磁盘上永远看不到目标 unit 文件，但 generator 本身是可执行文件、有 `mtime` 与包归属。
7. **改 `Storage=volatile` 并 `journalctl --vacuum-time=1s`**：让日志既不落盘也留不住；破绽是 `/etc/systemd/journald.conf` 的 `ctime` 与包默认值不一致，且 `/var/log/journal` 目录仍在。
8. **只删 `.wants/` 链接，保留 unit 文件**：制造「从未 enable」的假象，但 `systemctl is-enabled` 的历史与 journal 里 `Created symlink` 一行（若开启了 `systemctl` 的调试输出则不适用）会矛盾。反向操作（删 unit 留链接）会留下悬空链接。
9. **用 cron/at 替代 timer**：绕开 systemd 的证据面，但换来 `/var/spool/cron`、`/etc/cron.d`、`/var/log/syslog` 的 `CRON` 记录；换来换去只是把缺口挪了位置。
10. **user unit + `loginctl enable-linger`**：unit 放在 `~/.config/systemd/user`，日志进 `user-1000.slice`，`_SYSTEMD_OWNER_UID` 指向用户。系统级 `list-units` 看不到，必须 `systemctl --user` 或直接读 journal 的 `_SYSTEMD_UNIT`。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读性 | 备注 |
| --- | --- | --- | --- |
| `systemctl list-units --all` | 已加载 unit（含失败的） | 只读 | 与磁盘集合做差 |
| `systemctl list-unit-files` | 磁盘上的 unit 与 enable 状态 | 只读 | `masked` 需另查链接 |
| `systemctl show -p` | 单 unit 的完整属性 | 只读 | `FragmentPath`/`ActiveEnterTimestamp` |
| `systemctl list-timers --all` | timer 的 NEXT/LAST | 只读 | `LAST` 来自 stamp |
| `systemctl dump` | manager 内部状态全量 | 只读 | 输出巨大，需 root |
| `journalctl -F <FIELD>` | 字段去重枚举 | 只读 | 反查历史 unit 名的关键 |
| `journalctl --verify` | 段文件哈希链校验 | 只读 | 发现被裁/被摘 |
| `journalctl --list-boots` | 启动分段 | 只读 | 时间线骨架 |
| `systemd-analyze` | 启动耗时分段 | 只读 | 与 boot 锚点互证 |
| `systemd-cgls` | cgroup 树与成员 | 只读 | 独立于 `/proc` 枚举 |
| `busctl monitor` | 观察 manager 方法调用 | 只读 | 能抓到 `Reload` |
| `loginctl list-sessions` | user unit 的会话上下文 | 只读 | 定位 linger |
| `dpkg -S` / `rpm -qf` / `rpm -Va` | 包归属与完整性 | 只读 | 找「绕过包管理删除」 |
| `debugfs -R 'stat <ino>'` | ext4 被删 inode 元数据 | 只读模式 | 需 `-c`/只读打开 |

下面这段 bash 只读执行，把「磁盘上有哪些 unit」与「journal 里出现过哪些 unit」做双向差集，并单独标出有 stamp 无 timer 的情况：

```bash
#!/usr/bin/env bash
# 只读：unit 文件集合 vs journal 历史集合 vs timer stamp 残留
# 不写任何路径（临时文件落在 /tmp），不 reload、不启停任何 unit
set -uo pipefail

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1) 磁盘上的 unit（三个优先级目录，去掉软链重复）
find /usr/lib/systemd/system /run/systemd/system /etc/systemd/system \
     -maxdepth 1 -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) \
     -printf '%f\n' 2>/dev/null | sort -u > "$TMP/disk.txt"

# 2) journal 里出现过的 unit 名；volatile 存储时这里可能为空
journalctl -F _SYSTEMD_UNIT --no-pager 2>/dev/null | sort -u > "$TMP/journal.txt"

echo "=== 磁盘 unit 数: $(wc -l < "$TMP/disk.txt")  journal unit 数: $(wc -l < "$TMP/journal.txt") ==="

# 3) journal 有、磁盘没有：文件被删或来自 transient/固定路径之外的 unit
echo "--- 有日志无文件（疑似已删）---"
comm -13 "$TMP/disk.txt" "$TMP/journal.txt" | head -20

# 4) 磁盘有、journal 没有：新装未启动，或日志被裁
echo "--- 有文件无日志（未启动或日志缺失）---"
comm -23 "$TMP/disk.txt" "$TMP/journal.txt" | head -20

# 5) timer stamp 残留：有 stamp 无 .timer
echo "--- 有 stamp 无 timer ---"
for f in /var/lib/systemd/timers/stamp-*; do
    [ -e "$f" ] || continue
    unit="$(basename "$f" | sed 's/^stamp-//')"
    [ -e "/etc/systemd/system/$unit" ] || [ -e "/usr/lib/systemd/system/$unit" ] || echo "$unit"
done | head -20

# 6) 悬空软链与 mask（/dev/null）分开报，二者语义不同
echo "--- 悬空软链 ---"
find /etc/systemd/system -maxdepth 2 -xtype l -printf '%p -> %l\n' 2>/dev/null | head -10
echo "--- mask 到 /dev/null ---"
find /etc/systemd/system -maxdepth 2 -type l -lname '/dev/null' -printf '%p\n' 2>/dev/null | head -10
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `journalctl -u` 空当没发生过 | 退出码 0、无输出 | 用 `journalctl -F _SYSTEMD_UNIT` 或 `grep -F` 在原始 journal 里搜 |
| 把 volatile 存储当日志被清 | 镜像里根本没有 `/var/log/journal` | `journalctl --header` 看路径；查 `/etc/systemd/journald.conf` 的 `Storage=` |
| 把 cgroup 目录残留当仍在运行 | 目录在、`cgroup.procs` 空 | `cat .../cgroup.events`，`populated 0` 即已空 |
| 把 `list-unit-files` 当历史 | 只反映当前磁盘状态 | 配合 `journalctl -F` 与 `systemctl dump` |
| 把 mask 当删除 | `list-unit-files` 显示 `masked` | `readlink` 看是否指向 `/dev/null` |
| 漏掉 user unit | 系统级列表干净 | `systemctl --user list-units` 或按 `_SYSTEMD_OWNER_UID` 在 journal 里筛 |
| 直接 `cat` stamp 当文本 | 输出乱码被判损坏 | `xxd -l 32` 读二进制，与已知 timer 的 stamp 对比 |
| 把 reload 当时间锚 | 找不到 reload 的日志 | reload 不写 journal；改用文件 `ctime` 与 `busctl monitor` |

有一条经验值得单独强调：**「文件在、服务没跑」和「服务在跑、文件没了」是两种完全不同的结论**。前者多半是「从未启用或已禁用」，后者才是删除或 transient。把 `systemctl is-enabled`、`systemctl is-active`、`FragmentPath` 三个属性一起取，比只看任何一个都稳。

## 进阶方向

1. **`/run/systemd/units/` 的符号链接集合**：`invocation:`、`ref:` 一类链接在哪些版本存在、各自指向什么，做成版本对照表（未验证：v250 之后的增删）。
2. **`busctl monitor` 抓 manager 方法调用**：能否在事后从 journal 之外的 D-Bus 记录里恢复 `Reload`/`StartUnit`；系统总线默认不落盘，需 `dbus-broker` 的审计选项（未验证）。
3. **journal FSS 封印的取证价值**：启用 `--setup-keys` 后的链尾 HMAC 能否证明「尾部未被裁」，以及密钥丢失时的降级判据。
4. **不可变发行版（ostree/ABRoot）的 unit 布局**：`/usr` 只读、unit 全走 `/etc` 与 `/run`，删除路径与传统发行版完全不同（未验证）。
5. **user unit 与 linger 的会话证据**：`/run/systemd/users/<uid>`、`/var/lib/systemd/linger/<user>` 的存在与否，能否反推「曾为某用户开过开机自启」。
6. **跨 boot 的 timer 补跑**：`Persistent=true` 在关机期间错过的触发会在启动后补跑，其 journal 时间戳与 `stamp` 的差值可作为「关机时长」的旁证。

## 参考来源

- [systemd.unit — freedesktop manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) （访问于 2026-12-14）
- [systemd.timer — freedesktop manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html) （访问于 2026-12-14）
- [journalctl — freedesktop manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) （访问于 2026-12-14）
- [systemd.time — freedesktop manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html) （访问于 2026-12-14）
- [systemd.exec — freedesktop manual](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html) （访问于 2026-12-14）
- [systemd — GitHub repository](https://github.com/systemd/systemd) （访问于 2026-12-14）
- [cgroups(7) — Linux manual page](https://man7.org/linux/man-pages/man7/cgroups.7.html) （访问于 2026-12-14）
- [systemd.io — System and Service Manager](https://systemd.io/) （访问于 2026-12-14）
