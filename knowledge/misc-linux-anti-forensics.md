---
title: "CTF Misc - Linux 日志与审计反取证"
categories: ["misc"]
topics:
  - "journald 存储布局与 FSS 封印"
  - "auditd 规则锁定与丢失面"
  - "chattr +i/+a 与 FS_IOC_SETFLAGS"
  - "ctime 伪造与 ext4 journal 残留"
  - "utmp/lastlog 二进制结构偏移"
  - "远端 syslog 与 audisp-remote 副本"
signals:
  - "`journalctl --verify` 输出 `Missing data object` 或 `File corruption`"
  - "`lsof +L1` 中 rsyslogd 或 auditd 持有已删除的 `.log` 文件"
  - "`/var/log/auth.log` 大小为 0 但 inode 与 mtime 仍持续变化"
  - "`auditctl -s` 显示 `enabled 2` 且 `lost` 计数非 0"
  - "`lsattr /var/log/auth.log` 返回 `----i---------e----`"
  - "`stat -c '%y %z'` 中 mtime 早于 ctime 超过一年"
  - "`journalctl --list-boots` 的 boot 序号出现缺口"
  - "`/etc/rsyslog.d/*.conf` 中出现 `@@10.0.0.5:514` 或 6514"
load_when: "需要清理或伪造 Linux 主机上的登录、审计与操作痕迹，或判断某条日志是否已有远端副本、删掉之后还能不能恢复时加载"
---

# CTF Misc - Linux 日志与审计反取证

> **适用版本**：systemd 249–257（Ubuntu 22.04/24.04、Debian 12、RHEL 9）、audit 3.0.x–4.0.x、e2fsprogs 1.46–1.47、shadow-utils 4.8–4.15；内核 5.15 / 6.1 / 6.8
> **最后更新**：2026-12-13
> **覆盖**：journald 文件布局与封印校验、rsyslog/audisp-remote 远端副本判定、auditd 规则锁定与事件号、chattr 与 FS_IOC_SETFLAGS、utmp/lastlog 结构偏移、ctime 与 ext4 journal 残留、检测侧规则
> **参考**：man7 journalctl(1)/journald.conf(5)/auditctl(8)/audit.rules(7)/chattr(1)/debugfs(8)；systemd.io JOURNAL_FILE_FORMAT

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

反取证的第一个判断不是“删什么”，而是“有几份”。同一条登录事件通常同时存在于 journald、rsyslog 转出的文本日志、audit 记录、wtmp 二进制账本和端点 agent 的本地缓存里，删掉其中一份只会让其余几份变得显眼。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `/var/log/journal/<machine-id>/` 存在 | journald 为 persistent 存储，历史跨重启保留 | `journalctl --list-boots` 数 boot 数，`--header` 看文件序列号范围 |
| 只有 `/run/log/journal`（tmpfs） | Storage=volatile，重启即清空，非人为删除 | `grep -E '^Storage' /etc/systemd/journald.conf` 确认策略 |
| `auditctl -s` 的 `enabled` 为 2 | 规则已锁（`-e 2`），改规则必须重启 | 这本身说明主机做过防篡改加固，删日志的收益很低 |
| `auditctl -s` 的 `lost` 持续增长 | 内核事件因 backlog 满被丢弃，日志出现“真空” | `grep -i 'backlog limit exceeded' /var/log/kern.log`，配合 `-b` 值判断 |
| `auditd` 未运行但 `auditctl -s` 仍 enabled | 内核仍按规则产生事件，只是没人写盘 | 事件被丢弃而非消失，`dmesg` 里常有记录 |
| `/etc/rsyslog.d/*.conf` 出现 `@@host:514` 或 `:6514` | 存在 TCP/TLS 远端副本，本地删除无效 | `ss -tnp \| grep -E ':514\|:6514'` 验证连接是否活跃 |
| `/etc/audisp/plugins.d/au-remote.conf` 中 `active = yes` | 审计日志经 audisp-remote（默认 60 端口）外送 | 读 `/etc/audisp/audisp-remote.conf` 的 `remote_server` 与 `port` |
| `journalctl --verify` 报 `Missing data object` | journal 文件被截断或对象被删过 | 记录报错文件名与 seqnum，改看 `--header` 的缺口 |
| `lsof +L1` 中 rsyslogd/auditd 持有 `deleted` 日志 | 文件被删但 fd 未关，写入仍在继续 | `cat /proc/<pid>/fd/<n>` 可直接读回未链接 inode 内容 |
| `lsattr` 输出含 `i` 或 `a` | 文件被设为不可变/仅追加，普通写入会 EPERM | `chattr -i` 需要 CAP_LINUX_IMMUTABLE，先确认当前 capability |
| `stat -c '%y %z'` 中 ctime 晚于 mtime 很多 | ctime 无法用 `touch` 设置，只可能是事后改过或元数据被动过 | 对比父目录 mtime 与 `stat -c %w` 的 birth time |
| `last` 与 `lastlog` 对不上 | wtmp 与 lastlog 是两个独立数据源，改一个会暴露 | 同时导出 `last -F`、`lastlog`、`lastb` 做三源比对 |
| 存在 `wazuh-agent`/`osqueryd`/`falco` 进程 | 端点 agent 往往自带文件完整性副本 | `ps -ef \| grep -E 'wazuh\|osquery\|falco\|filebeat'`，判断本地清理是否还有意义 |

## 核心知识点

### 日志面与第二份副本

Linux 主机的日志不是一套，而是四套并行：journald（二进制、结构化）、rsyslog（文本、可远端）、auditd（内核审计、独立守护进程）、以及各发行版自己的（`/var/log/dpkg.log`、`/var/log/apt/history.log`）。任何一套被清空，其余三套的时间线就会显出空洞。

journald 的持久化目录是 `/var/log/journal/<machine-id>/`，易失目录是 `/run/log/journal/<machine-id>/`，两者由 `journald.conf` 的 `Storage=auto|volatile|persistent|none` 决定（`auto` 的语义是“`/var/log/journal` 存在就持久化”）。文件名规则：活动文件 `system.journal`，轮转后归档为 `system@<boot-id>-<seq>-<seq>.journal`，用户会话是 `user-1000.journal`。定位某条记录看三个字段：`__SEQNUM`（文件内序号）、`__SEQNUM_ID`（文件身份）、`_BOOT_ID`（本次启动）。

`journalctl --vacuum-size=100M` / `--vacuum-time=1s` 只删除**已归档**文件；活动文件必须先 `--rotate` 才会变成归档，再被 vacuum 收走。这条规则解释了一个常见现象：清完日志后 `journalctl -b` 仍能看到本次启动的全部内容，因为活动文件还在写。

封印（Forward Secure Sealing，FSS）是 journald 唯一的内建防篡改机制：`journalctl --setup-keys` 生成验证密钥后，每条记录的 hash 链带上时间戳签名，`journalctl --verify` 能发现“文件被改写/截断”，但**发现不了“整个文件被删”**。所以 FSS 只能证明现存记录未被篡改，不能证明记录完整。反过来，攻击者删掉整个 `.journal` 文件后，`--verify` 不会报错，只有 `--list-boots` 的序号缺口会暴露。

文本侧，rsyslog 的远端语法是 `*.* @@10.0.0.5:514`（TCP）或 `@10.0.0.5:514`（UDP），TLS 走 6514 并在 `omfwd` 里配 `StreamDriver="gtls"`、`StreamDriverAuthMode="x509/name"`。审计侧，`audisp-remote` 默认 `port = 60`，`/etc/audisp/plugins.d/au-remote.conf` 里 `active = yes` 才启用。判断“有没有第二份”只需要看这两处配置加一条 `ss -tnp`，比盲删有效得多。

### auditd：规则、锁与丢失面

audit 的规则存在内核里，auditd 只是消费者。因此 `systemctl stop auditd` 不会停止审计，只会让事件堆在 netlink backlog 里，满了之后内核打印 `audit: backlog limit exceeded` 并丢弃——`auditctl -s` 的 `lost` 字段就是这个计数。这是“停服务掩盖痕迹”最典型的误区。

规则锁：`auditctl -e 2` 把 enabled 置为 2（locked），此后所有增删规则的调用（包括 `auditctl -D`）都返回 EPERM 类错误，必须重启才能解除；配合 `/etc/audit/rules.d/` 末尾的 `-e 2` 可以跨重启保持。`-f 2` 是另一回事：它表示“审计失败即 panic”，配置在 `auditd.conf` 的 `failure` 里。自查顺序固定为 `auditctl -s`（状态）→ `auditctl -l`（规则）→ `cat /etc/audit/rules.d/*.rules`（持久化源），三者一致才说明规则可信。

常用事件号（`type=` 字段的数值形式，`ausearch -m` 用名字）：

| 事件号 | 名字 | 与反取证的关系 |
| --- | --- | --- |
| 1300 | SYSCALL | 所有系统调用的主记录，含 `exe`、`key`、`success` |
| 1302 | PATH | 路径记录，删文件时给出 `name` 与 `inode` |
| 1307 | CWD | 当前目录，删除操作的工作目录 |
| 1309 | EXECVE | 参数列表，`execve` 的 argv 全在这 |
| 1320 | EOE | 多记录事件的结束标记，用于按 `msg_id` 归组 |
| 1326 | SECCOMP | seccomp 拦截，字段有 `syscall`、`compat` |
| 1327 | PROCTITLE | 进程标题（含被重写的 argv），比 EXECVE 更接近实际命令 |
| 1400 | AVC | SELinux 拒绝，反取证常伴随 `setenforce 0` |
| 1100 / 1101 | USER_AUTH / USER_ACCT | PAM 认证与记账，登录链路的起点 |
| 1105 / 1106 | USER_START / USER_END | 会话开始/结束，与 utmp 记录一一对应 |
| 1112 | USER_LOGIN | 登录成功事件，`acct` 字段是用户名 |
| 1114 | ADD_USER | 建号，后门账号的第一现场 |

`auditd.conf` 里的 `max_log_file_action`、`space_left_action`、`disk_full_action` 决定满了怎么办：`ROTATE`/`SYSLOG` 会保留历史，`SUSPEND` 会停止记录，`HALT` 直接关机。攻击视角关心的是“日志写满时会露出什么”，防守视角关心的是“满了以后还有没有证据”。

### 文件属性与不可写面

`chattr +i`（immutable）让文件不可写、不可删、不可改名，`chattr +a`（append-only）只允许追加。两者都存在 inode 的 `i_flags` 里，对应 ioctl 的 `FS_IOC_GETFLAGS`（0x80086601）与 `FS_IOC_SETFLAGS`（0x40086602），标志位 `FS_IMMUTABLE_FL` 0x00000010、`FS_APPEND_FL` 0x00000020，`FS_NOATIME_FL` 0x00000080、`FS_EXTENT_FL` 0x00080000。设置需要 `CAP_LINUX_IMMUTABLE`（capability 9），普通 root 在容器里若被 drop 掉该 cap，`chattr` 会返回 EPERM 而不是成功。

检测含义：`+a` 的文件在被 `logrotate` 重命名时会失败，报 `Operation not permitted`，日志系统会持续报错——这本身就是强信号。`lsattr -d /var/log` 能看出目录是否被动过；`debugfs -R "stat <inode>"` 的 `Flags` 字段能看到同样的位，且这是**磁盘上的第二份证据**，改 `lsattr` 显示不了它。

`+i` 也不是绝对保护：有 `CAP_LINUX_IMMUTABLE` 就能 `chattr -i`，`lsattr` 不留时间戳，但 inode 的 ctime 会被更新——`stat -c %z` 一看就知道“这个文件最近被改过元数据”。用 `+i` 保护日志的正确姿势是配合 audit 规则监控 `FS_IOC_SETFLAGS` 调用，而不是只加属性。

### 时间戳的三个维度与 ctime 伪造

`stat` 有四个时间：`st_atim`（访问）、`st_mtim`（内容修改）、`st_ctim`（inode 元数据变更）、以及 ext4/xfs/btrfs 的 birth time（`stat -c %w`）。`touch -d` / `touch -r` / `utimensat(2)` 只能改前两个；`ctime` 由内核在任何 inode 变更时强制写成当前时间，用户态无法直接设值——这是反取证最硬的一道墙。

要改 ctime 只有两条路：一是在线改系统时钟后触发一次无害元数据更新（会影响全系统时间线，且 NTP 会打架）；二是离线改 inode：卸载文件系统后用 `debugfs`：

```bash
# 假定 /dev/vdb1 未挂载，目标 inode 为 131074
debugfs -w -R "sif 131074 ctime 1700000000" /dev/vdb1
debugfs -w -R "sif 131074 mtime 1700000000" /dev/vdb1
debugfs -R "stat <131074>" /dev/vdb1 | grep -E 'ctime|mtime|Flags'
```

在挂载状态下用 `debugfs -w` 会与内核缓存冲突，写入可能被回写覆盖，这是最常见的“改了但没生效”。容器或云主机拿不到块设备时，这条路直接断掉，只能接受 ctime 与 mtime 的差异。

更麻烦的是 ext4 的 journal（jbd2）：旧 inode 副本会以元数据块形式留在日志里，`debugfs -R "logdump -i <inode>" /dev/vdb1` 能把历史版本翻出来，`ext4magic` 之类的工具正是基于这个原理恢复被删文件。也就是说，改完 inode 时间后，**日志区里仍可能留着改动前的 ctime**，取证方一比就露。

还有一个容易忽略的点：目录的 mtime。删除或新建文件会更新父目录的 mtime 与 ctime，改完文件时间却忘了改 `/var/log` 目录本身，时间线立刻自相矛盾。

### 会话与账号痕迹的二进制结构

`wtmp`/`btmp`/`utmp` 是定长记录的二进制账本，x86_64 glibc 下 `sizeof(struct utmp) = 384` 字节，字段偏移如下（这是手工解析与伪造的基础）：

| 偏移 | 字段 | 长度 | 说明 |
| --- | --- | --- | --- |
| 0 | `ut_type` | 2 | 7=USER_PROCESS，8=DEAD_PROCESS，2=BOOT_TIME |
| 4 | `ut_pid` | 4 | 登录进程 pid |
| 8 | `ut_line` | 32 | tty 名，如 `pts/0` |
| 40 | `ut_id` | 4 | inittab/session id |
| 44 | `ut_user` | 32 | 用户名 |
| 76 | `ut_host` | 256 | 来源主机或 IP |
| 332 | `ut_exit` | 4 | 两个 short：终止状态与退出码 |
| 336 | `ut_session` | 4 | 会话 id |
| 340 | `ut_tv` | 8 | 两个 int32：秒与微秒（2038 问题在此） |
| 348 | `ut_addr_v6` | 16 | 四个 int32 的 IPv6/兼容 IPv4 |
| 364 | `__unused` | 20 | 保留，伪造时可清零 |

`utmpdump /var/log/wtmp` 能把二进制转成可编辑文本，`utmpdump -r < 改过的.txt > /var/log/wtmp` 再转回去，是发行版自带的正规改法；直接 `dd` 拼接容易写坏记录边界。`btmp` 权限是 0600，记录失败登录，`lastb` 读取；`lastlog` 是稀疏文件，每条 `struct lastlog` 为 4+32+256=292 字节，偏移等于 `uid * 292`，`lastlog -u root` 只读对应偏移——用 `dd` 从 0 开始全量覆盖会把其他用户记录一起清零，反而更可疑。

`bash_history` 的边界在环境变量：`HISTFILE=/dev/null`、`HISTFILESIZE=0`、`HISTCONTROL=ignorespace`（命令前加空格不入史）、`HISTIGNORE` 都只影响交互式 shell 的**后续**记录。`history -c` 清的是内存，退出时若 `shopt -s histappend` 且 `HISTFILE` 未被 unset，旧文件仍会保留；`history -w` 才是立即落盘。检测侧更可靠的是 audit 的 `EXECVE`（1309）与 `PROCTITLE`（1327），它们不依赖 shell 配合。

### 进程与网络痕迹

删日志只能改变“记录”，改变不了“还在跑的东西”。`/proc/net/tcp` 是十六进制视图（`0100007F:1F90` 表示 127.0.0.1:8080，状态 `01` ESTABLISHED、`0A` LISTEN），`ss -tanp` 与 `lsof -i -P -n` 是它的可读版；NAT 痕迹在 `/proc/net/nf_conntrack`，`conntrack -L` 读取。

文件被删但进程仍打开时，`lsof +L1` 能列出 link count 为 0 的 inode，`/proc/<pid>/fd/N` 仍可读出内容——这是删日志最常见的翻车点：rsyslogd、auditd、nginx 都长期持有自己的日志 fd，删文件后它们继续往未链接 inode 里写，`df` 不降、`lsof` 现形。

`/proc/<pid>/loginuid` 是审计子系统维护的“登录 uid”，即使之后 `su` 成 root 也不变；`/proc/<pid>/sessionid` 对应 utmp 的 session。两者与 auth.log 的 `session opened for user` 记录是交叉验证关系：只改文本日志会让 `/proc` 里的 loginuid 与文本矛盾。

还有一类痕迹不在日志里：`~/.ssh/known_hosts` 的追加时间、`~/.viminfo`、`~/.lesshst`、`/root/.wget-hsts`、shell 的 `~/.python_history`。它们不受日志清理影响，是“操作者是谁”的旁证。

## 攻击链与解题流程

### Step 1 建立基线：先看清有几套日志、谁在写

**目的**：在任何清理动作前固定证据面，避免“删完才发现还有第二份”。

**命令**：

```bash
id; uname -a
systemctl is-active systemd-journald rsyslog auditd 2>/dev/null
journalctl --disk-usage; journalctl --list-boots | tail -5
ls -ld /var/log/journal /run/log/journal 2>/dev/null
auditctl -s 2>/dev/null; auditctl -l 2>/dev/null | head -20
ls -l /var/log/{auth.log,secure,syslog,messages,wtmp,btmp,lastlog} 2>/dev/null
lsof +L1 2>/dev/null | grep -E 'log|journal|audit'
```

**失败分支**：`systemctl` 不存在（容器/精简系统）就用 `ps -ef | grep -E 'journald|rsyslog|auditd'`；`auditctl` 报 `Operation not permitted` 说明没有 CAP_AUDIT_CONTROL，只能看 `/var/log/audit/audit.log` 不能改规则；`/var/log/journal` 不存在说明是 volatile 存储，重启后自然清空，不需要“清理”。

### Step 2 判断远端副本与不可删面

**目的**：确认本地删除是否会留下“时间线缺口”这个更强的信号。

**命令**：

```bash
grep -rE '^\s*\*\.\*\s+@@?[0-9]' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null
ss -tnp 2>/dev/null | grep -E ':514|:6514|:60\b'
cat /etc/audisp/plugins.d/au-remote.conf 2>/dev/null; grep -E 'remote_server|^port' /etc/audisp/audisp-remote.conf 2>/dev/null
ps -ef | grep -E 'wazuh|osquery|falco|filebeat|fluent-bit|vector' | grep -v grep
lsattr -d /var/log 2>/dev/null; lsattr /var/log/auth.log 2>/dev/null
```

**失败分支**：无 rsyslog 配置但存在 `fluent-bit`/`vector`/`filebeat`，说明日志走采集器而非 syslog，去 `/etc/fluent-bit/`、`/etc/vector/`、`/etc/filebeat/` 找输出端；`ss` 无连接不代表没配远端（可能是断网缓存，rsyslog 的 `action.resumeRetryCount` 会重试），以配置文件为准。

### Step 3 选择清理面：哪些能动、哪些动了更糟

**目的**：把“想删”转成“删了收益是否为正”的判断，避免制造更大的异常信号。

**命令**：

```bash
# 只读评估：哪些日志有历史价值，哪些删了会制造缺口
journalctl --header 2>/dev/null | grep -E 'File path|Sequential number|Boot ID' | head -12
wc -l /var/log/auth.log /var/log/syslog 2>/dev/null
last -F | head -5; lastb 2>/dev/null | head -3; lastlog | head -5
grep -c 'session opened' /var/log/auth.log 2>/dev/null
```

**失败分支**：`journalctl --header` 无输出说明 journal 为空或损坏，此时删不删都一样；`last` 无输出但 `lastlog` 有记录，说明 wtmp 已被轮转（wtmp 默认每月轮转成 `wtmp.1`），要去 `/var/log/wtmp.*` 找；`lastb` 需要 root 且 btmp 存在，缺失不代表没有失败登录，只是没记账。

### Step 4 执行清理并做残留自检

**目的**：验证清理动作是否真的生效，以及是否产生了新的可检测信号（inode 未变、fd 仍开、序号缺口）。

**命令**：

```bash
# 例：清空文本日志（保留 inode，避免 rsyslog 重开文件）
: > /var/log/auth.log
# 轮转 + 清归档（活动文件不能直接 vacuum）
journalctl --rotate && journalctl --vacuum-time=1s
# 自检
lsof +L1 2>/dev/null | grep -E 'rsyslog|auditd' && echo '!! 仍有进程持有已删除日志'
journalctl --verify 2>&1 | tail -5
journalctl --list-boots 2>/dev/null | wc -l
stat -c '%n size=%s inode=%i mtime=%y ctime=%z' /var/log/auth.log
```

**失败分支**：`journalctl --vacuum-time` 报 `No journal files were found` 说明只有 volatile 存储，无需清理；`lsof +L1` 命中说明删文件而非截断，进程仍持有旧 inode，数据可被 `cat /proc/<pid>/fd/<n>` 完整读回；`--verify` 报 `Missing data object` 说明文件被截断过，比不删更可疑。

### Step 5 伪造时间线与交叉验证

**目的**：让改动后的三套时间源彼此自洽，并把“验证方法”交付出去。

**命令**：

```bash
# 1) 先改内容时间（atime/mtime）
touch -d '2026-12-01 03:14:15' /var/log/auth.log
# 2) ctime 无法用 touch 改，只能离线 debugfs（示例，勿在挂载态执行）
#    umount /dev/vdb1 && debugfs -w -R "sif 131074 ctime 1796000000" /dev/vdb1
# 3) 交叉验证四个时间 + 父目录
stat -c '%n atime=%x mtime=%y ctime=%z birth=%w' /var/log/auth.log
stat -c '%n mtime=%y ctime=%z' /var/log
# 4) 三源比对
last -F | head -3; lastlog -u root; ausearch -m USER_LOGIN -ts today 2>/dev/null | tail -5
```

**失败分支**：`stat` 显示 ctime 仍是当前时间（touch 必然如此），说明只改了 mtime，取证方一眼看穿；`debugfs` 在挂载态写入会被内核缓存覆盖，必须卸载或改用 live 环境；容器里没有块设备可写，放弃 ctime 伪造，改为“整目录替换 + 同步父目录时间”的策略，并接受 birth time 无法伪造。

## 常见变体与绕过

1. **只截断不删除（`> file`）** → 适用条件：需要保留 inode 让守护进程继续写；差异：inode 不变、size 归零、mtime 变新，`stat` 与监控的“文件大小骤降”规则会命中，但不会触发 `lsof +L1`。
2. **删文件但保留 fd（`rm` 后进程仍写）** → 适用条件：想立刻让路径消失；差异：`lsof +L1` 现形，且未链接 inode 的数据可完整读回，是取证方最喜欢的状态。
3. **只清 journald 不动 rsyslog** → 适用条件：rsyslog 未配置转发；差异：`/var/log/syslog` 仍有原文，两套时间线一对就露。
4. **只清 audit 日志不动内核规则** → 适用条件：无远端审计；差异：`auditctl -l` 仍是原规则，新事件继续产生，删除只造成“历史空白”。
5. **停 auditd 代替清日志** → 适用条件：误以为停服务即停审计；差异：内核仍产生事件，backlog 满后丢弃，`auditctl -s` 的 `lost` 增长，反而留下“有人动过”的证据。
6. **改 wtmp 不清 btmp/lastlog** → 适用条件：只想掩盖成功登录；差异：失败登录与 lastlog 的最后登录时间仍指向同一来源 IP，三源矛盾。
7. **只改 mtime 不改 ctime** → 适用条件：手上只有 shell，没有块设备；差异：`stat -c %z` 仍是当前时间，且父目录 mtime 往往更晚，属于最容易被识破的伪造。
8. **用 tmpfs/volatile journal 让日志自然消失** → 适用条件：能改 `journald.conf` 并重启；差异：重启即空，但 `journalctl --list-boots` 只剩一条，且系统 uptime 与业务日志矛盾。
9. **关闭 rsyslog 的远端转发再删本地** → 适用条件：有配置写权限；差异：`/etc/rsyslog.d` 的 mtime 与配置备份（`.rpmnew`/`dpkg-dist`）会暴露改动，且远端已收到的数据无法追回。
10. **删除整个 `/var/log/journal/<machine-id>` 目录** → 适用条件：有 root 且不在乎缺口；差异：`--list-boots` 序号与 `__SEQNUM_ID` 变化会被 `--verify`/`--header` 发现，且 systemd 会重建目录，创建时间异常新。
11. **在容器内清 `/var/log`** → 适用条件：容器有独立 rootfs；差异：宿主机 journald 仍持有该容器的 stdout/stderr 与 `docker logs` 副本，清容器内文件等于没清。
12. **用 `shred` 覆写后删除** → 适用条件：机械盘、单文件；差异：SSD 的 wear leveling 使覆写不保证落到原块，ext4 journal 仍可能留有旧数据块，`shred` 的收益被高估。

## 工具与脚本模板

1. **journalctl**：`--list-boots`、`--header`、`--verify`、`--vacuum-time=`、`--rotate`、`--disk-usage`，是判断“删没删干净”的第一工具。
2. **auditctl**：`-s` 看状态（enabled/lost/backlog）、`-l` 列规则、`-e 2` 锁规则、`-b 8192` 调 backlog；改规则前先 `-s` 确认没被锁。
3. **ausearch**：`-m USER_LOGIN`、`-sc execve`、`-k <key>`、`-ts today`、`-i` 解析字段，配合 `msg_id` 归组多记录事件。
4. **aureport**：`-au` 认证汇总、`-f` 按文件汇总、`-l` 登录汇总，能从“计数异常”看出某段时间的记录被删。
5. **utmpdump**：`utmpdump /var/log/wtmp` 转文本、`-r` 反向写回，是改 wtmp 的正规姿势。
6. **last / lastb / lastlog**：三个数据源分别读 wtmp、btmp、lastlog，交叉比对是识别伪造的基本功。
7. **chattr / lsattr**：`+i`/`+a` 设置与查看，`lsattr -d` 看目录；注意需要 CAP_LINUX_IMMUTABLE。
8. **debugfs**：`stat <inode>` 看 Flags 与时间、`sif` 改 inode 字段、`logdump -i` 翻 journal 历史版本，是离线取证的瑞士军刀。
9. **ext4magic / extundelete**：基于 journal 恢复被删文件，用来验证“删了是不是真的没了”。
10. **sleuthkit（fls/icat）**：`fls -r -d /dev/vdb1` 列已删除 inode、`icat` 导出内容，不依赖挂载。
11. **lsof**：`+L1` 找未链接文件、`-p <pid>` 看进程持有面，是“删了但还在写”的唯一直接证据。
12. **ss / conntrack**：`ss -tanp` 看连接、`conntrack -L` 看 NAT 记录，判断远端日志链路是否活跃。
13. **plaso（log2timeline）**：把 wtmp、syslog、journal 导出统一成时间线，`psort.py -o l2tcsv` 出 CSV，用来找“时间线空洞”。
14. **osquery**：`SELECT * FROM file WHERE path LIKE '/var/log/%';` 与 `process_open_files` 表，适合批量盘点而不是手工翻。

可复制的结构解析脚本（Python 3，只用标准库；输入 wtmp/btmp 路径，按上表偏移逐条解析，用于验证伪造结果或从残留文件里提取登录史）：

```python
#!/usr/bin/env python3
# utmp_parse.py —— 按 x86_64 glibc 的 struct utmp 布局解析 wtmp/btmp
# 输入: argv[1] = /var/log/wtmp 或 /var/log/btmp（需 root 读 btmp）
# 输出: 每行一条记录，制表符分隔；不修改任何文件
import struct, sys, datetime

REC = 384                       # sizeof(struct utmp)，x86_64 glibc，可用 C 程序 assert 校准
TYPE = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME",
        4: "OLD_TIME", 5: "INIT_PROCESS", 6: "LOGIN_PROCESS",
        7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}

def cstr(b: bytes) -> str:
    """定长 C 字符串：遇到 NUL 截断，非法字节用 replace 兜底"""
    return b.split(b"\x00", 1)[0].decode("utf-8", "replace")

def main() -> int:
    if len(sys.argv) != 2:
        print("usage: utmp_parse.py <wtmp|btmp>", file=sys.stderr)
        return 2
    data = open(sys.argv[1], "rb").read()
    if len(data) % REC:
        print(f"warn: size {len(data)} 不是 {REC} 的整数倍，尾部可能被截断", file=sys.stderr)

    for base in range(0, len(data) - REC + 1, REC):
        ut_type, = struct.unpack_from("<h", data, base + 0)      # 偏移 0，2 字节
        if ut_type == 0:                                        # EMPTY 记录跳过
            continue
        ut_pid, = struct.unpack_from("<i", data, base + 4)       # 偏移 4
        ut_line = cstr(data[base + 8: base + 40])                # 偏移 8，32 字节
        ut_id = cstr(data[base + 40: base + 44])                 # 偏移 40，4 字节
        ut_user = cstr(data[base + 44: base + 76])               # 偏移 44，32 字节
        ut_host = cstr(data[base + 76: base + 332])              # 偏移 76，256 字节
        e_termination, e_exit = struct.unpack_from("<hh", data, base + 332)  # 偏移 332
        ut_session, = struct.unpack_from("<i", data, base + 336)  # 偏移 336
        tv_sec, tv_usec = struct.unpack_from("<ii", data, base + 340)         # 偏移 340
        a1, a2, a3, a4 = struct.unpack_from("<4i", data, base + 348)          # 偏移 348

        if tv_sec <= 0:
            ts = "-"
        else:
            ts = datetime.datetime.fromtimestamp(
                tv_sec, datetime.timezone.utc).isoformat()
        # ut_addr_v6[0] 低字节序存放 IPv4；其余项非 0 说明是真 IPv6
        if a1 and not (a2 or a3 or a4):
            ip = ".".join(str((a1 >> s) & 0xFF) for s in (0, 8, 16, 24))
        else:
            ip = "-"
        print("\t".join([
            f"off={base}", f"type={TYPE.get(ut_type, ut_type)}", f"pid={ut_pid}",
            f"line={ut_line}", f"id={ut_id}", f"user={ut_user}", f"host={ut_host}",
            f"ip={ip}", f"utc={ts}", f"exit={e_termination}/{e_exit}",
            f"session={ut_session}", f"usec={tv_usec}",
        ]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

脚本的偏移与上表一一对应；校验是否算对，只需在目标机编译一个 6 行的 C 程序打印 `sizeof(struct utmp)`（x86_64 应为 384）与 `offsetof(struct utmp, ut_host)`（应为 76），两者一致再采信解析结果。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 以为 `> file` 等于删除 | inode 不变、size 归零、守护进程继续写 | `stat -c '%i %s' /var/log/auth.log` 前后对比，`lsof +L1` 应无命中 |
| 删了文件但进程仍持有 fd | `df` 不降、内容仍可读 | `lsof +L1 \| grep rsyslog`，再 `cat /proc/<pid>/fd/<n> \| tail` |
| 用 `history -c` 清历史 | 退出后旧记录仍在文件里 | `cat ~/.bash_history \| wc -l` 与 `echo $HISTFILE` 对照 |
| 只改 mtime | ctime 自动变成当前时间 | `stat -c '%y %z'`，两者不等即为伪造 |
| 认为 `chattr +i` 不可破 | 有 CAP_LINUX_IMMUTABLE 就能 `-i`，且 ctime 会变 | `getpcaps $$` 看 cap，`stat -c %z` 看是否刚被改 |
| 停掉 auditd 以为停止审计 | 内核仍产生事件，backlog 满后丢弃 | `auditctl -s` 的 `enabled` 仍为 1，`lost` 增长，`dmesg \| grep backlog` |
| 直接改 journal 活动文件 | `--vacuum` 无效或 `--verify` 报错 | `journalctl --rotate` 后再 `--vacuum-time=1s`，看 `--header` 序列号 |
| 把 `lastlog` 当普通文件覆盖 | 其他 uid 记录被清零，比原来更可疑 | 按 `uid*292` 偏移 `dd`，再 `lastlog \| wc -l` 对比人数 |
| 改 wtmp 忘了 btmp | 成功登录被抹，失败登录仍指向同一 IP | `last -F` 与 `lastb` 同时看，`ausearch -m USER_LOGIN` 做第三源 |
| 容器内清 `/var/log` | 宿主机 `docker logs`/journald 仍有副本 | 在宿主机 `journalctl CONTAINER_NAME=<name>` 或 `docker logs` 查 |

## 进阶方向

1. **journal 文件格式**：读 systemd.io 的 `JOURNAL_FILE_FORMAT` 与 `src/libsystemd/sd-journal/journal-file.c`，搞清 object header、hash table、entry array 与 seqnum 的关系，才能解释“为什么删一条记录会破坏整条 hash 链”。
2. **ext4 journal 解析**：从 jbd2 的 descriptor block / commit block 结构入手，用 `debugfs logdump` 与 `ext4magic` 交叉验证，练到能从日志区还原被覆盖的 inode 时间。
3. **FSS 的密码学边界**：`journalctl --setup-keys` 生成的密钥在 `/var/log/journal/<machine-id>/` 下，理解 HMAC 链只保证“前缀一致”而不保证“后缀存在”，是评估日志可信度的关键。
4. **端点 agent 的本地副本**：Wazuh 的 `syscheck` 数据库、osquery 的 RocksDB、Falco 的 ring buffer 各存一份，研究它们的落盘位置与保留策略，比研究 syslog 更难也更值钱。
5. **容器与云原生日志链路**：containerd/journald/kubelet 三层转发的关系，决定“清容器内日志”到底有没有意义，值得用一个 pod 做端到端验证。

## 参考来源

- [journalctl(1) — Linux manual page](https://man7.org/linux/man-pages/man1/journalctl.1.html) （访问于 2026-12-13）
- [journald.conf(5) — Storage 与保留策略](https://man7.org/linux/man-pages/man5/journald.conf.5.html) （访问于 2026-12-13）
- [Journal File Format — systemd 官方格式说明](https://systemd.io/JOURNAL_FILE_FORMAT/) （访问于 2026-12-13）
- [auditctl(8) — 规则、-e 锁定与 -s 状态字段](https://man7.org/linux/man-pages/man8/auditctl.8.html) （访问于 2026-12-13）
- [audit.rules(7) — 规则语法与字段过滤](https://man7.org/linux/man-pages/man7/audit.rules.7.html) （访问于 2026-12-13）
- [chattr(1) — immutable 与 append-only 属性](https://man7.org/linux/man-pages/man1/chattr.1.html) （访问于 2026-12-13）
- [debugfs(8) — sif / logdump 与 inode 操作](https://man7.org/linux/man-pages/man8/debugfs.8.html) （访问于 2026-12-13）
- [capabilities(7) — CAP_LINUX_IMMUTABLE 与 CAP_AUDIT_CONTROL](https://man7.org/linux/man-pages/man7/capabilities.7.html) （访问于 2026-12-13）
- [linux-audit/audit-userspace — ausearch/aureport 与事件号定义](https://github.com/linux-audit/audit-userspace) （访问于 2026-12-13）
