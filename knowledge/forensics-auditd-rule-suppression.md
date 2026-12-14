---
title: "CTF Forensics - auditd 规则删除与服务停止"
categories: ["forensics"]
topics:
  - "内核 audit 子系统与 auditd 的双状态模型"
  - "auditctl -D/-d/-e 的落点与 CONFIG_CHANGE 记录"
  - "systemctl、SysV 脚本与信号三条停服路径的事件缺口"
  - "rules.d、augenrules 与包管理校验的文件侧留痕"
  - "backlog 溢出、lost 计数与 seqnum 断档判据"
signals:
  - "auditctl -s 的 enabled 为 0，而 /etc/audit/rules.d/ 下仍有规则文件"
  - "auditctl -l 无输出但 /etc/audit/audit.rules 非空"
  - "ausearch -m DAEMON_END 无记录，auditd 进程却已消失"
  - "audit.log 中 msg=audit(<epoch>:<serial>) 的 serial 跳号"
  - "auditctl -s 的 lost 非零或 backlog 贴近 backlog_limit"
  - "dmesg 出现 audit: backlog limit exceeded"
  - "rpm -Va audit 报 /etc/audit/rules.d 的大小或摘要不一致"
  - "journalctl -u auditd 有 stop 记录而 audit.log 里没有 DAEMON_END"
load_when: "目标出现审计规则为空、DAEMON 事件缺失、audit.log 序列号断档或 dmesg 报 backlog 溢出，需要判断缺口由删规则、停服务还是内核侧禁用造成，以及取证方如何用 journald、包校验与计数器补洞时加载本文"
---

# CTF Forensics - auditd 规则删除与服务停止

> **适用版本**：audit 2.8.x–4.x（RHEL/CentOS 7、RHEL 8/9、Debian 11/12、Ubuntu 20.04–24.04），Linux 内核 4.19–6.x；systemd 单元与 SysV 包装脚本两条启停路径同时存在。
> **最后更新**：2026-12-14
> **覆盖**：内核规则被清空、auditd 被停或被杀、rules.d 被改这三类缺口的制造原语、前置条件、失败分支，以及取证方从 DAEMON 事件、serial 断档、backlog/lost 计数与包校验反推窗口的方法。
> **参考**：文末 8 条（auditctl/auditd/augenrules 手册、linux-audit 仓库、ATT&CK T1562.012 等）。
> **边界**：本文只写「审计采集链被掐断」这一层的原语与断档判据；内存镜像里 `audit_context`、netlink socket 缓冲与 daemon 进程残留归 `forensics-linux-memory`，把 audit.log、journald、wtmp 归一成一条可对齐时间线归 `misc-log2timeline`。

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

先分清「哪一层还活着」：内核规则表、auditd 守护进程、audit.log 文件是三份独立状态，任缺一份都会在日志形态上留下不同指纹。

| 现场现象 | 判读（缺口类型） | 下一步 |
|---|---|---|
| `auditctl -l` 无输出，`/etc/audit/rules.d/*.rules` 有内容 | 内核规则被 `-D` 清掉，文件没动 | `ausearch -m CONFIG_CHANGE` 找操作时刻，`stat` 看文件 ctime |
| `auditctl -s` 的 `enabled` 为 0 | 内核侧被 `-e 0` 摘掉，不只是 daemon 停了 | 看 `lost`/`backlog` 是否冻结在某一刻 |
| `auditctl -s` 的 `enabled` 为 2 | 规则已锁定（`-e 2`），在线删规则会 EPERM | 攻击者若成功，只能走重启；查 wtmp BOOT_TIME 与 `journalctl --list-boots` |
| auditd 进程在但 `audit.log` 停止增长 | daemon 活着不写：磁盘满或 `max_log_file_action=ignore` | `df -h /var/log`、`grep -E 'max_log_file_action|space_left_action' /etc/audit/auditd.conf` |
| auditd 不在且日志无 `DAEMON_END` | 被 SIGKILL、OOM 或内核 panic 带走 | `journalctl -u auditd` 的 `Main PID ... killed`、`dmesg` 的 OOM 记录 |
| `DAEMON_END` 之后紧接一段空白再恢复 | 干净的停服窗口，`service`/SIGTERM 路径 | 用同期 journald 条目量出窗口宽度，再找窗口内的目标操作 |
| `audit.log` 首条 serial 远大于上一文件末条 | 中间文件被删或被裁剪 | 算差值估丢条数，与 `lost` 比对 |
| `dmesg` 有 `audit: backlog limit exceeded` | 只停了 daemon、没清规则，事件积压丢弃 | `auditctl -s` 的 `lost`/`backlog`，日志尾部时间即停服时刻 |
| `/etc/audit/rules.d` 的 ctime 晚于日志末条 | 先删内核规则、后补文件 | `stat -c '%n %z'`、`rpm -Va audit` |
| 容器内 `auditctl` 报 `Operation not permitted` | 缺 CAP_AUDIT_CONTROL，宿主审计没变 | `capsh --print`，宿主侧 `auditctl -l` 复核 |

## 核心知识点

### 一条审计事件的完整路径：内核产生，用户态落盘

内核 audit 子系统持有规则表、每进程的 `loginuid`/`sessionid` 和 backlog 环形队列；`auditctl` 是 libaudit 写的客户端，经 `NETLINK_AUDIT` 直接改内核状态，**不依赖 auditd 是否在跑**。auditd 只是通过 netlink 多播组 `AUDIT_NLGRP_READLOG` 收事件、格式化后写 `/var/log/audit/audit.log`。

- 没有读者时，事件只在 backlog 里排队，溢出即丢，`lost` 计数递增，`dmesg` 打 `audit: backlog limit exceeded`；
- 由此得到本文最重要的一条推论：**「删规则」断源，「停 daemon」断流**，两者的残留完全不同；
- 事件号是判据的骨架：`1200` DAEMON_START、`1201` DAEMON_END、`1202` DAEMON_ABORT、`1203` DAEMON_CONFIG、`1204` DAEMON_ROTATE、`1300` SYSCALL、`1305` CONFIG_CHANGE、`1319` TTY、`1320` EOE、`1400` AVC、`2000` KERNEL；
- auditd 自己在启动、退出、收到 SIGHUP 时写 `DAEMON_START`/`DAEMON_END`/`DAEMON_CONFIG`，这三条是「审计链存活」的锚点，缺一条就要解释为什么；
- auditd 只在**规则存在且启用**时才收得到事件；`enabled=0` 之后 netlink 静默，daemon 即使活着也写不出任何一行。

### `-D` / `-d` / `-e 0`：三种改写内核状态的落点

- `auditctl -D`：清空所有规则表（exit、watch、exclude 一并清），`auditctl -l` 立即为空，但 `/etc/audit/` 下的文件一个字节不动；
- `auditctl -d <rule>`：按 `-w`/`-a` 描述的规则删单条，扰动最小，适合只摘掉盯住某条路径的 watch；
- `auditctl -e 0`：把全局 `audit_enabled` 置 0，规则仍在但不再产生事件，`-e 1` 立刻复活，`-e 2` 锁定到重启；
- 三者都会让内核向 netlink 发 `CONFIG_CHANGE`(1305)，但**只有存在读者时才落盘**——这决定了顺序即留痕：
  - 先停 daemon 再 `-D`：日志里只剩 `DAEMON_END` 与之后的一片安静，连 `op=remove_rule` 都没有；
  - 先 `-D` 再停 daemon：`CONFIG_CHANGE` 以 `op=remove_rule` 形式留在日志里，等于把操作时刻写在脸上；
- 前置条件是 `CAP_AUDIT_CONTROL`（root 且未被容器 capability 削减、未被 SELinux 的 `audit_control` 拒绝）；
- 副产品：`-D` 之后内核会重新评估 `rate_limit`，短时间内大量规则重启可能触发 `audit: rate limit exceeded`，这行 dmesg 也是时间戳。

### 停服务的三条路：单元拒绝、SysV 包装、直接信号

- `systemctl stop auditd`：auditd 的单元文件带 `RefuseManualStop=yes`，systemd 直接拒绝并回 `Operation refused, unit auditd.service may be requested by dependency only`。这条常被误读成「服务有保护停不掉」，实际上只是不让你从 systemd 这一侧停。
- `service auditd stop`：走 SysV 兼容脚本，内部是 `killproc` 发 SIGTERM，只停 daemon，**不会顺带 `auditctl -D`**，内核规则与 backlog 原样保留。
- `kill -TERM $(cat /var/run/auditd.pid)`：效果等价，但绕开 init 脚本可能写下的 service 记录，代价是 pid 文件本身成为线索。
- `kill -9`：信号处理器不执行，auditd 来不及写 `DAEMON_END`，日志在最后一条事件后直接断；systemd 记录 `Main PID ... killed`，审计事件与进程事件因此对不齐。
- 停 daemon 之后：规则继续触发、事件继续进 backlog、满了就丢。磁盘上 `audit.log` 的 mtime 冻结，这就是「daemon 死了但内核还活着」的直接证据。
- 再补一条 `-e 0` 才真正静音，但那一刻 backlog 停止增长、`lost` 也冻结，反而把「先停后关」的顺序暴露成两段台阶。

### 文件侧：rules.d、augenrules 与包校验的取证价值

- 规则通常拆在 `/etc/audit/rules.d/*.rules`，`augenrules --load` 按文件名排序拼成 `/etc/audit/audit.rules`，再 `auditctl -R` 装载；
- 只改内核不改文件，下一次 `augenrules --load`、包升级或配置管理收敛会把规则**装回来**——这个「复活时刻」本身是时间线上的尖刺；
- 文件 ctime 与 `audit.log` 末条事件比对：文件晚于日志，说明先删内核后改文件；文件早于日志，说明删内核时规则文件已经不在；
- `rpm -Va audit` 对改动过的规则文件报 `S.5....T. c /etc/audit/rules.d/...`（大小、摘要、时间不符）；Debian 侧用 `dpkg --verify auditd` 或 `debsums -c`；
- 文件被整份删除：日志未清理时 `debugfs` 能捞到已删 inode 的目录项残留，但更常见的是 rsyslog 远端副本还在；
- 规则文件末尾写 `-e 2` 时，重启后任何 `-D`/`-e 0` 都返回 EPERM，这是目前唯一能在**在线阶段**挡住清除的配置。

### 断档判据：seqnum、lost、backlog 三个计数器怎么读

- 每条记录形如 `type=SYSCALL msg=audit(1765700000.123:4567): ...`，括号里是 `<epoch>.<毫秒>:<serial>`；
- serial 由内核在每次开机时从 1 起单调递增，跨日志轮转连续，**文件内 serial 跳号即中间有事件没落盘**；
- 整段文件被删时 serial 本身不重置，因此「新文件首条 serial 远大于旧文件末条」同样是断档证据，且能估出丢了多少条；
- `auditctl -s` 的字段是判据入口：`enabled failure pid rate_limit backlog_limit lost backlog backlog_wait_time loginuid_immutable`；
- `lost > 0` 只证明「丢弃」，不证明「有人删」；要配合同期 journald 是否活跃（journald 是另一个进程，常被攻击者忘记它也在写）；
- `aureport --summary` 的计数与 `ausearch` 命中数对不上，通常是日志被裁剪而非事件没发生；
- 跨重启时 serial 归 1，两段序列不可直接相接，必须用 `BOOT_TIME` 或 `journalctl --list-boots` 切开再对齐。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| audit 2.8.x（el7 时代） | SysV 脚本 + systemd 包装，`RefuseManualStop=yes` 已在 | 老镜像仍常见，`service` 是唯一顺手的停法 |
| audit 3.0/3.1（el8/el9、deb11/12） | 规则拆到 rules.d，`augenrules --load` 成为默认路径 | 2026 主流；`auditctl -D` 无需停服即可清内核规则 |
| audit 4.x（2023-12 起） | 打包与手册更新，单元仍拒绝 `systemctl stop` | 新发行版逐步采用，行为面未变（以版本窗口为准） |
| 内核 `audit=0` 启动参数 | 内核 audit 从 boot 起不启用，`auditctl` 多返回 EPERM/ENOSYS | 必须重启；重启在 wtmp 与 journald 留 BOOT_TIME |
| `-e 2` 锁定 | 规则不可改，`-D`/`-e 0` 直到重启都 EPERM | 2026 仍是唯一硬防线 |
| 容器缺 `CAP_AUDIT_CONTROL` | 容器内 `auditctl` 失败，宿主审计不受影响 | k8s 默认 drop，「卡里删不掉」多为假象 |
| 精简镜像无 audit 包 | 没有 auditctl/auditd，也没有 audit.log | 只能从 journald 与文件元数据侧取证 |

## 攻击链与解题流程

下面的步骤按「攻击方制造缺口 / 取证方补洞」双栏写，命令两侧都可用，重点是每步的失败分支——它们同时是检测点。

### Step 1

**目的**：读三份状态，判断当前能用哪个原语，以及缺口是否已经存在。

**命令**：

```bash
auditctl -s
auditctl -l | head
systemctl show -p RefuseManualStop -p ActiveState auditd
ls -l --time-style=full-iso /etc/audit/rules.d/
tail -n 3 /var/log/audit/audit.log
dmesg | grep -i audit | tail
```

**失败分支**：`auditctl -s` 报 `Operation not permitted` 说明没有 `CAP_AUDIT_CONTROL`（容器或 SELinux 拒绝），只能退到文件侧判据；报 `Audit not enabled` 说明内核 `audit=0`，在线原语全部无效；`auditctl` 不存在则连规则文件都可能没有，改查 `journalctl` 与包数据库。

### Step 2

**目的**：按「是否要让 CONFIG_CHANGE 落盘」选停服与删规则的先后顺序。

**命令**：

```bash
# A. 无痕优先：先断流，再断源
service auditd stop
auditctl -D
auditctl -s

# B. 快速优先：直接断源（会留下 CONFIG_CHANGE）
auditctl -e 0
auditctl -s
```

**失败分支**：`systemctl stop` 被 `RefuseManualStop=yes` 拒绝，换 `service` 或 SIGTERM；Alpine/openrc 没有 SysV 脚本，用 `rc-service auditd stop`；`enabled=2` 已锁定时 `-D`/`-e 0` 全 EPERM，只能重启，而重启会在 wtmp 与 `journalctl --list-boots` 留 BOOT_TIME。

### Step 3

**目的**：执行目标操作，同时量出缺口的起止，便于后续自证或反推窗口宽度。

**命令**：

```bash
date -u +%s
auditctl -l                 # 期望为空
ls -l /var/log/audit/
tail -n 1 /var/log/audit/audit.log
dmesg -T | tail -n 20
```

**失败分支**：日志文件被 `chattr +a` 或远端 rsyslog 锁住时写入失败，但文件仍在，反而留下 EPERM 级别的痕迹；`/var/log` 在 tmpfs 上则重启即失，同时也失去「曾经删除」的证据；append-only 属性可用 `lsattr` 一眼看出。

### Step 4

**目的**：让文件侧与内核侧一致，避免下一次 `augenrules` 或包升级把规则装回来。

**命令**：

```bash
stat -c '%n %s %z %w' /etc/audit/rules.d/*.rules
cp -a /etc/audit/rules.d /tmp/.rules.bak 2>/dev/null
rm -f /etc/audit/rules.d/*.rules
augenrules --check ; echo "rc=$?"
auditctl -l
```

**失败分支**：`/etc/audit` 只读挂载时 `rm` 直接失败；配置管理（ansible/puppet/`dnf reinstall audit`）会在下一次运行时恢复，恢复时刻即检测锚点；只删文件不改内核时 `auditctl -l` 仍有规则，只核对文件会漏。

### Step 5

**目的**：取证方不依赖 audit.log 也能定位缺口起止与操作者。

**命令**：

```bash
journalctl -u auditd --no-pager -o short-iso --since '-2 hour' | tail -n 40
ausearch -m DAEMON_START,DAEMON_END,CONFIG_CHANGE -ts recent 2>/dev/null
aureport --summary -ts today -te now
rpm -Va audit 2>/dev/null | head
stat -c '%n %w %x %y %z' /etc/audit/rules.d/audit.rules
```

**失败分支**：audit.log 整段被删且无转发副本时，只剩 journald、包校验与文件系统元数据；journald 被 `journalctl --vacuum-*` 清理时，退到 `forensics-linux-memory` 的内存镜像（syslog 环形缓冲、`audit_context` 残页）；主机刚重启时 serial 归 1，跨重启必须先按 boot 分段。

## 常见变体与绕过

1. **只 `-e 0` 不删规则**：规则仍在，`-e 1` 即复活；窗口内 `lost` 不涨、dmesg 干净，最安静也最容易被一条命令还原。
2. **只删单条 watch**：`auditctl -d` 摘掉盯 `/etc/shadow` 或某目录的那条，其余照常，宏观计数完全正常，只能靠逐条比对 `-l` 输出与 rules.d 文本发现。
3. **停 daemon 保规则**：事件进 backlog，`lost` 与 dmesg 溢出把停服时刻标得很清楚，属于「越省事越吵」的做法。
4. **SIGKILL 而非 SIGTERM**：没有 `DAEMON_END`，但 systemd 的 `Main PID ... killed`、core dump 与 OOM 记录补位，缺口形状反而更独特。
5. **改 `auditd.conf` 把日志写软**：`max_log_file_action=ignore`、`space_left_action=none`，日志正常写、写满静默丢弃；`auditctl -s` 一切正常，只有 `df` 与日志尾部时间戳能看出。
6. **只清 audit.log 不动内核**：serial 继续走，新文件首条 serial 与旧末条差一大截，等于自报「删过文件」。
7. **远端副本仍活着**：rsyslog 转发或 journald 的 `ForwardToSyslog` 把同一批事件送到集中端，本地删干净也没用，判据是两端计数差。
8. **容器内操作**：只在自己的命名空间里折腾，宿主 audit 完全不动；「宿主没记录」可能只是没权限而非被清。
9. **重启绕过 `-e 2`**：规则没写进 rules.d 或 grub 带 `audit=0`，重启后干净；代价是 BOOT_TIME 出现、uptime 归零、systemd 记录 boot。
10. **时间线误导**：保留 rules.d 内容只改 mtime（`touch -r` 对齐旧时间），但 ctime 改不了，`stat` 的 `%z` 会出卖它。

## 工具与脚本模板

| 工具 | 用途 | 关键参数与字段 |
|---|---|---|
| `auditctl` | 读改内核 audit 状态 | `-s`、`-l`、`-D`、`-d`、`-e`、`-w`、`-p` |
| `ausearch` | 按类型/时间检索 audit.log | `-m CONFIG_CHANGE`、`-ts recent`、`-i` |
| `aureport` | 计数汇总，找断档 | `--summary`、`-ts`、`-te`、`--auth` |
| `augenrules` | rules.d 拼装与装载 | `--check`、`--load` |
| `systemctl` / `service` | 两条启停路径的差异 | `show -p RefuseManualStop` |
| `journalctl` | 独立于 auditd 的第二源 | `-u auditd`、`--list-boots`、`-o short-iso` |
| `dmesg` | backlog 溢出与初始化痕迹 | `grep -i audit`、`-T` |
| `rpm` / `dpkg` / `debsums` | 规则文件完整性 | `rpm -Va audit`、`dpkg --verify auditd` |
| `stat` | inode 四时间戳 | `%w %x %y %z`、`--time-style=full-iso` |
| `debugfs` | 已删 inode 与审计残留 | `stat <ino>`、`lsdel` |
| `lsof` | 谁还握着 audit.log | `lsof /var/log/audit/audit.log` |
| `capsh` | 容器是否仍有审计能力 | `capsh --print` |

只读脚本：扫 audit.log 报告 serial 断档与 DAEMON/CONFIG 事件，不做任何写操作。

```python
#!/usr/bin/env python3
# 只读：统计 audit.log* 的 serial 断档、DAEMON 事件与时间跨度
import glob
import re
import sys

REC = re.compile(r"msg=audit\((\d+)\.(\d{1,3}):(\d+)\)")
EVT = re.compile(r"type=([A-Z_]+)")
KEEP = {"DAEMON_START", "DAEMON_END", "DAEMON_ABORT", "CONFIG_CHANGE"}


def targets():
    if len(sys.argv) > 1:
        return sys.argv[1:]
    return sorted(glob.glob("/var/log/audit/audit.log*"))


def main():
    prev = None          # (serial, epoch, 路径)
    first = last = None
    gaps = []
    marks = []
    for path in targets():
        try:
            fh = open(path, "r", errors="replace")
        except OSError as exc:
            print(f"跳过 {path}: {exc}")
            continue
        with fh:
            for lineno, line in enumerate(fh, 1):
                m = REC.search(line)
                if not m:
                    continue
                sec, msec, serial = int(m.group(1)), m.group(2), int(m.group(3))
                t = float(f"{sec}.{msec}")
                if first is None:
                    first = (t, serial, path)
                if prev and serial != prev[0] + 1:
                    gaps.append((path, lineno, prev[0], serial, prev[1]))
                prev = (serial, t, path)
                last = (t, serial, path)
                e = EVT.search(line)
                if e and e.group(1) in KEEP:
                    marks.append((t, serial, e.group(1)))
    if first is None:
        print("未解析到任何 audit 记录")
        return
    print(f"首条 serial={first[1]} @ {first[0]:.3f} ({first[2]})")
    print(f"末条 serial={last[1]} @ {last[0]:.3f} ({last[2]})")
    print(f"跨度 {(last[0] - first[0]) / 3600:.2f} 小时，断档 {len(gaps)} 处")
    for g in gaps[:20]:
        print(f"  断档 {g[0]}:{g[1]} serial {g[2]} -> {g[3]}（上条于 {g[4]:.3f}）")
    for t, serial, typ in marks:
        print(f"  {typ} serial={serial} @ {t:.3f}")


main()
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 以为 `systemctl stop auditd` 能停 | 命令返回 refused，服务仍 active | `systemctl show -p RefuseManualStop auditd` 看到 `yes` |
| 以为停了 daemon 就没有审计 | audit.log 冻结，但 dmesg 冒出 backlog 溢出 | `auditctl -s` 看 `lost`/`backlog`，`dmesg | grep -i audit` |
| 以为 `-D` 会删规则文件 | `auditctl -l` 为空而 rules.d 内容完整 | `stat` 文件 ctime、`rpm -Va audit` |
| 用日志大小判断完整性 | 文件变小但并非裁剪 | 比对首末 serial 与 `lost`，而不是字节数 |
| 把 `lost > 0` 当删日志证据 | 也可能只是磁盘满或 `rate_limit` 触发 | `grep -E 'rate_limit|space_left' /etc/audit/auditd.conf`、`df -h` |
| 以为容器内删掉了宿主规则 | 容器内 `auditctl` 直接 EPERM | `capsh --print | grep audit`，宿主复核 `auditctl -l` |
| 以为 `-e 2` 可在线解除 | 所有写操作 EPERM，重启后仍锁定 | `auditctl -s` 的 `enabled=2`，只能 reboot 解锁 |
| 忽略 journald 副本 | audit.log 空但 journal 仍有审计字段 | `journalctl -o verbose | grep -i audit` |

## 进阶方向

- eBPF/tracepoint 采集器与 audit 双源对照：规则被清后 tracepoint 是否同样失明（未验证，取决于具体采集点）。
- `pam_tty_audit` 在 auditd 停止后的行为：TTY 记录是否仍进内核队列（未验证，需实测 `AUDIT_TTY` 是否落盘）。
- crashdump 中 `audit_skb` 与 backlog 环形队列的残页：能否从内存镜像恢复被丢弃的事件（未验证）。
- audit 4.x 的打包差异对文件路径与单元名的影响（未验证，需按发行版逐个比对）。
- `-e 2` 加只读根文件系统叠加时的绕过面（未验证，可能只剩内核态与重启两条路）。

## 参考来源

- [auditctl(8) - Linux man page](https://man7.org/linux/man-pages/man8/auditctl.8.html) （访问于 2026-12-14）
- [auditd(8) - Linux man page](https://man7.org/linux/man-pages/man8/auditd.8.html) （访问于 2026-12-14）
- [auditd.conf(5) - Linux man page](https://man7.org/linux/man-pages/man5/auditd.conf.5.html) （访问于 2026-12-14）
- [augenrules(8) - Linux man page](https://man7.org/linux/man-pages/man8/augenrules.8.html) （访问于 2026-12-14）
- [linux-audit/audit-userspace](https://github.com/linux-audit/audit-userspace) （访问于 2026-12-14）
- [linux-audit/audit-documentation](https://github.com/linux-audit/audit-documentation) （访问于 2026-12-14）
- [MITRE ATT&CK T1562.012: Disable or Modify Linux Audit System](https://attack.mitre.org/techniques/T1562/012/) （访问于 2026-12-14）
- [Picus Security: T1562.012 Disable or Modify Linux Audit System](https://www.picussecurity.com/resource/blog/t1562-012-disable-or-modify-linux-audit-system) （访问于 2026-12-14）
