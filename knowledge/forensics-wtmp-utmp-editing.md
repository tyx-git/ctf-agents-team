---
title: "CTF Forensics - wtmp/utmp/lastlog 编辑"
categories: ["forensics"]
topics:
  - "struct utmp 的二进制布局与字段偏移"
  - "登录会话的 ut_type 序列与 wtmp 追加语义"
  - "utmpdump 往返、dd 覆写与 lastlog 稀疏文件"
  - "last、sshd、journald、lastlog 四处交叉判据"
  - "btmp、faillock 与轮转副本的旁路证据"
signals:
  - "wtmp 文件长度不是 384 的整数倍"
  - "last 输出有 USER_PROCESS 而没有配对的 DEAD_PROCESS"
  - "lastlog 的 ll_time 晚于 wtmp 里同用户最后一条记录"
  - "wtmp 里的 ut_pid 指向一个已不存在的进程"
  - "journalctl 有 Accepted publickey 而 last 无对应会话"
  - "wtmp 的 inode 变化且 mtime/ctime 集中在同一秒"
  - "btmp 为空但 auth.log 里有连续 Failed password"
  - "last 打印的 wtmp begins 晚于 /proc/uptime 推算的开机时间"
load_when: "目标出现登录记录缺失、last 与 journald 或 sshd 日志对不上、lastlog 与 wtmp 矛盾，需要判断是截断了 wtmp、改写了单条记录，还是容器/无 utmp 环境导致根本没有记录，以及取证方如何从 inode、稀疏文件与转发副本补洞时加载本文"
---

# CTF Forensics - wtmp/utmp/lastlog 编辑

> **适用版本**：glibc 2.27–2.4x（RHEL 7/8/9、Debian 11/12、Ubuntu 20.04–24.04），util-linux 2.3x–2.4x 的 `last`/`utmpdump`/`who`，systemd 2xx 的 `systemd-update-utmp`；x86_64 与 aarch64 上记录均为 384 字节定长。
> **最后更新**：2026-12-14
> **覆盖**：wtmp/utmp/lastlog/btmp 四个账户文件的记录结构、编辑原语、结构性异常判据，以及「一个登录事件在四处留下的副本如何互相对账」。
> **参考**：文末 7 条（utmp(5)/last(1)/utmpdump(1)/lastlog(8) 手册、glibc 手册、util-linux 仓库等）。
> **边界**：本文只写账户记录文件本身的编辑缺口与对账判据；`misc-log2timeline` 负责把 wtmp 与 audit.log、journald 归一进同一条时间轴做插值，`forensics-linux-memory` 负责内存镜像里被删 wtmp 的 inode 与页缓存残页。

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

wtmp 是**定长记录的追加文件**，`last` 从文件尾按 384 字节倒读；lastlog 是**按 uid 索引的稀疏文件**；utmp 是**当前会话的活表**。三者的写入者、失效方式都不同，先按现象分桶。

| 现场现象 | 判读 | 下一步 |
|---|---|---|
| wtmp 长度 `% 384 != 0` | 尾部被截断或记录被部分覆写 | `wc -c` 算余数，`xxd` 看最后一帧是否半条 |
| wtmp 长度恰好为 0 或 384 | 整份被清空，或只留一条伪造记录 | 对比 logrotate 的 `wtmp.1` 与 journald 的 `--list-boots` |
| 有 `USER_PROCESS`(7) 无配对 `DEAD_PROCESS`(8) | 会话被「掐断」，退出记录被删 | 用 `ut_pid` 找进程，进程不存在即证明会话未正常结束 |
| 同一 pid 在同一 tty 上出现两次登录 | 记录被复制粘贴伪造 | 比对 `ut_tv` 与 journald 的 Accepted 时刻 |
| `lastlog` 有记录而 wtmp 完全没有 | 只清了 wtmp | `lastlog -u 0`，再算 `ll_time` 与 wtmp 首条的差值 |
| wtmp 有登录而 `lastlog` 的 `ll_time` 更早 | 只改了 lastlog 或只改了 wtmp | 两文件 ctime 都看，先被改的那个 ctime 更早 |
| `btmp` 为空但 auth.log 有连续失败 | 失败日志被清 | `lastb`、`faillock --user root`、`journalctl -u sshd` |
| journald 有会话而 wtmp 无 | 可能根本没写（容器/`UsePAM`/`utmp` 关闭） | 查 `systemctl status systemd-update-utmp`、容器内 `/run/utmp` |
| wtmp 的 `wtmp begins` 晚于 `/proc/uptime` 的开机时刻 | 头部记录被删，最老记录被吃掉 | `uptime -s`、`who -b`、`journalctl --list-boots` 三处交叉 |
| 文件的 inode 与同目录其它日志不同代 | 被 `rm` 后重建（新 inode） | `stat -c '%i %n'`，再 `debugfs` 捞旧 inode |

## 核心知识点

### struct utmp：384 字节与字段偏移

在 glibc 的 x86_64 与 aarch64 上，`struct utmp` 固定 384 字节，记录长度决定了「怎么改才不留缝」：

| 偏移 | 字段 | 长度 | 说明 |
|---|---|---|---|
| 0 | `ut_type` | 2 | 记录类型（见下表） |
| 4 | `ut_pid` | 4 | 登录进程 pid，登录前为 0 |
| 8 | `ut_line` | 32 | tty 短名，如 `pts/0`、`tty1` |
| 40 | `ut_id` | 4 | 取自 tty 名末 4 字符，`pts/0` → `ts/0` |
| 44 | `ut_user` | 32 | 用户名，超长截断 |
| 76 | `ut_host` | 256 | 来源主机；`last -i` 时改用 `ut_addr_v6` |
| 332 | `ut_exit` | 4 | `e_termination` + `e_exit` 两个 short |
| 336 | `ut_session` | 4 | 会话 id |
| 340 | `ut_tv` | 8 | `tv_sec` + `tv_usec`，各 32 位 |
| 348 | `ut_addr_v6` | 16 | 4×int32 的 IPv6 形式地址 |
| 364 | 保留 | 20 | glibc 保留区，必须原样保留 |

- `ut_type` 取值：`0` EMPTY、`1` RUN_LVL、`2` BOOT_TIME、`3` NEW_TIME、`4` OLD_TIME、`5` INIT_PROCESS、`6` LOGIN_PROCESS、`7` USER_PROCESS、`8` DEAD_PROCESS、`9` ACCOUNTING；
- 32 位 glibc 上记录同样是 384 字节（两个 32 位 `time_t` 拼 `ut_tv`），但 `ut_session` 是 `int32_t`，Y2038 之后 `tv_sec` 会回绕；
- `lastlog` 是另一套结构：`int32 ll_time` + `char ll_line[32]` + `char ll_host[256]` = 292 字节，按 uid 做**稀疏**偏移；
- 定长 + 追加 + 定长倒读，意味着「改一条」与「删尾段」是两种完全不同的痕迹，不能混为一谈。

### 一条 SSH 登录在四个文件里留下的四份记录

sshd 在会话建立时调用 `login(3)`，一次写入四个账户文件，任何一份被动过都会与其余三份打架：

- `/var/log/wtmp`：写 `USER_PROCESS`(7)，含 `ut_pid`、`ut_line`、`ut_host`、`ut_tv`；会话结束时追加 `DEAD_PROCESS`(8)；
- `/run/utmp`：写同一条，供 `who`/`w` 实时读；重启即清空，是「当前在线」而非「历史」；
- `/var/log/lastlog`：按 uid 写 `ll_time`/`ll_line`/`ll_host`，只保留**最后一次**；
- journald/auth.log：`pam_unix` 写 `session opened for user root by (uid=0)`，`sshd` 另写 `Accepted publickey`；
- 开机与关机由 `systemd-update-utmp.service` 写 `BOOT_TIME`(2) 与 `RUN_LVL`(1)，这给了「重启」一个独立锚点；
- 因此四元组 `(pid, tty, host, tv)` 应在四处一致；改一处必然留下另一处的「孤证」。

### 编辑手段与实际残留

- `utmpdump /var/log/wtmp > t` 文本化 → 改 → `utmpdump -r < t > /var/log/wtmp.new` 覆盖：inode 变（新建 + rename）或 mtime 突变，文本里被删掉的行不会留下任何标记；
- `dd if=/dev/zero bs=384 count=1 seek=N of=/var/log/wtmp conv=notrunc`：把第 N 条整条清成 `EMPTY`，长度不变、inode 不变，只有内容变成全零；
- `truncate -s $((384*n))`：按记录边界截断尾部，`last` 直接看不到最近会话，长度仍是 384 的倍数，最隐蔽；
- `lastlog` 稀疏：`dd if=... of=/var/log/lastlog bs=292 seek=$uid conv=notrunc` 精确改某个 uid，文件系统里是空洞 + 单块，`du` 与 `ls -l` 的差值会出卖；
- 在线改写的致命副作用：wtmp 以 `O_APPEND` 被多个进程同时写，改到一半有新的 login 落盘就产生「半个记录」，长度 `% 384` 立刻非零；
- 前置条件：root 或 `utmp` 组；SELinux 下文件类型必须是 `wtmp_t`（`restorecon` 会把它改回来）；容器里 `/run/utmp` 是独立私有挂载，改它不影响宿主。

### 不一致判据：四个源怎么对

- `last -F -x -i`：`-F` 全时间、`-x` 含 runlevel/boot/shutdown、`-i` 显示 IP；先看 `wtmp begins` 一行的时间；
- `utmpdump` 逐条核对 `pid`/`tty`/`tv`，把 `USER_PROCESS` 与 `DEAD_PROCESS` 配对，配不上的就是断口；
- `journalctl _COMM=sshd` 的 `Accepted`/`Disconnected from`：即使 wtmp 被改，sshd 自己的日志通常还在；
- `pam_unix` 的 `session opened/closed`：与 sshd 分属不同进程，同时清两份很难；
- `lastlog -u <uid>` 的 `ll_time` 必须等于 wtmp 中该用户最后一条 `USER_PROCESS` 的时间；
- `/proc/uptime` 与 `who -b`：开机时刻若晚于 wtmp 首条 `BOOT_TIME`，说明首段被删；
- 文件长度 `% 384`、inode 代数、`stat` 的 `%w %x %y %z` 四件套同时看，单看 mtime 会被 `touch -r` 骗过。

### 旁路副本：btmp、faillock、轮转与转发

- `btmp` 记录失败登录，`lastb` 读它；为空而 auth.log 有连续 `Failed password`，就是被清过；
- `pam_faillock` 的状态在 `/run/faillock/<user>`（tmpfs，重启消失），RHEL 8+ 与 Debian 12 已取代 `pam_tally2`；
- logrotate 会留下 `wtmp.1`、`wtmp-2026xxxx.gz`，只清主文件是最典型的漏；
- rsyslog 远端转发（`*.* @loghost`）与 journald 的 `ForwardToSyslog` 让同一事件在别处留副本，判据是两端计数差；
- `journalctl --list-boots` 提供独立的重启时间线，与 `last -x` 的 `reboot` 行互相校验；
- 容器场景：宿主 wtmp 完全没有记录，但容器 runtime 的审计日志有 `exec`/`attach` 事件——这是「无记录」而非「被删除」。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| util-linux 2.3x–2.4x（`last`/`utmpdump`） | 定长 384 读取逻辑未变，`-F`/`-x` 语义稳定 | 各发行版默认工具，判据可直接照用 |
| glibc 2.27–2.4x | `struct utmp` 布局稳定，未再加字段 | 未变；32 位 `time_t` 在 2038 后回绕 |
| systemd 2xx `systemd-update-utmp` | 仍写 `BOOT_TIME`/`RUN_LVL`，但 utmp 被标记为遗留 | 多数发行版保留，容器内常被 mask |
| `pam_tally2` → `pam_faillock` | 失败计数文件从 `/var/log/tallylog` 换到 `/run/faillock/` | RHEL 8+/Debian 12 已是 faillock（以版本窗口为准） |
| 无 utmp 的精简镜像 | sshd 仍写 wtmp，但 `who`/`w` 读不到活表 | 需按发行版实测，不能想当然 |
| 只读根 + tmpfs `/run` | utmp 重启即失，wtmp 若也挂 tmpfs 则「历史」不存在 | 云上镜像常见，取证前先 `df`/`mount` |

## 攻击链与解题流程

### Step 1

**目的**：只读地量出四个文件的尺寸、inode 与时间，先判断「缺」还是「改」。

**命令**：

```bash
ls -l --time-style=full-iso /var/log/wtmp* /var/log/btmp* /var/log/lastlog /run/utmp 2>/dev/null
stat -c '%i %s %w %x %y %z %n' /var/log/wtmp /var/log/lastlog /run/utmp
wc -c /var/log/wtmp
echo "余数: $(( $(stat -c %s /var/log/wtmp) % 384 ))"
last -F -x -i | head -n 20
lastlog | head -n 5
```

**失败分支**：`last` 报 `wtmp begins ...` 后无内容说明文件为空或不存在，改看 logrotate 副本；`/run/utmp` 不存在说明 `utmp` 未启用（容器/精简镜像），此时 `who` 与 `w` 都是空，不能当「被清」；`lastlog` 权限不足会静默只显示当前用户。

### Step 2

**目的**：把「记录缺失」定位到具体源，避免把「本来就没写」误判成「被删」。

**命令**：

```bash
journalctl --list-boots | tail -n 5
journalctl _COMM=sshd --since '-7 day' -o short-iso | grep -E 'Accepted|Disconnected|Failed' | tail -n 20
grep -c 'session opened' /var/log/auth.log 2>/dev/null || true
systemctl status systemd-update-utmp --no-pager 2>/dev/null | head -n 5
who -b ; uptime -s
```

**失败分支**：journald 已 `--vacuum-time` 清过则退到 `syslog`/`auth.log`；两者都被清时用 `lastlog` 的 `ll_time` 与文件 ctime 估算最后写入时刻；容器里 `systemd-update-utmp` 不运行，`who -b` 无输出属正常，别当成证据。

### Step 3

**目的**：在副本上做编辑，保留可回滚的原始镜像，同时观察每次写入的痕迹形态。

**命令**：

```bash
mkdir -p /tmp/wtmp-lab && cd /tmp/wtmp-lab
cp -a /var/log/wtmp wtmp.orig
utmpdump wtmp.orig > wtmp.txt
wc -l wtmp.txt
# 只在副本上改，改完转回二进制
utmpdump -r < wtmp.txt > wtmp.new
python3 -c "import os;print(os.path.getsize('wtmp.new') % 384)"
# 单条清零（副本上演示）：第 0 条
dd if=/dev/zero of=wtmp.new bs=384 count=1 seek=0 conv=notrunc status=none
last -f wtmp.new | tail -n 5
```

**失败分支**：`utmpdump -r` 对格式极敏感，少一个字段或字段间用空格而非制表符会写出错位记录，表现为长度不再是 384 的倍数；`dd` 在 `status=none` 不可用的旧 coreutils 上改 `2>/dev/null`；在线改真实文件会被 `O_APPEND` 写入撕裂，出现半条记录。

### Step 4

**目的**：验证缺口是否「自洽」——长度、配对、时间单调性三项全过才算干净。

**命令**：

```bash
python3 - <<'PY'
import struct
data = open('/tmp/wtmp-lab/wtmp.new','rb').read()
print('字节', len(data), '余数', len(data) % 384, '条数', len(data)//384)
prev = None
for i in range(len(data)//384):
    rec = data[i*384:(i+1)*384]
    typ, pid = struct.unpack_from('<h2xi', rec)
    sec, usec = struct.unpack_from('<ii', rec, 340)
    if prev and sec < prev:
        print(f'第 {i} 条时间回退: {sec} < {prev}')
    prev = sec
PY
last -f /tmp/wtmp-lab/wtmp.new -x | tail -n 3
```

**失败分支**：时间回退说明伪造记录插错位置（wtmp 必须按写入顺序时间递增）；配对失败说明只删了 `USER_PROCESS` 忘了同步删 `DEAD_PROCESS`；余数非零说明转回二进制时字段数不匹配，只能从 `.orig` 重来。

### Step 5

**目的**：取证方在四个源上重建会话表，并给出「哪一份先被改」的先后序。

**命令**：

```bash
last -f /var/log/wtmp -F -x > /tmp/last.txt
lastlog > /tmp/lastlog.txt
journalctl _COMM=sshd -o short-iso > /tmp/sshd.txt
stat -c '%n ctime=%z' /var/log/wtmp /var/log/lastlog /var/log/btmp
debugfs -R 'stat <'"$(stat -c %i /var/log/wtmp)"'>' /dev/sda1 2>/dev/null | head -n 25
```

**失败分支**：wtmp 被 `rm` 且 inode 已复用，`debugfs stat` 会显示新文件内容，需要 `lsdel` 找已删 inode 再 `dump`；`/var/log` 在独立 LV 上时设备名不同，先用 `findmnt /var/log` 定位；若主机已重启，`/run/utmp` 清空、`lastlog` 只留最后一条，只能靠转发副本。

## 常见变体与绕过

1. **只截尾部**：`truncate` 到 384 的整数倍，最近 N 次登录消失，长度检查全过，只能靠 `lastlog` 与 journald 的对比发现。
2. **整份清空**：`> /var/log/wtmp` 或 `rm` 后 `touch`，`last` 报 `wtmp begins` 无记录，此时 `lastlog` 的 `ll_time` 就是最早的时间锚。
3. **改单条身份**：保留结构只换 `ut_user`/`ut_host`，`last` 输出「root 从 1.2.3.4 登录」而 sshd 日志里是别的账号，两处一撞即穿。
4. **改 `ut_tv` 挪时间**：把一次可疑登录挪到业务低谷；判据是同一 pid 的 `DEAD_PROCESS` 与 `USER_PROCESS` 间隔（`ut_exit`）与 shell 历史、`.bash_history` 的 mtime 对不上。
5. **删 `DEAD_PROCESS`**：让会话看起来「一直在线」，`who` 与 `w` 会显示僵尸 tty；反查 `ut_pid` 对应进程早已不存在。
6. **伪造登录嫁祸**：插入一条 `USER_PROCESS` 指向不存在的 pid 与外部 IP；判据是 `ut_id` 与 `ut_line` 末 4 字符不匹配、`ut_pid` 在 `/proc` 无对应、`lastlog` 没有这条。
7. **只清 lastlog**：`last` 仍完整，但 `lastlog -u root` 显示的时间比 wtmp 早，两个文件的 ctime 差即改序。
8. **只换 `/run/utmp`**：`who` 显示干净、`last` 仍有记录，「活表干净、历史脏」本身就是矛盾。
9. **容器内操作**：动作全在容器命名空间里，宿主 wtmp 无记录；判据是宿主 `journalctl` 里 docker/containerd 的 `exec`/`attach` 事件。
10. **改完 `touch -r` 对齐 mtime**：ctime 无法回拨，`stat` 的 `%z` 与同目录邻居的 ctime 分布一比就露；若还改过 inode（重建文件），`%i` 直接换代号。

## 工具与脚本模板

| 工具 | 用途 | 关键参数与字段 |
|---|---|---|
| `last` | 倒读 wtmp 会话 | `-F`、`-x`、`-i`、`-f <file>`、`-n` |
| `lastb` | 读 btmp 失败登录 | `-F`、`-f` |
| `lastlog` | 按 uid 读最后登录 | `-u <uid>`、`-t <days>` |
| `utmpdump` | 二进制 ↔ 文本 | `utmpdump <file>`、`utmpdump -r < txt` |
| `who` / `w` | 读 `/run/utmp` 活表 | `who -b`、`w -h` |
| `stat` | inode 与四时间戳 | `%i %s %w %x %y %z` |
| `wc` / `dd` / `truncate` | 尺寸与记录级改写 | `bs=384`、`seek=N`、`conv=notrunc` |
| `debugfs` | 已删 inode 与块映射 | `stat <ino>`、`lsdel`、`dump` |
| `journalctl` | 独立日志源 | `_COMM=sshd`、`--list-boots`、`-o short-iso` |
| `faillock` | 失败计数（RHEL 8+） | `--user root`、`--reset` |
| `logrotate` | 轮转副本 | `-d`（dry-run）、`/etc/logrotate.conf` |
| `findmnt` | 定位日志所在设备 | `findmnt /var/log` |

只读脚本：按 384 字节定长解析 wtmp/btmp，输出会话表并标出未闭合会话与时间回退。

```python
#!/usr/bin/env python3
# 只读：解析 wtmp/btmp 的定长记录，检查长度余数、未闭合会话与时间回退
import struct
import sys

FMT = "<h2xi32s4s32s256shhiii16s20x"      # glibc x86_64 的 struct utmp
SIZE = struct.calcsize(FMT)
TYPE = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME", 4: "OLD_TIME",
        5: "INIT_PROCESS", 6: "LOGIN_PROCESS", 7: "USER_PROCESS",
        8: "DEAD_PROCESS", 9: "ACCOUNTING"}


def txt(raw):
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def main(path):
    if SIZE != 384:
        sys.exit(f"记录长度 {SIZE} != 384，当前平台不是 glibc 定长布局")
    with open(path, "rb") as fh:          # 只读打开，绝不写回
        data = fh.read()
    print(f"{path}: {len(data)} 字节，余数 {len(data) % SIZE}，{len(data) // SIZE} 条")
    opened = {}
    prev_sec = None
    for idx in range(len(data) // SIZE):
        rec = data[idx * SIZE:(idx + 1) * SIZE]
        (typ, pid, line, rid, user, host, _term, _exit,
         _sess, sec, usec, *_addr) = struct.unpack(FMT, rec)
        print(f"{idx:4d} {TYPE.get(typ, typ):13s} pid={pid:<7d} tty={txt(line):9s} "
              f"user={txt(user):12s} host={txt(host):22s} tv={sec}.{usec:06d}")
        if prev_sec is not None and sec < prev_sec:
            print(f"      ! 第 {idx} 条时间回退（{sec} < {prev_sec}）")
        prev_sec = sec
        key = (pid, txt(line))
        if typ == 7:
            opened[key] = idx
        elif typ == 8:
            opened.pop(key, None)
    for (pid, tty), idx in opened.items():
        print(f"! 未闭合会话 pid={pid} tty={tty}，起于第 {idx} 条")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/var/log/wtmp")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 认为 wtmp 变短就是被删 | 也可能只是 logrotate 刚切过 | `ls -l /var/log/wtmp*`，再看 `wtmp.1` 的末条时间 |
| 用 mtime 判断改动 | `touch -r` 能对齐 mtime | `stat -c %z`（ctime）与 `%i`（inode 代数） |
| 把空 wtmp 当「被清」 | 容器/精简镜像本来就不写 | `lastlog` 是否也有记录、`systemd-update-utmp` 是否运行 |
| 忽略 `ut_id` 与 tty 的对应 | 伪造记录 `ut_id` 常写错 | 取 `ut_line` 末 4 字符比对 `ut_id` |
| 认为 `last` 会显示全部 | 默认只显示最近若干行且会跳过坏记录 | `last -f` 全量、`utmpdump` 逐条 |
| 把 `DEAD_PROCESS` 缺失当正常 | 正常会话必有配对 | pid 查 `/proc`，再与 `ut_exit` 对照 |
| 忘了 lastlog 是稀疏文件 | `ls -l` 很大但 `du` 很小 | `du -h` 与 `ls -l` 的差即空洞，`dd` 偏移要按 292 算 |
| 认为清 `/run/utmp` 就能隐身 | 只影响 `who`/`w`，`last` 仍读 wtmp | 两处对比，`who` 空而 `last` 有记录即矛盾 |

## 进阶方向

- wtmp 被 `rm` 后 inode 复用：`debugfs lsdel` 的回收率与 ext4 的 `orphan_file` 特性关系（未验证）。
- `utmp` 在 systemd 2xx 里被标记遗留后，各发行版是否默认编译进 `sshd`（未验证，需逐发行版实测）。
- Y2038 后 32 位 `ut_tv` 回绕对手法判读的影响（未验证，取决于是否 64 位 `time_t`）。
- 容器 runtime 审计（docker/containerd 事件）与宿主 wtmp 的补洞映射（未验证）。
- 只读根 + tmpfs `/run` 场景下 `lastlog` 的持久化位置（未验证）。

## 参考来源

- [utmp(5) - Linux man page](https://man7.org/linux/man-pages/man5/utmp.5.html) （访问于 2026-12-14）
- [last(1) - Linux man page](https://man7.org/linux/man-pages/man1/last.1.html) （访问于 2026-12-14）
- [utmpdump(1) - Linux man page](https://man7.org/linux/man-pages/man1/utmpdump.1.html) （访问于 2026-12-14）
- [lastlog(8) - Linux man page](https://man7.org/linux/man-pages/man8/lastlog.8.html) （访问于 2026-12-14）
- [GNU C Library: User Accounting Database](https://www.gnu.org/software/libc/manual/html_node/User-Accounting-Database.html) （访问于 2026-12-14）
- [util-linux 仓库（last/utmpdump 源码）](https://github.com/util-linux/util-linux) （访问于 2026-12-14）
- [journalctl(1) - systemd manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) （访问于 2026-12-14）
