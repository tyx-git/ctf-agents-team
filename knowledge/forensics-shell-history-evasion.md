---
title: "CTF Forensics - shell history 清除与 HISTFILE 重定向"
categories: ["forensics"]
topics:
  - "bash 历史的内存、文件、环境三层"
  - "HISTFILE/HISTCONTROL/HISTIGNORE 的可见面"
  - "history -c、unset HISTFILE 与 /dev/null 的差异"
  - "HISTTIMEFORMAT 时间戳行与缺口判据"
  - "zsh/fish/工具历史的旁路与 PAM 计数"
signals:
  - "~/.bash_history 大小为 0 而登录次数非零"
  - "history 输出有条目但 HISTFILE 指向的文件不存在"
  - "~/.bash_history 是指向 /dev/null 的符号链接或字符设备"
  - "历史文件里出现 #0 或 #<epoch> 行之间大幅跳号"
  - "进程 environ 中出现 HISTFILE=/dev/null"
  - "~/.bash_history.swp 或 .viminfo 里出现该文件路径"
  - "同主机 zsh/fish/python 历史齐全而 bash 历史为空"
  - "auditd 有 rm/shred 的 execve 而文件仍在（被恢复或替换）"
load_when: "目标出现 bash 历史为空、历史时间线断档、HISTFILE 被重定向或历史文件被编辑，需要判断是清理、重定向还是从未记录，以及取证方如何用 PAM 登录计数、TTY 审计、其它 shell 历史与文件元数据补洞时加载本文"
---

# CTF Forensics - shell history 清除与 HISTFILE 重定向

> **适用版本**：bash 5.0–5.2（RHEL 8/9、Debian 11/12、Ubuntu 20.04–24.04）、zsh 5.8–5.9、fish 3.x/4.x、Linux-PAM 1.5.x；`pam_tty_audit` 与 auditd 的 execve 规则按发行版默认配置差异较大。
> **最后更新**：2026-12-14
> **覆盖**：bash 历史文件的四层结构与写入时机、`HISTFILE` 重定向的四种形态、`#epoch` 时间戳行的缺口算法，以及「历史缺失」与「从未记录」的区分判据。
> **参考**：文末 7 条（Bash 手册、zsh 选项文档、pam_tty_audit(8)、ATT&CK T1070.003 等）。
> **边界**：本文只写交互式 shell 历史这一层的清除与重定向；`misc-log2timeline` 负责把 PAM/auditd/TTY 记录并入统一时间轴，`forensics-linux-memory` 负责从内存镜像里捞被删历史文件的页缓存与进程 `argv`/`environ` 残留。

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

历史文件的异常分两类：**形态异常**（文件没了、成空、成设备）与**内容异常**（条数、时间戳、命令分布）。先分桶再谈结论。

| 现场现象 | 判读 | 下一步 |
|---|---|---|
| `~/.bash_history` 大小为 0 | 退出时列表为空被重写（`history -c` 后正常退出） | `stat` 看 mtime 是否等于最后一次登出时间 |
| 文件不存在但目录里有 `.bash_history~`、`.bash_history.bak` | 备份/编辑器残留，说明被编辑过 | `ls -la ~`、`stat` 各副本的 ctime |
| 文件是符号链接或字符设备 | `ln -sf /dev/null ~/.bash_history` 类重定向 | `ls -l`、`readlink -f`、`stat -c %F` |
| 文件 mtime 陈旧且大小不变 | `unset HISTFILE` 或 `HISTFILE=` 后未写 | 与 `last` 的最后登出时刻对比 |
| 历史条数远少于 PAM 登录次数 | 被清理，或 shell 启动文件禁用了记录 | `grep -n 'HISTFILE\|HISTCONTROL\|set +o history' ~/.bashrc ~/.bash_profile` |
| 出现 `#0` 行 | 条目写入时时间戳为 0，常见于手工拼接或伪造 | 与相邻 `#<epoch>` 行的差值 |
| 相邻 `#<epoch>` 跳号数小时而中间无命令 | 中间命令被 `history -d` 或直接编辑删除 | 算差值，再与该时段 `journalctl` 的命令量对比 |
| 同主机其它 shell 历史齐全，只有 bash 空 | 定向清 bash，未清 zsh/fish | `~/.zsh_history`、`~/.local/share/fish/fish_history`、`~/.python_history` |
| `~/.viminfo` 里有 `~/.bash_history` 的编辑标记 | 用 vim 打开过该文件 | `grep -a 'bash_history' ~/.viminfo` |
| 进程 environ 出现 `HISTFILE=/dev/null` | 启动时用环境变量重定向 | `tr '\0' '\n' < /proc/<pid>/environ | grep HIST` |

## 核心知识点

### 四层结构：内存列表、历史文件、环境变量、旁路记录

bash 的历史不是「一个文件」，而是四份状态，清掉一层不等于清掉全部：

- **内存列表**：`history` 内建读写的双向链表，`history -c` 只清这一层，进程退出前仍可用 `history` 看到（如果没清）；
- **历史文件**：由 `HISTFILE` 指定，默认 `~/.bash_history`；`HISTFILESIZE` 控制文件保留行数，`HISTSIZE` 控制内存条数；
- **环境变量**：`HISTFILE`、`HISTCONTROL`、`HISTIGNORE`、`HISTTIMEFORMAT`、`HISTSIZE` 只在当前 shell 与其子进程生效，`export` 后才会进入 `/proc/<pid>/environ`；
- **旁路记录**：auditd 的 `execve`、PAM 的 `session opened/closed`、`pam_tty_audit` 的 `AUDIT_TTY`(1319)、journald 的 `_COMM=bash` 记录、wtmp 的登录会话；
- 关键推论：**`history -c` 是内建命令，不产生 `execve`**，auditd 的 execve 规则看不到它；而 `rm ~/.bash_history` 会留一条 `execve`，两者取证路径完全不同；
- 另一推论：`HISTFILE` 的重定向只影响「写哪个文件」，不影响「记不记」，所以「文件没长」与「没有命令」必须分开判断。

### 写入时机决定「清哪一层」

bash 默认（未开 `histappend`）在交互式 shell 退出时**整份重写** `HISTFILE`；开了 `shopt -s histappend` 才追加。写入时机决定了清除手法的痕迹：

| 操作 | 内存列表 | 文件 | 退出后文件形态 |
|---|---|---|---|
| `history -c` | 清空 | 未动 | 退出时被重写为 0 字节（histappend 关闭）或保持不变（开启） |
| `history -d N` | 删第 N 条 | 未动 | 退出时重写，少一条 |
| `history -w` | 不变 | 立即整份重写 | 立即生效 |
| `history -a` | 不变 | 立即追加 | 仅当 `histappend` 开启才有意义 |
| `unset HISTFILE` | 不变 | 不写 | 文件保持旧内容与旧 mtime |
| `HISTFILE=/dev/null` | 不变 | 写到设备 | 文件旧内容与旧 mtime 不变 |
| `set +o history` | 停止新增 | 未动 | 退出时仍可能重写已有条目 |

- 因此「文件 mtime 很新但内容为空」= `history -c` 后正常退出；「文件 mtime 很旧」= 根本没写，两种结论不能互换；
- `HISTFILESIZE` 很小或为 0 时，退出重写会把文件截成 0 行——这是**配置文件层面**的擦除，比手工清理更隐蔽；
- `PROMPT_COMMAND='history -a'` 这类常见配置会让每条命令即时落盘，`history -c` 之后文件仍留着已写下的内容，只能靠 `history -w` 覆盖。

### HISTFILE 重定向的四种形态与可检测面

- `export HISTFILE=/dev/null`：写入丢弃，`/proc/<pid>/environ` 里能看到 `HISTFILE=/dev/null`（仅当 export 且在 exec 前设置）；
- `ln -sf /dev/null ~/.bash_history`：路径本身还在，但 `stat -c %F` 变成 `character special file` 或 `symbolic link`，bash 写不进去也不报错；
- `HISTFILE=/tmp/.h`：证据搬走而非删除，`/tmp` 是 tmpfs 时重启即失，但目录项与 audit watch 仍在；
- `unset HISTFILE`：不写文件，`environ` 里也看不到（变量被移除），只能从「文件停止增长」反推；
- 检测补充：`~/.bashrc`/`~/.bash_profile`/`/etc/bash.bashrc` 的 mtime 与内容 diff（`dpkg --verify bash`、`rpm -Va bash` 只覆盖包内文件，用户 rc 不受保护）；
- 容器场景：`HISTFILE` 指到容器可写层，`docker commit` 前删除即消失，但镜像层 diff 与 runtime 审计仍在。

### 时间戳行：`#epoch` 的缺口、回退与 `#0`

- 设置 `HISTTIMEFORMAT` 后，bash 在写文件时于每条命令前插入一行 `#<epoch>`（秒级，无纳秒）；
- 未设置时文件里没有时间戳，只能靠 mtime 与 `journalctl` 估「最后一条命令的时刻」，粒度极粗；
- 缺口算法：把 `#` 行的 epoch 取出做差，差值远大于该时段的命令密度即可疑；配合 `journalctl -b` 看该时段是否有活动；
- `#0` 是时间戳为 0 的条目（bash 对未知时间的条目会写 0），手工拼接、`history -s` 注入、跨主机拷贝历史时最容易出现；
- 回退（epoch 递减）只可能来自伪造或时钟回拨，正常写入是单调的；
- 截断撕裂：`#` 行存在而下一行命令缺失，说明文件在写一半时被截断，`% ` 之类残行同理；
- 跨会话合并：多终端同时写同一 `HISTFILE` 且未开 `histappend` 时，后退出者覆盖前者，历史会整段丢失——这是**正常行为**，不能一律判为恶意。

### 旁路：PAM 计数、TTY 审计与其它 shell 历史

- `pam_unix` 每次登录写 `session opened for user X`，是「登录次数」的分母；历史条数与之相比只有 0 条，矛盾成立；
- `pam_tty_audit` 需在 `/etc/pam.d/*` 里显式 `enable=*`，默认关闭；开启后产生 `AUDIT_TTY`(1319) 记录，`data=` 字段是击键的十六进制，能还原输入但缺命令边界；
- auditd 的 `execve` 规则（`-a always,exit -F arch=b64 -S execve`）只能看到外部命令：`rm`、`shred`、`vim`、`sed` 可见，`history -c`、`unset` 不可见；
- 其它 shell 与工具各自的历史：zsh `~/.zsh_history`（`EXTENDED_HISTORY` 下为 `: <begin>:<elapsed>;<cmd>`）、fish `~/.local/share/fish/fish_history`（YAML，带 `when`）、`~/.python_history`（readline，无时间戳）、`~/.mysql_history`、`~/.psql_history`、`~/.lesshst`、`~/.viminfo`；
- `~/.viminfo` 的 `#` 寄存器与文件标记能证明「用 vim 打开过哪个文件」，`~/.ssh/known_hosts` 的 mtime 能证明连过哪些主机；
- 终端复用器只有在 `screen -L`、`tmux pipe-pane` 显式开启时才留日志，默认没有——「没日志」不等于「被清」。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
|---|---|---|
| bash 5.0–5.2 | 退出重写与 `HISTTIMEFORMAT` 行为稳定，`history` 内建参数未变 | 2026 主流发行版默认，判据可直接用 |
| bash 5.3（2025 发布） | 未改历史文件格式，边角行为（空行、`#` 行转义）有微调 | 新发行版逐步采用（以版本窗口为准） |
| zsh 5.8–5.9 | `EXTENDED_HISTORY` 需显式 `setopt`，默认不写时间 | 2026 默认仍无时间戳，缺口只能靠 mtime |
| fish 3.x → 4.x（2025） | 历史为 YAML，`fish --private` 不落盘 | 4.x 逐步普及，解析器要按 YAML 写（以版本窗口为准） |
| `pam_tty_audit` | 必须 PAM 显式 `enable=`，默认关闭 | 2026 仍非默认，不能假设有 TTY 记录 |
| auditd 规则 | 默认规则集不含 `execve`，需手工加 | 2026 多数发行版默认仍不含 |
| 只读根/容器 | `/root` 在可写层，删除随容器消失 | 运行时审计（runtime audit）接管，宿主侧无记录 |

## 攻击链与解题流程

### Step 1

**目的**：只读地判断「历史文件是否存在、是否为空、是否被重定向」，先定性再定量。

**命令**：

```bash
ls -la --time-style=full-iso ~ | grep -Ei 'history|\.viminfo|lesshst'
stat -c '%F %i %s %w %x %y %z %n' ~/.bash_history 2>/dev/null
readlink -f ~/.bash_history
wc -l ~/.bash_history 2>/dev/null
grep -nE 'HISTFILE|HISTCONTROL|HISTIGNORE|HISTTIMEFORMAT|set \+o history' \
  ~/.bashrc ~/.bash_profile /etc/bash.bashrc 2>/dev/null
```

**失败分支**：`~` 下没有 `.bash_history` 且 `stat` 报 `No such file`，先确认 shell 是否是 bash（`getent passwd $USER` 的登录 shell）；`/etc/bash.bashrc` 不存在属正常（Debian 系才有）；若 `readlink -f` 解析到 `/dev/null`，直接判重定向，不必再算条数。

### Step 2

**目的**：用 PAM 与 journald 的登录计数做分母，判断「历史缺失」还是「根本没登录」。

**命令**：

```bash
last -F | head -n 20
journalctl _COMM=sshd --since '-14 day' -o short-iso | grep -c 'Accepted'
journalctl -u 'systemd-logind' --since '-14 day' -o short-iso | grep -c 'New session'
grep -c 'session opened' /var/log/auth.log 2>/dev/null
```

**失败分支**：journald 未持久化（`/var/log/journal` 不存在）时只剩 `auth.log`，被清就无分母；容器里 `systemd-logind` 不存在，改用 runtime 的 `docker events`/`ctr events`；`last` 为空也可能是 wtmp 被清，需回到 wtmp 那条线交叉。

### Step 3

**目的**：在副本上复现三种清除手法，观察每种留下的形态差异。

**命令**：

```bash
mkdir -p /tmp/hist-lab && cd /tmp/hist-lab
cp -a ~/.bash_history bash_history.orig 2>/dev/null || : > bash_history.orig
# A. 内存清空后退出（模拟）：直接截断副本
: > a.hist
# B. 重定向到 /dev/null
HISTFILE=/dev/null bash -c 'echo visible; history -c'
# C. 软链到 /dev/null
ln -sf /dev/null c.hist
stat -c '%F %s %n' a.hist c.hist
# D. 用 HISTTIMEFORMAT 生成带时间戳的历史，观察 # 行
HISTFILE=$PWD/d.hist HISTTIMEFORMAT='%F %T ' bash -c 'echo one; echo two'
cat d.hist
```

**失败分支**：非交互式 `bash -c` 默认不写历史（`-i` 才写），要加 `-i` 或用 `HISTFILE` 显式指定并 `history -w`；`HISTTIMEFORMAT` 只影响之后写入的条目，已有条目仍是旧格式；软链在 `cp -a` 下会被保留，注意别把证据链搞乱。

### Step 4

**目的**：验证清理后的「自洽性」——mtime、条数、时间戳单调性三项是否互相矛盾。

**命令**：

```bash
python3 - <<'PY'
import os, re
p = os.path.expanduser('~/.bash_history')
st = os.stat(p)
print('size=%d mtime=%d ctime=%d' % (st.st_size, st.st_mtime, st.st_ctime))
lines = open(p, errors='replace').read().splitlines()
ts = [int(m.group(1)) for m in (re.match(r'^#(\d+)$', l) for l in lines) if m]
print('条目 %d，时间戳 %d 个' % (len(lines), len(ts)))
print('回退' if any(b < a for a, b in zip(ts, ts[1:])) else '单调')
print('间隔>1h 的点:', [(a, b, b - a) for a, b in zip(ts, ts[1:]) if b - a > 3600][:5])
PY
```

**失败分支**：没有 `#` 行说明 `HISTTIMEFORMAT` 未开，只能退回「mtime 与 `last` 最后登出时刻」的粗判；文件被并发写导致最后一行不完整，读时用 `errors='replace'` 兜住；`~` 不可读时用 `sudo -u <user>` 或从镜像挂载。

### Step 5

**目的**：取证方从旁路重建「被删掉的那几百条命令」，至少还原出操作轮廓。

**命令**：

```bash
grep -a 'bash_history' ~/.viminfo 2>/dev/null | head
ls -la ~/.zsh_history ~/.local/share/fish/fish_history ~/.python_history 2>/dev/null
ausearch -m EXECVE -ts recent 2>/dev/null | grep -E 'shred|rm .*history|sed -i' | tail -n 20
journalctl _COMM=bash --since '-2 day' -o short-iso | tail -n 20
grep -aE 'HISTFILE|history -c' /proc/*/environ 2>/dev/null | head
```

**失败分支**：auditd 没有 execve 规则时 `ausearch` 为空，改用 `pam_tty_audit`（若开）或内存镜像里的 bash 堆；`/proc/*/environ` 需要同 uid 或 root，且只能看到**仍存活**的进程；历史文件被 `shred -u` 后基本不可恢复，退到「行为轮廓」而非「命令原文」。

## 常见变体与绕过

1. **`history -c` 后正常退出**：文件被重写成 0 字节，mtime 等于登出时刻；判据是「mtime 很新 + 大小为 0 + 登录次数非零」。
2. **只删单条**：`history -d <offset>` 删掉敏感命令，其余照常；判据是 `#epoch` 跳号且跳号处命令数对不上。
3. **`unset HISTFILE`**：退出不写，文件保持旧内容与旧 mtime；判据是「最后一次登录期间文件毫无增长」。
4. **`HISTFILE=/dev/null`**：写入丢弃，`environ` 里留 `HISTFILE=/dev/null`（若 export）；判据是进程环境与 shell 启动文件。
5. **软链到 `/dev/null`**：`stat -c %F` 变成字符设备或符号链接，`ls -l` 一眼可见；`cp -a` 做镜像时会把软链一起带走，反而暴露。
6. **把 `HISTSIZE`/`HISTFILESIZE` 改成 0**：配置文件层面的静默擦除，历史永远只有 0–1 条；判据是 rc 文件 diff 与包校验。
7. **`set +o history`**：当前会话全程不记录，文件保持旧内容；判据是「有登录、有命令执行痕迹（如 `~/.ssh/known_hosts` 更新）但历史零增长」。
8. **用编辑器改文件**：`vim ~/.bash_history` 留下 `.bash_history.swp` 与 `~/.viminfo` 标记；`sed -i` 走临时文件 + rename，inode 变化且留 `execve`。
9. **跨主机搬运**：把别处的历史拷过来覆盖，`#0` 行与主机名、`known_hosts` 对不上；条数分布也会与该机业务不符。
10. **容器内操作**：历史只写容器可写层，`docker rm` 后消失；判据是 runtime 的 `exec` 事件与镜像层 diff。

## 工具与脚本模板

| 工具 | 用途 | 关键参数与字段 |
|---|---|---|
| `history` | 读写内存列表 | `-c`、`-d`、`-w`、`-a`、`-r`、`-s` |
| `fc` | zsh/bash 历史编辑 | `-p`（zsh 私有历史）、`-W`、`-R` |
| `shopt` | 查看 `histappend` 等 | `shopt histappend` |
| `set` | 开关历史记录 | `set +o history` |
| `stat` | 四时间戳与类型 | `%F %i %s %w %x %y %z` |
| `readlink` | 解析软链 | `-f`、`-n` |
| `grep` | rc 文件与 environ 检索 | `-n`、`-a`、`-E` |
| `journalctl` | 独立日志源 | `_COMM=sshd`、`--since`、`-o short-iso` |
| `ausearch` | execve/PATH 记录 | `-m EXECVE`、`-ts recent` |
| `last` | 登录会话分母 | `-F`、`-x` |
| `debugfs` | 已删历史文件 inode | `stat <ino>`、`lsdel` |
| `strings` | 内存镜像里捞命令 | `-n 6`、配合 `grep` |
| `pam_tty_audit` | 击键审计（需启用） | `/etc/pam.d/*` 的 `enable=` |

只读脚本：解析历史文件的 `#epoch` 行，报告条目数、时间回退、长间隔与 `#0` 异常。

```python
#!/usr/bin/env python3
# 只读：统计 shell 历史的时间戳行，标记回退、长间隔与 #0
import os
import re
import sys

TS = re.compile(r"^#(\d+)$")


def main(path):
    st = os.stat(path)                    # 只 stat，不写
    print(f"文件 {path}")
    print(f"  size={st.st_size} mtime={st.st_mtime:.0f} ctime={st.st_ctime:.0f}")
    with open(path, "r", errors="replace") as fh:
        lines = fh.read().splitlines()
    stamps = []
    zero_lines = []
    for i, line in enumerate(lines, 1):
        m = TS.match(line)
        if not m:
            continue
        val = int(m.group(1))
        if val == 0:
            zero_lines.append(i)
        else:
            stamps.append((i, val))
    print(f"  总行 {len(lines)}，时间戳行 {len(stamps)}，零值行 {len(zero_lines)}")
    if zero_lines:
        print(f"  #0 行: {zero_lines[:10]}")
    if not stamps:
        print("  无时间戳：HISTTIMEFORMAT 未开启，只能靠 mtime 粗判")
        return
    back = [(a, b) for a, b in zip(stamps, stamps[1:]) if b[1] < a[1]]
    print(f"  时间回退 {len(back)} 处")
    for (la, ta), (lb, tb) in back[:10]:
        print(f"    行 {la}->{lb}: {ta} -> {tb}")
    long_gap = [(a, b, b[1] - a[1]) for a, b in zip(stamps, stamps[1:]) if b[1] - a[1] > 3600]
    print(f"  间隔 >1h 的断点 {len(long_gap)} 处")
    for (la, ta), (lb, tb), d in long_gap[:10]:
        print(f"    行 {la}->{lb}: 间隔 {d}s（{ta} -> {tb}）")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/.bash_history"))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
|---|---|---|
| 把空文件直接判为清理 | 新用户/新容器本来就没有历史 | 与 `last`、PAM 登录次数对比，分母为 0 则无结论 |
| 用 mtime 判「最后一条命令」 | 退出重写会把 mtime 推到登出时刻 | 有 `#` 行时以最后一条 `#epoch` 为准 |
| 认为 `history -c` 会留 execve | auditd 里完全看不到 | 它是内建命令，只能从文件大小与 mtime 反推 |
| 忽略 `histappend` | 多终端同时用，历史整段丢失属正常 | 查 `shopt histappend` 与 `PROMPT_COMMAND` |
| 把 `#0` 当解析错误 | 实为时间戳未知的条目 | 看它是否出现在跨主机拷贝/`history -s` 注入之后 |
| 以为软链没痕迹 | `stat` 的 `%F` 变化很明显 | `ls -l`、`readlink -f`、`cp -a` 后复查 |
| 只查 `~/.bash_history` | 其它 shell 历史仍是富矿 | 全量 `find ~ -maxdepth 3 -name '*history*'` |
| 认为容器里删了就没了 | 镜像层 diff 与 runtime 审计仍有 | `docker history`、`ctr events`、宿主 audit |

## 进阶方向

- bash 5.x 的 `HISTTIMEFORMAT` 与 `history -s` 注入组合能否构造出「合法但虚假」的时间线（未验证）。
- `pam_tty_audit` 的 `AUDIT_TTY` 记录在命令边界上的还原精度（未验证，需实测 `data=` 的分段规律）。
- 只读根 + overlayfs 下历史文件的 ctime 语义是否仍可作为判据（未验证）。
- fish 4.x 的 YAML 历史与 `fish --private` 的组合行为（未验证，版本差异较大）。
- 从内存镜像恢复被 `shred` 覆盖的历史文件（未验证，取决于页缓存是否已回收）。

## 参考来源

- [Bash Reference Manual: Bash History Facilities](https://www.gnu.org/software/bash/manual/html_node/Bash-History-Facilities.html) （访问于 2026-12-14）
- [Bash Reference Manual: Bash History Builtins](https://www.gnu.org/software/bash/manual/html_node/Bash-History-Builtins.html) （访问于 2026-12-14）
- [Zsh Documentation: Options](https://zsh.sourceforge.io/Doc/Release/Options.html) （访问于 2026-12-14）
- [MITRE ATT&CK T1070.003: Clear Command History](https://attack.mitre.org/techniques/T1070/003/) （访问于 2026-12-14）
- [pam_tty_audit(8) - Linux man page](https://man7.org/linux/man-pages/man8/pam_tty_audit.8.html) （访问于 2026-12-14）
- [fish: history command](https://fishshell.com/docs/current/cmds/history.html) （访问于 2026-12-14）
- [Bash Reference Manual: Readline Init File](https://www.gnu.org/software/bash/manual/html_node/Readline-Init-File.html) （访问于 2026-12-14）
