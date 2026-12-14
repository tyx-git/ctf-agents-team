---
title: "CTF Misc - Shell 历史与命令审计取证"
categories: ["misc"]
topics:
  - "bash 历史文件格式与写入时机"
  - "zsh extended history 与 metafied 编码"
  - "fish 及各类 REPL 的历史落点"
  - "HIST* 控制变量与多行命令语义"
  - "反取证手法、删除恢复与跨源对时"
signals:
  - "~/.bash_history 中出现以 # 开头的 10 位 epoch 数字行，后随命令文本"
  - "~/.zsh_history 行首为 \": 1666000000:0;\" 形式的 extended 前缀"
  - "~/.local/share/fish/fish_history 中出现 \"- cmd:\" 与 \"  when:\" 键值"
  - "/etc/profile 或 ~/.bashrc 中出现 HISTFILE=/dev/null、unset HISTFILE、set +o history"
  - "ls -l ~/.bash_history 显示为指向 /dev/null 的符号链接，或大小为 0 而 ctime 很新"
  - "stat ~/.bash_history 的 mtime 与文件内最后一个 epoch 时间戳相差数天"
  - "历史文件中出现 history -c、history -w、shred、: > ~/.bash_history 等自清命令"
  - "同目录存在 ~/.python_history、~/.mysql_history、~/.psql_history、~/.lesshst"
load_when: "题目给出手工环境/磁盘镜像/家目录备份，需要从 shell 历史还原操作序列、判断是否被清理，或要与 auth.log、auditd 对时"
---

# CTF Misc - Shell 历史与命令审计取证

> **适用版本**：bash 3.0–5.2（macOS 15 自带仍为 3.2.57；`HISTTIMEFORMAT` 自 bash 3.0 起提供）、zsh 5.0–5.9（`EXTENDED_HISTORY` 前缀格式自 3.1 起稳定）、fish 3.x–4.x；dash 与 busybox ash 默认不落盘；readline 系 REPL（python 3.4+、mysql、psql、less）各自维护 `.*_history`。
> **最后更新**：2026-12-13
> **覆盖**：bash/zsh/fish 历史格式、HIST* 变量与写入时机、时间戳与多行命令解析、反取证识别、删除文件恢复、与系统日志的跨源对时
> **参考**：GNU Bash Manual 的 Bash History Facilities 与 Shell Variables、zsh Options/Parameters、fish 文档、MITRE ATT&CK T1070.003、readline History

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

- 看到 `~/.bash_history` 里混有 `#1666000000` 这样的行，说明写入时 `HISTTIMEFORMAT` 非空，时间戳是**命令开始时刻**的 epoch 秒（UTC），可直接排序。
- 看到 `~/.zsh_history` 行首是 `: 1666000000:0;` 形式，说明开启了 `EXTENDED_HISTORY`，冒号内分别是开始时间与执行时长（秒，0 常见于瞬时命令）。
- 看到 `~/.local/share/fish/fish_history` 里是 `- cmd: ...` 与 `  when: ...` 的 YAML 列表，说明是 fish 3.x+ 的默认历史（老版本在 `~/.fish_history`）。
- `echo $HISTFILE` 或 `.bashrc` 里出现 `HISTFILE=/dev/null`、`unset HISTFILE`、`set +o history`、`HISTSIZE=0`，说明该账户设计上不落历史，别再在磁盘上找命令。
- `ls -l ~/.bash_history` 显示为指向 `/dev/null` 的符号链接，是典型反取证：写入成功但永远读回空。
- 文件大小为 0、inode 未变、`ctime` 很新，多半是 `history -c` 后退出触发「用空列表覆盖文件」，而不是 `rm`。
- `stat` 的 mtime 远早于最后一条 `#` 时间戳，说明文件被 `touch`/`cp -p` 改过时间，内容与元数据矛盾。
- 历史里出现 `history -c`、`history -w`、`shred -u`、`: > ~/.bash_history` 本身，说明清理动作发生在该条之后；若清理后再无记录，这条就是「最后动作」的边界。
- 同一命令在文件末尾重复出现两次，通常是多会话：一个 shell `history -a` 追加过，另一个 shell 退出时整表覆盖/再追加。
- 中文/非 ASCII 在 zsh 历史里显示为 `M-oM-^C...`（字节 `0x83`），这是 zsh 的 metafied 编码，不是文件损坏。
- 历史条目数远超 `HISTSIZE`，说明启用了 `histappend` 或 `PROMPT_COMMAND='history -a'`，文件是长期累积的，不能按单会话理解。

**看到 X → 下一步做什么**

- 有时间戳 → 直接建时间线（Step 2），再与 `last`/auth.log 对齐；不要先读文本。
- 无时间戳 → 用 mtime 作上界、用 `last` 的登录区间作锚点，给出「会话级」而非「命令级」时间。
- `HISTFILE` 被指向 `/dev/null` 或 `unset` → 放弃文件，转 auditd 的 `execve`、journal 的 sudo 条目、进程内存。
- 文件被清空 → 查 inode 与 ctime，再走 `debugfs`/镜像 carving（Step 5），同时找编辑器与终端旁路。
- zsh 文件有 `0x83` → 先 demetafy 再解码，否则正则与 grep 全部失效。
- 多用户镜像 → 按家目录分组，注意 `/root/.bash_history` 与 `sudo -i` 产生的 root 历史。
- 与 sudo 日志冲突 → 以 sudo 的 `COMMAND=` 为准（它记录完整 argv），history 只作旁证。

**补测清单（按序执行，命中即止）**

1. 列出 `/root`、`/home/*`、`/var/root`（macOS）下的所有 `.*history*` 与符号链接属性。
2. `file` + `stat` 看编码、inode、mtime/ctime，判断是否被清空或替换。
3. 提取 `#`/`: t:d;`/`when:` 时间戳，统计条数与时间跨度。
4. 与 `last -Fai`、auth.log 的 `session opened`、sudo 的 `COMMAND=` 对齐。
5. 对空/短的 history 做 `debugfs`、`grep -abo` carving。
6. 找旁路证据：`~/.viminfo`、`~/.lesshst`、`~/.python_history`、`~/.*_history`、`script` 的 typescript 文件。

## 核心知识点

### bash：文件格式、写入时机与覆盖语义

- 默认 `HISTFILE=~/.bash_history`；`HISTSIZE` 控制**内存**条数（默认 500），`HISTFILESIZE` 控制**文件**行数（默认 500）。
- 写入时机是交互式 shell **正常退出**时；`SIGKILL`、终端崩溃、容器被 kill 都不会写，这是「历史突然变短」的常见原因。
- 默认行为是**覆盖**整个文件；`shopt -s histappend` 才追加。多会话并发时，未开 histappend 的后退出者会覆盖先退出者的记录。
- `PROMPT_COMMAND='history -a'` 让每条命令执行后立即追加，等价于近实时落盘；此时崩溃也能保住已执行命令。
- `history -w` 立即全量写文件，`history -a` 只追加新条目，`history -r` 重读文件，`history -n` 只读入文件中的新行，`history -c` 清空内存列表。
- 只有 `HISTTIMEFORMAT` 非空时，bash 才把 `#<epoch>` 行写入历史文件；默认文件里只有命令文本，没有时间。
- `HISTCONTROL=ignorespace`（空格开头不记）、`ignoredups`（连续重复不记）、`erasedups`（删掉更早的重复）、`ignoreboth` 是前两者组合。
- `HISTIGNORE='ls:cd:&: *'` 用冒号分隔 glob 过滤，`&` 代表上一条命令；被过滤的命令既不进内存也不进文件。
- `cmdhist` 默认开启：多行命令合并成一条，换行被替换为 `;`（必要时）；`lithist` 改为保留裸换行，此时「一个物理行 ≠ 一条命令」。
- 非交互 shell（脚本、`ssh host cmd`、`bash -c`）默认不写历史，`set -o history` 才会记录；`SHELLOPTS` 可确认。
- 文件权限默认受 umask 影响，常见 `600`；属主不是该用户、或组可写，说明被替换/复制过。

```bash
# 依赖：gawk（strftime）。把带时间戳的 bash 历史还原成时间线
gawk '/^#[0-9]{10}$/ { t = substr($0, 2); next }
      { printf "%s\t%s\n", (t ? strftime("%F %T", t) : "NO_TS"), $0 }' \
      ~/.bash_history | sort -k1,1
```

### zsh：extended 前缀、metafied 编码与 fc

- 默认 `HISTFILE=~/.zsh_history`；`HISTSIZE`（内存）与 `SAVEHIST`（文件）默认各 500。
- `setopt EXTENDED_HISTORY` 后每条形如 `: <epoch>:<duration>;<command>`；`<duration>` 是命令执行秒数，长任务会给出 `: 1666000000:3600;` 这样的值。
- 未开 extended 时只有命令文本；多行命令用行尾 `\` 续行保存，解析时要按「反斜杠 + 换行」拼接。
- `INC_APPEND_HISTORY` 每条立即追加；`APPEND_HISTORY` 退出时追加；`SHARE_HISTORY` 还会在每次提示符前读入其它会话的新条目。
- `HIST_IGNORE_SPACE`（空格开头不记）、`HIST_IGNORE_DUPS`、`HIST_SAVE_NO_DUPS`、`HIST_REDUCE_BLANKS` 决定哪些命令落盘。
- `HIST_FCNTL_LOCK` 用 fcntl 锁避免并发写交错；未开时两个终端同时写会产生相互覆盖的「半条命令」。
- zsh 内部用 metafy 表示字符串：字节 ≥`0x80` 写成 `0x83` + (byte ^ `0x20`)，历史文件按 metafied 形式落盘，所以中文在 `cat` 下是乱码。
- demetafy：遇 `0x83` 取下一字节异或 `0x20` 还原；`0x83` 本身不代表字符，别当 UTF-8 解。
- `fc -l 1` 列全部历史，`fc -l -t '%F %T' -10` 显示最近 10 条的时间；`fc -W file`/`fc -R file` 写/读指定文件。
- `fc -p [file]` 把当前历史压栈并切到新的历史文件，攻击者可用它在「干净历史」下操作，事后 `fc -P` 弹回——这是 zsh 特有的反取证原语。
- `HIST_NO_STORE` 让 `history` 命令本身不入历史；`HISTCMD`/`%h` 给当前条目号，可用来定位某条命令在文件中的位置。

### fish 与各类 REPL 的历史落点

- fish 3.x+ 默认 `~/.local/share/fish/fish_history`（遵循 `XDG_DATA_HOME`），YAML 列表：`- cmd: <命令>` 加 `  when: <epoch>`，多行命令把换行转义成 `\n` 写在同一行。
- fish 还有 `- path:` 记录目录跳转历史，`- y:` 记录 yank/粘贴内容（部分版本），是额外的行为证据。
- `fish --private` 不写历史；`fish_history` 变量可改名；`HISTORY` 环境变量在老版本控制是否记录。
- Python 3.4+ 的交互式解释器通过 readline 写 `~/.python_history`，退出时追加，**没有时间戳**，只能靠 mtime。
- IPython 用 SQLite：`~/.ipython/profile_default/history.sqlite`，`history` 表含 `session`、`line`、`source`、`source_raw`，可精确排序与去重。
- MySQL 客户端写 `~/.mysql_history`（明文，换行以 `\n` 转义）；PostgreSQL 写 `~/.psql_history`（readline 格式）；两者都无时间戳。
- `~/.lesshst` 记录 less 的搜索串与打开过的文件；`~/.viminfo` 的 `'0`–`'9` 文件标记、`:` 命令行历史、`/` 搜索历史，能反推「编辑过哪些文件」。
- `~/.local/share/recently-used.xbel`（GTK 最近文件）给出 GUI 层的文件访问顺序，可与 shell 历史互补。
- `~/.ssh/known_hosts`、`~/.wget-hsts`、`~/.gitconfig` 的 `[credential]`、`~/.docker/config.json` 常被当成「次要证据」，但它们能补出目标主机与外联路径。

### HIST* 控制变量与多行命令语义

| 变量/选项 | 作用 | 取证含义 |
| --- | --- | --- |
| `HISTFILE` | 历史文件路径 | 指向 `/dev/null` 或未设置 = 设计上不留痕 |
| `HISTSIZE` | 内存保留条数 | 为 0 时 `history` 空，但文件可能有旧内容 |
| `HISTFILESIZE` | 文件保留行数 | 超限时旧条目被截掉，首个时间戳会「跳变」 |
| `HISTCONTROL` | `ignorespace`/`ignoredups`/`erasedups` | 空格开头的敏感命令天然缺失 |
| `HISTIGNORE` | glob 过滤表 | 可定向屏蔽 `curl`、`ssh` 一类命令 |
| `HISTTIMEFORMAT` | 时间戳显示格式 | 非空才写 `#<epoch>`，缺它就是「无时间历史」 |
| `histappend` | 退出时追加而非覆盖 | 未开时多会话互相覆盖，条目数偏少 |
| `cmdhist`/`lithist` | 多行命令合并方式 | 决定「物理行」与「命令条数」是否一一对应 |

- 空格开头的命令在 `ignorespace` 下不会进内存，`history` 补不回来，只有在 auditd/sudo 里才可能留下。
- `cmdhist` 把多行合成一行后，行内的 `;` 可能是 bash 补的而不是用户写的；按 `;` 去还原用户意图会出错。
- 带 `#` 注释的多行命令合并后，注释可能吞掉后续片段；遇到「明显缺了半条」先怀疑 `cmdhist`。
- `HISTFILESIZE` 截断发生在写文件时，被截掉的是最旧条目；文件第一个 `#` 时间戳就是「可见窗口」的起点。
- 同一会话内时间戳单调不减；出现回退或同秒重复，说明文件被拼接、被手工编辑或时钟回拨。
- 文件里命令条数远小于 `#` 行数，说明有命令被 `history -d` 删过（它会同时改内存并影响后续 `-w` 的结果）。

### 时间戳、精度与跨源对时

- bash 的 `#<epoch>` 是命令开始时间、秒级；zsh 的 `: t:d;` 的 `t` 也是开始时间、`d` 是时长；fish 的 `when` 同样是开始时间。
- 三者都是 UTC 绝对时间，用 `datetime.fromtimestamp(t, timezone.utc)` 或 `date -u -d @1666000000`，不要套本地时区再比较。
- 秒级精度意味着同一秒内的多条命令无法排序；需要更细粒度时只能靠文件顺序与命令间因果关系。
- `HISTTIMEFORMAT` 只影响 `history` 的显示格式，不改变文件里的 epoch，也不影响解析。
- 与 `last`/`wtmp` 的登录时间比较：登录后立即出现的命令应在登录时间之后；早于登录时间说明是旧文件或被 `cp -p`。
- 与 `auth.log` 的 `sudo: ... COMMAND=/bin/bash` 对齐：sudo 记录完整 argv，history 记录的是用户输入，两者不一致说明命令被包装（别名/函数/`bash -c`）。
- 与 `auditd` 的 `execve` 对齐：audit 记录真实可执行文件与参数，是「history 漏记率」的标尺。
- 文件系统时间：`mtime` 是最后一次写入，`ctime` 是 inode 变更时间且难以直接伪造，`atime` 常被 `relatime` 破坏，不可作为证据。
- 容器/跨机拷贝：`docker cp`、`tar` 解包会改 mtime 与属主，只有内容里的 epoch 可信。

```python
# 把 bash 的 # 时间戳与 zsh 的 extended 前缀统一成 (epoch, command) 序列
import re
BASH = re.compile(r'^#(\d{10})$')
ZSH = re.compile(r'^: (\d+):(\d+);(.*)$')

def unified(path, lines):
    ts = None
    for raw in lines:
        line = raw.rstrip('\n')
        m = ZSH.match(line) if path.endswith('zsh_history') else None
        if m:
            yield int(m.group(1)), m.group(3)
            continue
        m = BASH.match(line)
        if m:
            ts = int(m.group(1))
            continue
        if line.strip():
            yield ts, line
```

### 反取证手法与恢复路径

- 常见手法：`history -c`、`history -c; history -w`、`: > ~/.bash_history`、`rm` 后 `shred -u`、`ln -sf /dev/null ~/.bash_history`、`HISTFILE=/dev/null`、`unset HISTFILE`、`set +o history`、`HISTSIZE=0`、`HISTCONTROL=ignorespace` 配合前导空格。
- 只清内存：`history -c` 清空列表后正常退出，bash 会用空列表重写文件 → 大小 0、inode 不变、ctime 变新；若此前 `history -a` 过，已落盘的内容仍在。
- 覆盖写（`: > file`）只改文件前若干字节，旧内容可能残留在文件系统 slack 或未分配块中。
- ext4 上 `debugfs -R lsdel` 对 `extents` + `delalloc` 的文件基本无效；优先用 `grep -abo` 对整盘 carving，其次看备份与快照。
- 删除后恢复的成功率取决于文件系统：ext3 系 > ext4 > xfs/btrfs（CoW 反而可能保住旧块）。
- 内存：活体 shell 可用 `gdb -p <pid> -batch -ex 'call (int)write_history("/tmp/h")'` 让 bash 自己导历史；无符号时退化为 `gcore` 后在堆里 `strings`。
- 旁路：`~/.viminfo` 的命令行历史、`~/.lesshst` 的搜索串、`script`/`tee` 留下的 `typescript`、shell 的 `xtrace` 日志（`bash -x` 重定向）。
- 时间伪造：`touch -d`、`cp -p` 可改 mtime；`ctime` 只能通过改 inode 时间（root + debugfs）或重新创建文件来「制造」，与 mtime 不一致就是线索。
- 检测组合：文件 0 字节但 ctime 新、mtime 早于最后 `#` 时间、`#` 时间戳跳变、命令数与 `HISTSIZE` 矛盾、历史里残留清理命令。

### 时效性：当前版本窗口与失效分层

- **分层口径**：L1 格式/规范层（bash 的 `#<epoch>` 行约定、zsh 的 `: <epoch>:<duration>;` 前缀、fish 的 YAML `when:`）｜L2 实现层（bash 5.x、zsh 5.9、fish 4.x 的写入时机与覆盖语义）｜L3 工具/环境层（gawk 的 strftime、debugfs、auditd 与 journald、Plaso）｜L4 题型层（给家目录备份还原时间线 vs 给镜像判"到底有没有被清理"）；格式层二十年没动，真正会变的是 shell 大版本与文件系统特性。
- **L1｜bash 的 `#<epoch>` 时间戳行**：仍然成立。只有 `HISTTIMEFORMAT` 非空时 bash 才写 `#` 行、记的是命令开始时刻的 UTC 秒，这个约定从 bash 3.0 一路到 5.3（2025-07 发布）未变；没有 `#` 行就是"无绝对时间"，只能退到 mtime 与登录区间做区间估计。
- **L1｜zsh 的 extended 前缀与 metafy 编码**：仍然成立。`: <epoch>:<duration>;<command>` 的落盘格式自 3.1 稳定，中文参数写成 `0x83` 加（byte 异或 0x20）的 metafied 形态也没改；解析脚本必须同时包含 `^: (\d+):(\d+);` 与 demetafy 两步，否则 grep 中文恒空。
- **L2｜bash 的覆盖语义与 `histappend`**：条件可用。"退出时整表覆盖、开 `histappend` 才追加"的默认值在 5.2/5.3 里没变，但发行版与 macOS 自带的 bash 3.2.57 默认配置差异很大；判据是文件条目数明显少于会话内命令量且首个时间戳晚于登录时间，别凭"文件看起来很短"就下结论。
- **L2｜bash 5.3（2025-07）对解析的影响**：窗口收窄。5.3 引入了 `${|CMDS;}` 等新语法，但不改变历史的落盘格式；风险在于老 writeup 用 4.4/5.0 的行为描述 `cmdhist` 与 `lithist` 怎么合并多行，不同版本把换行替换成 `;` 的细节有差异，脚本要先 `bash --version` 再定切分策略。
- **L3｜`gawk` 的 strftime 依赖**：仍然成立。把 `#` 时间戳转成可读时间的标准写法依赖 gawk 而非 mawk（Debian 系默认的 `awk` 可能就是 mawk），mawk 下没有 `strftime`，脚本会退回输出原文而不报错；现场先 `awk --version | head -1`，不行就换 Python 的 `datetime.fromtimestamp(t, timezone.utc)`。
- **L3｜ext4 上的 `debugfs lsdel`**：已失效（作为默认路径）。extents 加 delayed allocation 的 ext4 上 `lsdel` 基本给空结果，这条从 ext3 时代传下来的步骤只是"尝试"；主路径应是 `grep -abo` 对整盘 carving、`ils -e` 按 inode 枚举，以及备份与快照，报告里要写清"lsdel 空不等于没删过"。
- **L3｜auditd 与 sudo 日志对账**：条件可用。精简镜像与容器常常没有 `/var/log/auth.log`（已改 journald），`ausearch -m execve` 也要求 auditd 在采集时就开着；两者都缺时只能靠 `~/.viminfo`、`~/.lesshst`、`script` 留下的 typescript 做旁路证据，结论可信度要相应下调。
- **L4｜题型从"读命令"迁到"判清理"**：仍然成立。2023 年后多数题不再问"用户执行了什么"，而是问"哪一步清理了历史、清理发生在几点"，答案落在 0 字节加 ctime 变新、或多会话覆盖导致的首个时间戳跳变上；纯"读历史抄命令"的题基本绝迹。
- **验证**：`stat -c '%i %s %y %z' ~/.bash_history` 与 `grep -ac '^#[0-9]\{10\}$' ~/.bash_history` 各跑一次，时间戳条数与命令条数能一一对应、且末条 `#` 时间早于 mtime，才算时间线自洽；再 `python3 -c "d=open('/root/.zsh_history','rb').read(); print(0x83 in d)"` 判断是否需要 demetafy。

## 攻击链与解题流程

### Step 1 清点家目录与历史资产

**目的**：把所有用户、所有 shell、所有旁路历史文件列全，先判断「有没有东西可读」。

**命令**：

```bash
for h in /root /home/* /var/root; do
  [ -d "$h" ] || continue
  find "$h" -maxdepth 2 \( -name '.*history*' -o -name '.lesshst' -o -name '.viminfo' \) \
    -printf '%M %u %s %TY-%Tm-%Td %TH:%TM %p -> %l\n' 2>/dev/null
done
```

**失败分支**：全部为空或不存在 → 转 auditd/sudo/journal 的进程级证据；只有符号链接 → `readlink -f` 看指向，按「写入即丢弃」处理。

### Step 2 解析时间戳并排序

**目的**：把文本历史变成可排序事件，确定可见时间窗口。

**命令**：

```bash
gawk '/^#[0-9]{10}$/ { t = substr($0, 2); next }
      { printf "%s\t%s\n", (t ? strftime("%F %T", t) : "NO_TS"), $0 }' \
      /root/.bash_history | sort -k1,1 > /tmp/bash.tsv
head -3 /tmp/bash.tsv; tail -3 /tmp/bash.tsv; wc -l /tmp/bash.tsv
```

**失败分支**：全是 `NO_TS` → 改用 mtime 与登录区间做区间估计；时间戳乱序 → 先按文件原始顺序保留序号，再按时间排序做双视图。

### Step 3 处理 zsh/fish 的特殊编码与格式

**目的**：把非 bash 格式统一，避免因编码问题漏掉命令。

**命令**：

```bash
python3 hist.py /home/*/.zsh_history /home/*/.local/share/fish/fish_history > /tmp/other.tsv
file /home/*/.zsh_history        # 若显示 non-ISO extended-ASCII，基本可确认 0x83 metafy
```

**失败分支**：demetafy 后仍无法解码 → 按 latin-1 读出再逐字节转储，人工判断；fish 文件被截断在 `- cmd:` 中间 → 按行扫描补全或标记为不完整。

### Step 4 与系统日志对时、定位缺口

**目的**：确认历史是否被清理，量化缺失区间。

**命令**：

```bash
last -Fai | head -20
grep -aE 'session opened|sudo:.*COMMAND=' /var/log/auth.log | tail -30
ausearch -m execve -ts recent 2>/dev/null | head -20
```

**失败分支**：无 auth.log/audit（容器镜像）→ 用 `journalctl -u sshd`/`_COMM=sudo`；`last` 为空（wtmp 被删）→ 以文件 mtime 与相邻证据推断登录窗口。

### Step 5 恢复被清理的历史并验证

**目的**：在空/短文件之外找到残留，并给出可信度结论。

**命令**：

```bash
debugfs -R 'stat <'"$(stat -c %i /root/.bash_history)"'>' /dev/sdX 2>/dev/null
grep -abo 'history -c' /dev/sdX | head
grep -abo 'curl .*http' /dev/sdX | head
```

**失败分支**：镜像为 E01/压缩格式 → 先 `ewfmount`/`qemu-img convert` 展开；`grep` 命中太多噪声 → 用已知前缀（`sudo `、`python3 -c`、`wget `）缩小模式并记录偏移。

## 常见变体与绕过

- **覆盖式写入**：未开 `histappend` 的第二个会话退出时整表覆盖；判据是文件条目数明显少于会话内实际命令量，且首个时间戳晚于登录时间。
- **空格前缀规避**：`HISTCONTROL=ignorespace` 下敏感命令前加空格；判据是历史里同类命令的参数缺失，而 sudo/audit 里有完整记录。
- **软链 /dev/null**：写入成功但读回永远为空；判据是 `ls -l` 显示符号链接，`stat` 的 size 恒为 0。
- **临时切换 HISTFILE**：`HISTFILE=/tmp/x history -w` 或 zsh `fc -p`；判据是家目录文件干净但 `/tmp` 出现 `*history*`。
- **只清内存**：`history -c` 后不退出；判据是文件仍有旧内容且 mtime 未更新，而 `history` 输出为空。
- **清完再写**：`history -c && history -w`；判据是文件 0 字节、inode 不变、ctime 新。
- **时间伪造**：`touch -d '2020-01-01' ~/.bash_history`；判据是 mtime 早于文件内最后一个 `#` 时间戳，且与 ctime 差异巨大。
- **多行命令合并**：`cmdhist` 把 for/while 压成一行；判据是单行里出现多个 `;` 且缺少换行，按行计数会低估命令数。
- **zsh metafy**：中文/二进制参数写成 `0x83` 转义；判据是 `grep` 中文搜不到而文件确有内容。
- **损坏截断**：写入中掉电导致最后一条无换行；判据是 `tail -c 100` 看不到结束换行，最后一条命令可能是残缺的。

## 工具与脚本模板

- `history`、`history -r FILE`、`history -w`、`history -a`、`history -c`：在目标环境的 shell 里读取/回写，注意会改内存状态。
- `fc -l 1`、`fc -l -t '%F %T' -20`、`fc -W FILE`、`fc -R FILE`：zsh 侧读取与导出。
- `gawk '{... strftime(...)}'`：把 `#` 时间戳转成可读时间，需要 gawk 而非 mawk。
- `strings -a -n 4 ~/.bash_history`：快速看可打印片段，中文会被截断。
- `grep -a '^#[0-9]\{10\}$' FILE`：统计时间戳条数，与命令数对比。
- `stat -c '%i %s %y %z %w' FILE`：inode/大小/mtime/ctime/birth，判断是否被替换。
- `ls -li --time-style=full-iso`：看链接与真实 inode。
- `debugfs -R 'lsdel' /dev/sdX`：ext3 有效、ext4 常空，作为尝试而非结论。
- `extundelete --restore-file .bash_history /dev/sdX`：ext3/ext4 目录项级恢复。
- `bulk_extractor -o out /dev/sdX`：整盘特征提取，可配 `-e` 自定义正则。
- `testdisk`/`photorec`：分区与文件级 carving。
- `ausearch -m execve -ts recent` + `aureport -x`：真实执行记录，作为 history 的对账基准。
- `last -Fai`、`lastlog`：登录时间线。
- `gdb -p PID -batch -ex 'call (int)write_history("/tmp/h")'`：从活体 bash 导出内存历史。
- `sqlite3 ~/.ipython/profile_default/history.sqlite 'select session,line,source from history'`：IPython 历史。
- `log2timeline.py` + `psort.py`：把 history 与系统日志合并成总时间线。

```python
#!/usr/bin/env python3
# 依赖：仅标准库。用法：python3 hist.py /root/.bash_history /home/u/.zsh_history
import sys, re, datetime

BASH = re.compile(r'^#(\d{10})$')
ZSH = re.compile(r'^: (\d+):(\d+);(.*)$')

def demetafy(b):
    out, i = bytearray(), 0
    while i < len(b):
        if b[i] == 0x83 and i + 1 < len(b):      # zsh Meta 转义
            out.append(b[i + 1] ^ 0x20); i += 2
        else:
            out.append(b[i]); i += 1
    return bytes(out)

def parse_zsh(path):
    text = demetafy(open(path, 'rb').read()).decode('utf-8', 'replace')
    for line in text.split('\n'):
        m = ZSH.match(line)
        if m:
            yield int(m.group(1)), int(m.group(2)), m.group(3)
        elif line.strip():
            yield None, None, line

def parse_bash(path):
    ts = None
    for raw in open(path, 'rb').read().split(b'\n'):
        line = raw.decode('utf-8', 'replace')
        m = BASH.match(line)
        if m:
            ts = int(m.group(1)); continue
        if line.strip():
            yield ts, None, line

for path in sys.argv[1:]:
    fn = parse_zsh if path.endswith('zsh_history') else parse_bash
    for ts, dur, cmd in fn(path):
        when = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).isoformat() if ts else ''
        print('\t'.join([path, when, '' if dur is None else str(dur), cmd]))
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| 文件末尾命令重复出现 | 多会话 `history -a` 后又整体写入 | 按时间戳去重，不要按文本去重（重复执行是真实行为） |
| 全部条目没有时间 | `HISTTIMEFORMAT` 未设置 | 改给出区间估计，并明确标注「无绝对时间」 |
| zsh 历史中文乱码 | metafied 的 `0x83` 转义 | demetafy 后再按 UTF-8 解码 |
| `history` 输出为空但文件非空 | 新 shell 未 `history -r` | 直接读文件，不要用内置命令判断 |
| 文件 0 字节但 inode 未变 | `history -c` 后退出重写 | 查 ctime、走 carving 与备份 |
| 时间戳倒序 | 多会话追加交错，或时钟回拨 | 保留原始行序 + 时间序双视图对比 |
| `history -c` 出现在历史里 | 清理发生在该条之后 | 把它当作「最后动作边界」，而非全清证据 |
| 按行号还原命令 | `cmdhist` 合并了多行命令 | 以时间戳/提示符切分，单行内的 `;` 不可信 |
| ext4 上 `lsdel` 为空 | extents 与 delayed allocation | 改用 `grep -abo` 与备份快照 |

- 验证：`#`/`when` 时间戳条数与命令条数能一一对应，才算「时间线完整」。
- 验证：demetafy 后整份文件可被 UTF-8 解码，才算「编码处理正确」。
- 验证：首条时间晚于 `last` 的登录时间、末条早于登出时间，才算「属于该会话」。
- 验证：与 sudo 的 `COMMAND=` 或 auditd 的 `execve` 对账后，缺口能逐条解释，才算「没有漏记」。
- 验证：carving 出的片段能在镜像原始偏移 `grep -abo` 复现，才算「可引用的证据」。

## 进阶方向

- 量化漏记率：在同一台实验机上同时开 auditd 与 bash，统计 1000 条命令中 history 实际落盘的比例，区分「设计丢失」与「人为清理」。
- bash 版本对照：分别用 bash 3.2、4.4、5.2 测试 `HISTTIMEFORMAT`、`histappend`、多行命令的落盘差异，形成可复现的对照表。
- zsh metafy 全字节表：对 0x00–0xFF 每个字节写入历史再读回，确认哪些字节被转义、是否有歧义。
- 并发实验：两个终端同时写同一个 `HISTFILE`，比较开/关 `HIST_FCNTL_LOCK` 时文件交错的具体形态。
- 文件系统恢复率：在 ext4/xfs/btrfs 上各删除一份 4 KB 历史文件，测量可恢复比例与最佳工具。
- 内存取历史：在不同编译选项的 bash 上验证 `write_history` 符号可用性，给出 fallback 流程。
- 旁路关联：把 `~/.viminfo` 的文件标记、`~/.lesshst` 的搜索串、`script` 的 typescript 与 shell 历史对齐，重建「读—改—传」链条。
- 反取证检测规则：把「0 字节 + ctime 新 + 历史里出现清理命令」写成 Sigma 规则，用样本回放验证误报率。

## 参考来源

1. GNU Bash Manual — Bash History Facilities — https://www.gnu.org/software/bash/manual/html_node/Bash-History-Facilities.html （访问于 2026-12-13）
2. GNU Bash Manual — Shell Variables（HISTFILE/HISTSIZE/HISTCONTROL/HISTIGNORE/HISTTIMEFORMAT） — https://www.gnu.org/software/bash/manual/html_node/Bash-Variables.html （访问于 2026-12-13）
3. zsh 官方文档 — Options（EXTENDED_HISTORY、INC_APPEND_HISTORY、HIST_FCNTL_LOCK 等） — https://zsh.sourceforge.io/Doc/Release/Options.html （访问于 2026-12-13）
4. zsh 官方文档 — Parameters（HISTFILE/HISTSIZE/SAVEHIST） — https://zsh.sourceforge.io/Doc/Release/Parameters.html （访问于 2026-12-13）
5. fish 官方文档 — Interactive use（历史文件位置与写入行为） — https://fishshell.com/docs/current/interactive.html （访问于 2026-12-13）
6. MITRE ATT&CK T1070.003 — Clear Command History — https://attack.mitre.org/techniques/T1070/003/ （访问于 2026-12-13）
7. GNU Readline — History（历史文件与 API 语义） — https://tiswww.case.edu/php/chet/readline/history.html （访问于 2026-12-13）
8. debugfs(8) 手册（lsdel/stat 等只读诊断子命令） — https://man7.org/linux/man-pages/man8/debugfs.8.html （访问于 2026-12-13）
9. Plaso / log2timeline（多源时间线合并） — https://github.com/log2timeline/plaso （访问于 2026-12-13）
