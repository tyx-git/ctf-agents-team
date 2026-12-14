---
title: "CTF Forensics - syslog/auth.log 截断与 inode 证据"
categories: ["forensics"]
topics:
  - "truncate、copytruncate 与 rm 重建的 inode 差异"
  - "wtmp/utmp/lastlog 二进制账本的结构与矛盾"
  - "auditd 停止与内核审计状态的两面性"
  - "eBPF/LKM 隐藏的版本边界与检测面"
  - "文件系统级残留与日志转发副本"
signals:
  - "auth.log 大小为 0 而 inode 的 btime 早于 mtime 数周"
  - "syslog 行数与文件大小比例异常，或文件尾部有 NUL 填充"
  - "wtmp 中某用户的登录在 auth.log 中完全没有对应记录"
  - "lastlog 显示从未登录，但 journal 里有该用户的 session opened"
  - "auditctl -s 显示 enabled=1 但 audit.log 在数小时前停止增长"
  - "rpm -V audit 或 dpkg -V auditd 报出被修改的二进制"
  - "bpftool prog show 存在挂到 getdents64 的可疑程序"
  - "/proc/modules 与 /sys/module 的模块列表数量不一致"
load_when: "发现日志文件被清空、登录记录互相矛盾或审计与内核状态不符时，判断是截断伪造、账本编辑还是内核级隐藏"
---

# CTF Forensics - syslog/auth.log 截断与 inode 证据
> **适用版本**：Linux 4.11+（statx btime）/ audit 3.x / util-linux 2.39+；登录账本正在从 wtmp/lastlog 迁移到 wtmpdb 与 lastlog2。
> **最后更新**：2026-12-14
> **覆盖**：截断与重建的 inode 差异、登录账本结构、auditd 停用、eBPF/LKM 隐藏面、副本与文件系统残留。
> **参考**：utmp(5)、last(1)、lastlog(8)、logrotate(8)、auditctl(8)、wtmpdb 项目文档。
> **边界**：本文关注“文本日志被清 + 账本被改 + 审计被停”这条链；journal 本体的删除见 `forensics-journald-vacuum`，跨源时间线见 `misc-log2timeline`。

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

文本日志可以被“清空”“截短”“重写”“替换”，四者对 inode 的影响完全不同；登录账本是二进制定长记录，改一条就会留下长度与时间上的错位。

| 观察到的现象 | 指向 | 需要排除的正常情况 |
| --- | --- | --- |
| 文件 0 字节，inode 未变，btime 很旧 | truncate（含 logrotate copytruncate） | 轮转策略本就如此 |
| 文件 0 字节，inode 与 btime 都是新的 | 删除后重建 | 手工 `> file` 也会重建？不会，`>` 保 inode |
| 文件变小但仍有内容，首行时间突兀 | 截断尾部或头部拼接 | 日志被 `head -n` 处理 |
| `wc -l` 与大小不匹配 | 存在超长行或 NUL 填充 | 二进制内容被写入文本日志 |
| wtmp 大小不是 384 的整数倍 | 记录被裁剪 | 部分实现使用变长格式（未验证） |
| lastlog 某用户时间为 0 但 UID 存在 | 记录被清零 | 用户从未交互登录 |
| auth.log 无登录，journal 有 | 只清了文本 | 服务绕过 rsyslog |
| audit.log 停止增长但 auditd 在跑 | 审计被关或规则被删 | 日志轮转后新文件名不同 |
| `/sys/module` 比 `/proc/modules` 多 | 模块链表被摘 | 内核内建模块不显示在 /proc/modules |

Triage 顺序：**先 stat 拿 inode 四时间 → 再判断截断形态 → 再对账登录记录 → 最后查审计与内核面**。前三步只读，不破坏现场。

## 核心知识点

### 截断原语：truncate、copytruncate 与 rm 重建的 inode 差异

四种改法在 ext4 上的指纹：

| 操作 | inode | btime | mtime/ctime | 典型痕迹 |
| --- | --- | --- | --- | --- |
| `truncate -s 0 f` | 不变 | 不变 | 都变新 | 0 字节 + 旧 btime；块位图释放 |
| `logrotate copytruncate` | 不变 | 不变 | 都变新 | 与上者相同，但 `/var/lib/logrotate/status` 有记录 |
| `rm f && touch f` | 变新 | 变新 | 变新 | inode 号跳变，权限/属主可能不同 |
| `sed -i` / 写临时文件再 rename | 变新 | 变新 | 变新 | 权限保留但 inode 与 btime 换新 |

关键点：**`truncate` 保留 inode 与 btime，只推进 mtime/ctime**。所以“0 字节 + 很旧的 btime”既可能是攻击，也可能是正常 copytruncate——必须去 logrotate 状态文件与 syslog 自身找轮转记录。

`>` 重定向与 `truncate` 等价（保留 inode）；`: > f` 同理。想彻底“换掉”一个文件必须 rm 后重建或 rename。

### 文件系统级残留：ext4 journal、稀疏文件与块位图

`truncate` 只释放数据块，不擦除内容。可恢复性取决于：

- **ext4 默认 ordered 模式**：journal 只记录元数据，不记数据块，因此恢复要靠未分配块里的旧内容，成功率随时间下降。
- **块位图**：释放的块若未被再次分配，用 `debugfs` 或 `dd` 扫未分配区域仍可能读到旧日志片段。
- **稀疏文件**：`truncate` 到更大尺寸会产生空洞，读出来是 NUL；反过来 `truncate -s 0` 后再写入会复用原 inode 的前若干块，可能覆盖证据。
- **文件系统日志**：`debugfs -R 'logdump'` 可看最近元数据事务，能证明“某时刻 inode 大小被改为 0”，但通常只有几十秒窗口。

另一个易被忽略的点：`debugfs set_inode_field` 可以离线改 ctime/crtime，用来伪造“文件很久没动过”。这会与 ext4 journal 中的旧事务、以及目录 mtime 矛盾。

### 登录账本：wtmp/utmp/lastlog 的结构与矛盾

三个文件都是定长二进制：

- `/var/run/utmp`：当前登录会话，重启即清空。
- `/var/log/wtmp`：历史登录/注销/重启记录，只追加。
- `/var/log/lastlog`：按 UID 索引的最后登录，稀疏文件，记录 292 字节 = `int32 ll_time` + `char ll_line[32]` + `char ll_host[256]`。

x86_64 glibc 的 `struct utmp` 是 384 字节，偏移为：`ut_type` short@0、`ut_pid` int@4、`ut_line[32]`@8、`ut_id[4]`@40、`ut_user[32]`@44、`ut_host[256]`@76、`ut_exit{2×short}`@332、`ut_session` int32@336、`ut_tv{2×u32}`@340、`ut_addr_v6[16]`@348、`reserved[20]`@364。

要点：

- `ut_tv` 是 32 位秒 + 32 位微秒，2038 年后溢出——这也是 wtmpdb/lastlog2 迁移的动因。
- `BOOT_TIME`/`RUN_LVL` 记录用 `ut_line` 为 `"~"`，`last` 会渲染成 reboot。
- 改一条记录必须保持 384 字节对齐，否则后续记录整体错位，`last` 会读出乱码——这是最直接的篡改证据。
- `lastlog` 按 UID 定位（`offset = uid * 292`），清空某用户只需把对应 292 字节写 0，文件大小不变。

三方对账：`last`（wtmp）、`lastlog`、`journalctl -u sshd`/logind 会话记录，以及 `auth.log` 的 `Accepted`/`session opened`。缺一方是可疑，缺两方基本可定性。

### auditd 的关闭与内核审计状态

`auditctl -D` 删除所有规则与 watches；`-e 0` 临时关闭审计，`-e 1` 打开，`-e 2` 锁定配置直到重启（此后任何改配置的尝试都会被审计并拒绝）。`systemctl stop auditd` 只停用户态守护进程，**内核审计仍可能在跑**，事件进入 backlog 后因无人读取而丢弃。

因此必须看内核状态而不只是看服务：

```bash
auditctl -s
```

关注 `enabled`（0/1/2）、`pid`（0 表示 auditd 未运行）、`lost`（内核丢弃计数）、`backlog` 与 `backlog_limit`（默认 64，很小）、`rate_limit`、`loginuid_immutable`。

audit 日志自身也留痕：auditd 起停写 `DAEMON_START`/`DAEMON_END`/`DAEMON_ABORT`，规则与使能变更写 `CONFIG_CHANGE`（含 `op`、`key`、`pid`、`auid`）。另外很多发行版默认装一条 `-a never,task`（`10-no-audit.rules`），它会跳过**全部**规则——一台“配了规则却什么都没记”的机器未必被人动过。

### eBPF/LKM 隐藏的版本边界与检测面

内核态隐藏比改文件更难发现，但边界很硬：

- **eBPF**：`kernel.unprivileged_bpf_disabled` 取 0（允许）、1（禁用但可改）、2（禁用且不可改）；主流发行版普遍设为 2。自 Linux 5.8 起 `CAP_BPF` 与 `CAP_PERFMON` 从 `CAP_SYS_ADMIN` 拆出，加载程序需要 `CAP_BPF`（或 `CAP_SYS_ADMIN`）。
- **挂载点**：rootkit 常 hook `getdents64` 过滤目录项，让 `ls` 看不到日志文件；TripleCross（2022 公开研究）是代表作。
- **LKM**：摘 `modules` 链表可骗过 `/proc/modules`，但 `/sys/module/<name>` 的 kobject 往往还在——**两个枚举面对比**是最便宜的检测。
- **pinned 对象**：`/sys/fs/bpf/` 下的 pinned 程序/映射在卸载后仍存在，是强证据。
- **kprobe**：`/sys/kernel/debug/kprobes/list`（需 debugfs 挂载）会列出已注册探针。
- **加固**：`kernel.modules_disabled=1` 与 lockdown 模式会禁止后续模块加载；`bpf()` 系统调用号在 x86_64 是 321，`init_module`/`finit_module`/`delete_module` 分别是 175/313/176，**默认都不审计**，要显式加规则。

检测面总结为三处：内核审计状态（`auditctl -s` + `CONFIG_CHANGE`）、软件包校验（`rpm -V`/`dpkg -V`）、BPF/模块枚举（`bpftool`、`/proc/modules` vs `/sys/module`）。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| ext4 btime + `statx`（4.11+） | 成为“换文件”判据 | 主流发行版可用 |
| util-linux 2.40 周期引入 lastlog2 | SQLite 后端，`/var/lib/lastlog/lastlog2.db` | 部分发行版默认（以发行版为准） |
| wtmpdb（2024+） | Y2038 安全的 wtmp 替代，SQLite `/var/lib/wtmpdb/wtmp.db` | 新发行版逐步采用，老系统仍是二进制 wtmp |
| audit 3.x | `-e 2` 锁定、`--signal` 控制 | 语义稳定 |
| systemd 的 `auditd.service` | 常带 `RefuseManualStop=yes` | 停服可能被 systemd 拒绝（未逐版本验证） |
| `unprivileged_bpf_disabled=2` | 阻断非特权 BPF | 发行版默认收紧 |
| CAP_BPF 拆分（5.8） | 加载 BPF 不再必须 CAP_SYS_ADMIN | 仍可被 root 滥用 |
| eBPF hook `getdents64` | 用户态 `ls` 被欺骗 | 无内核侧基线时难发现 |

结论：**文本与二进制账本都能改，但改法会在 inode、长度、序号三处留痕**；内核态隐藏的检测应优先做“两个枚举面不一致”的对比，而不是指望单条命令。

## 攻击链与解题流程

### Step 1 建立 inode 基线

**目的**：在判断内容之前，先把“文件身份”固定下来。

**命令**：

```bash
stat -c '%n ino=%i size=%s btime=%w mtime=%y ctime=%z' \
  /var/log/auth.log /var/log/syslog /var/log/wtmp /var/log/lastlog 2>/dev/null
ls -li /var/log/ | head -20
debugfs -R 'stat <131074>' /dev/sda2 2>/dev/null | egrep 'ctime|mtime|crtime|Size'
```

**失败分支**：网络文件系统无 btime → 放弃 crtime 判据；镜像为 E01 → 用 Sleuth Kit `istat`；无 root → `stat` 仍可读元数据，但 `debugfs` 需要设备读权限。

### Step 2 判断截断形态

**目的**：区分“正常轮转”“清空”“拼接”三种情况。

**命令**：

```bash
wc -lc /var/log/auth.log /var/log/syslog
head -3 /var/log/auth.log; tail -3 /var/log/auth.log
grep -c $'\x00' /var/log/auth.log 2>/dev/null || true
cat /var/lib/logrotate/status 2>/dev/null | egrep 'auth.log|syslog'
```

**失败分支**：文件为 0 字节 → 直接看 inode 与 logrotate 状态；尾部有 NUL → 可能是原地覆盖未截断；`logrotate/status` 被删 → 看 `/etc/logrotate.d/` 配置与 cron 记录。

### Step 3 登录账本三方对账

**目的**：用定长二进制记录的完整性反证文本日志被清。

**命令**：

```bash
utmpdump /var/log/wtmp 2>/dev/null | tail -20
last -Fai | head -20
lastlog -b 30 | head -20
journalctl -u sshd -o short-iso-precise --since '-7 days' | egrep 'Accepted|session opened' | tail -20
```

**失败分支**：wtmp 为空或不存在 → 转 lastlog 与 journal；系统已迁移到 wtmpdb → 查 `/var/lib/wtmpdb/wtmp.db`（sqlite3）；lastlog 被清零 → 只能靠 journal 与 auth.log 的 `session opened`。

### Step 4 复核审计面

**目的**：确认“审计是被关了，还是从来就没开”。

**命令**：

```bash
auditctl -s
ausearch -m DAEMON_START,DAEMON_END,CONFIG_CHANGE --start today 2>/dev/null | tail -30
systemctl cat auditd 2>/dev/null | egrep 'RefuseManualStop|ExecStart'
rpm -V audit 2>/dev/null || dpkg -V auditd 2>/dev/null
```

**失败分支**：`auditctl` 不存在（内核未编 audit）→ 只能看 `dmesg` 与配置；`ausearch` 无记录但 `enabled=1` → 检查规则文件是否只剩 `-a never,task`。

### Step 5 复核内核隐藏面并抢救数据

**目的**：排除“文件被 BPF/LKM 藏起来”与“内容仍可恢复”两种可能。

**命令**：

```bash
ls /sys/module | wc -l; wc -l < /proc/modules
bpftool prog show 2>/dev/null | head -20
ls -la /sys/fs/bpf/ 2>/dev/null
mount | grep debugfs && cat /sys/kernel/debug/kprobes/list 2>/dev/null | head
debugfs -R 'ls -l /var/log' /dev/sda2 2>/dev/null | head -20
```

**失败分支**：`bpftool` 未安装 → 读 `/proc/kallsyms` 找 `bpf_prog_*` 可疑符号（需 kptr_restrict=0）；`/sys/module` 也看不到 → 考虑内核内建或更早的启动阶段隐藏（未验证）；恢复不出内容 → 结论写成“文件被清空，内容不可恢复”，不要编造日志内容。

## 常见变体与绕过

1. **`: > auth.log`**：与 truncate 等价，inode 不变，最省事的清空方式。
2. **copytruncate 伪装**：让 0 字节文件看起来像轮转结果，需伪造 `/var/lib/logrotate/status` 才能圆上。
3. **`sed -i` 改单行**：换 inode，btime 变新，但权限与属主保留，容易被当成“文件被重写”。
4. **只删中间行**：保持文件大小近似，靠上下文断裂暴露；用 `awk` 重写会换 inode。
5. **多文件拼接**：把旧日志拼到新日志前面，首行时间与 inode btime 矛盾。
6. **utmpdump 反向写回**：`utmpdump -r` 可把文本转回二进制，改一条登录只需编辑文本再回写，长度合法但记录顺序与时间可能不单调。
7. **清零 lastlog 记录**：`dd` 在 `uid*292` 偏移写 292 字节 0，文件大小不变，只有 journal 能反证。
8. **删除 wtmp 让系统重建**：logind 会新建空文件，btime 变新，历史全部消失。
9. **停 auditd 而非清日志**：`systemctl stop auditd` 后内核事件进 backlog 丢弃，`auditctl -s` 的 `lost` 会增长。
10. **eBPF 过滤目录项**：hook `getdents64` 让 `ls /var/log` 看不到特定文件，但 `debugfs` 直接读目录块仍能看到。
11. **LKM 摘链表**：`/proc/modules` 干净，`/sys/module` 仍多出一项。
12. **离线改 inode**：`debugfs set_inode_field` 把 ctime 改早，与 ext4 journal 旧事务冲突。

## 工具与脚本模板

| 工具/命令 | 用途 | 备注 |
| --- | --- | --- |
| `stat` / `statx` | inode 四时间与 btime | 判断换文件的核心 |
| `debugfs` | 离线看 inode、目录块、日志 | 只读模式 `-R` |
| `istat`（Sleuth Kit） | 镜像内 inode 信息 | E01/raw 均可 |
| `utmpdump` | wtmp/utmp 文本化与回写 | 回写即篡改手段 |
| `last` / `lastb` | 登录/失败登录视图 | `-F` 显示完整时间 |
| `lastlog` | 按用户看最后登录 | `-b` 只看近期 |
| `auditctl` / `ausearch` | 内核审计状态与检索 | `-s` 必看 |
| `rpm -V` / `dpkg -V` | 包完整性校验 | 发现被替换的二进制 |
| `bpftool` | 枚举 BPF 程序与 map | 需 root |
| `lsof` / `fuser` | 谁还持有被删文件 | 恢复已删日志的常用招 |
| `sqlite3` | 读 wtmpdb/lastlog2 | 新发行版必需 |

只读脚本（Python，解析 wtmp 并校验记录完整性）：

```python
#!/usr/bin/env python3
"""只读：解析 wtmp 定长记录，输出会话并检查结构异常。
用法: python3 wtmp_read.py /var/log/wtmp
"""
import struct
import sys

REC = 384
# 与 glibc x86_64 的 struct utmp 对齐：type,pid,line,id,user,host,exit,session,tv,addr
FMT = "<hxxi32s4s32s256shhiII4i20s"

TYPES = {0: "EMPTY", 1: "RUN_LVL", 2: "BOOT_TIME", 3: "NEW_TIME",
         4: "OLD_TIME", 5: "INIT_PROCESS", 6: "LOGIN_PROCESS",
         7: "USER_PROCESS", 8: "DEAD_PROCESS", 9: "ACCOUNTING"}

def main(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) % REC:
        print(f"[WARN] 大小 {len(data)} 不是 {REC} 的整数倍，可能被裁剪")
    for i in range(len(data) // REC):
        (ut_type, pid, line, ut_id, user, host,
         e_term, e_exit, session, tv_sec, tv_usec, *_rest) = struct.unpack_from(FMT, data, i * REC)
        if ut_type == 0:
            continue
        line = line.split(b"\x00")[0].decode("utf-8", "replace")
        user = user.split(b"\x00")[0].decode("utf-8", "replace")
        host = host.split(b"\x00")[0].decode("utf-8", "replace")
        kind = TYPES.get(ut_type, f"?{ut_type}")
        if ut_type in (2, 1):
            print(f"[{i:04d}] {kind:12} {line}")
        else:
            print(f"[{i:04d}] {kind:12} {user:12} {line:10} {host:20} "
                  f"t={tv_sec}.{tv_usec:06d} pid={pid}")

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/var/log/wtmp")
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 0 字节即判清空 | 忽略正常 copytruncate | 查 logrotate status 与 btime/mtime 关系 |
| 用 mtime 判截断时间 | mtime 只说明最后一次写 | 结合 ctime、目录 mtime、日志内部时间 |
| 认为 `>` 会换 inode | 实际保留 inode | `stat` 对比 inode 号 |
| 用 `wc -l` 判内容 | 超长行/NUL 会误导 | 同时看字节数与 `grep -c $'\x00'` |
| 忽略 utmp 的易失性 | 重启后 `/var/run/utmp` 为空 | 历史要看 wtmp，不是 utmp |
| 把 lastlog 当登录历史 | 它只保留最后一次 | 历史顺序只能靠 wtmp/journal |
| 只看 auditd 服务状态 | 进程在跑但审计已关 | `auditctl -s` 看 enabled 与 pid |
| 认为 `/proc/modules` 权威 | LKM 可摘链表 | 与 `/sys/module` 对比计数 |
| 忽略新后端 | 在 wtmpdb 系统上找不到 wtmp | 查 `/var/lib/wtmpdb/wtmp.db` |

## 进阶方向

- **wtmpdb / lastlog2 取证**：SQLite 页级恢复、WAL 中的旧记录、以及跨后端时间线合并（未验证细节）。
- **eBPF 程序字节码审计**：从 pinned 对象 dump 指令序列，识别 `getdents64` 过滤逻辑。
- **ext4 journal 回放**：用 `jbd2` 结构恢复“inode 大小被改为 0”的历史事务，量化可恢复窗口。
- **审计与 journal 双面建模**：把 `CONFIG_CHANGE` 与 journal 的 audit 记录对齐，定位关闭时刻。
- **远程日志不可否认性**：基于接收端时间戳与传输层序号，给出比本地更可信的时间线。

## 参考来源

- [utmp(5)：struct utmp 布局](https://man7.org/linux/man-pages/man5/utmp.5.html) （访问于 2026-12-14）
- [last(1)：读取 wtmp 的显示逻辑](https://man7.org/linux/man-pages/man1/last.1.html) （访问于 2026-12-14）
- [lastlog(8)：按 UID 索引的最后登录](https://man7.org/linux/man-pages/man8/lastlog.8.html) （访问于 2026-12-14）
- [utmpdump(1)：二进制与文本互转](https://man7.org/linux/man-pages/man1/utmpdump.1.html) （访问于 2026-12-14）
- [logrotate(8)：copytruncate 语义](https://man7.org/linux/man-pages/man8/logrotate.8.html) （访问于 2026-12-14）
- [auditctl(8)：规则、-D、-e 与状态查询](https://man7.org/linux/man-pages/man8/auditctl.8.html) （访问于 2026-12-14）
- [wtmpdb：Y2038 安全的 wtmp 替代实现](https://github.com/thkukuk/wtmpdb) （访问于 2026-12-14）
- [Linux 内核文档：sysctl kernel 参数（含 unprivileged_bpf_disabled）](https://docs.kernel.org/admin-guide/sysctl/kernel.html) （访问于 2026-12-14）
