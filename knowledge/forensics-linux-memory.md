---
title: CTF Forensics - Linux 内存与主机取证
categories:
  - forensics
topics:
  - Linux memory forensics
  - Volatility 3 symbols
  - LiME
  - AVML
  - bash history
  - journald
  - auth.log
  - container forensics
  - LVM
  - LUKS
  - rootkit hunting
signals:
  - .lime
  - .avml
  - memory.raw
  - auth.log
  - system.journal
  - overlay2
  - docker.sock
  - luksHeader
  - vmlinux
  - memfd
load_when: 题目给出 Linux 内存镜像、syslog/journald 日志、容器层导出或 LUKS/LVM 磁盘镜像时加载。
---

# CTF Forensics - Linux 内存与主机取证

> **适用版本**: Linux 内核 4.x–6.x, Volatility 3 2.x, LiME 1.9+, AVML, systemd 249+, Docker 20.10+, cryptsetup 2.4+
> **最后更新**: 2026-11-28
> **覆盖**: vol3 符号与插件、进程与网络、bash history、journald/auth.log、容器取证、LVM/LUKS、后门排查
> **参考**: Volatility 3 文档、systemd journalctl man、LiME、AVML

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [镜像格式与采集](#镜像格式与采集)
  - [Volatility 3 符号与插件](#volatility-3-符号与插件)
  - [进程与网络](#进程与网络)
  - [bash history 与 shell 痕迹](#bash-history-与-shell-痕迹)
  - [journald 与 auth.log](#journald-与-authlog)
  - [容器取证](#容器取证)
  - [LVM 与 LUKS](#lvm-与-luks)
  - [后门排查清单](#后门排查清单)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：识别镜像与采集方式](#step-1识别镜像与采集方式)
  - [Step 2：准备符号](#step-2准备符号)
  - [Step 3：进程网络与内存异常](#step-3进程网络与内存异常)
  - [Step 4：日志与登录时间线](#step-4日志与登录时间线)
  - [Step 5：磁盘容器与加密卷](#step-5磁盘容器与加密卷)
  - [Step 6：后门与 flag](#step-6后门与-flag)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

Linux 取证题的输入比 Windows 更杂：`.lime`/`.raw`/`.avml` 内存镜像、`/var/log` 打包、`overlay2` 层导出、LUKS 加密盘、LVM 卷组。先确认"这是内存还是磁盘、是活取证还是死取证"，再决定工具。

五分钟清单：

1. `file x` + `sha256sum x`；`xxd -l 64 x` 看魔数。
2. 判断内存镜像：`strings -a mem | grep -m3 'Linux version'` 能出内核串；LiME 开头是 `EMiL`（0x4C694D45）。
3. 判断磁盘：`mmls` 出分区表，`fdisk -l` 交叉；`file -s` 看分区内文件系统。
4. 判断容器：出现 `overlay2/`、`manifest.json`、`<id>-json.log` 或 `layer.tar` 就是 Docker/OCI 导出。
5. 判断加密：`file` 报 `LUKS encrypted file`，或分区头有 `LUKS\xba\xbe`。
6. 先做低成本关键字：`grep -rai 'flag{' .`、`strings -a mem | grep -i 'flag{'`。

| 输入 | 首选工具 | 第一条命令 |
|------|----------|------------|
| `*.lime` `.raw` `.avml` | Volatility 3 | `vol -f mem.lime banners` |
| `/var/log` 目录 | journalctl / grep | `journalctl -D journal --no-pager -o short-iso` |
| `overlay2` 导出 | 文件系统工具 | `grep -rl 'flag{' overlay2/*/diff` |
| `*.tar` 镜像导出 | tar + manifest | `tar tf image.tar | head` |
| `disk.img` 分区 | Sleuth Kit / LVM | `mmls disk.img` |
| LUKS 分区 | cryptsetup | `cryptsetup luksDump disk.img` |
| `vmcore` / `crash` dump | crash / vol3 | `vol -f vmcore banners` |

## 核心知识点

### 镜像格式与采集

| 格式 | 来源 | 识别特征 | 备注 |
|------|------|----------|------|
| LiME | `insmod lime.ko path=... format=lime` | 头 `EMiL`，含内核版本段 | 最通用，vol3 原生支持 |
| AVML | Microsoft AVML | 自定义头，工具自带转换 | `avml-convert` 可转 lime/raw |
| Raw | `dd if=/dev/mem`、`/proc/kcore` | 无头，靠 `Linux version` 串定位 | 需 `-b` 指定基址的场景多 |
| vmcore | kdump | ELF core | vol3 可直接读 |
| crash dump | `crash` 生成 | `crash` 专用 | 常见于企业环境 |

采集侧命令（活取证，只读优先）：

```bash
insmod ./lime.ko "path=/evidence/mem.lime format=lime"
avml /evidence/mem.avml                 # 压缩等参数以仓库 README 为准
dd if=/dev/fmem of=/evidence/mem.raw bs=1M    # 需 fmem 模块
```

死取证时不要在原盘上操作：`losetup -r`、`mount -o ro,noload`（ext4 用 `noload` 避免回放 journal 改动证据）。

### Volatility 3 符号与插件

vol3 的核心变化是符号表（ISF JSON）与插件命名空间。Linux 插件依赖内核版本精确匹配，符号不匹配时插件会直接报错或输出空表，别把它当"没有异常"。

符号来源三条路：

1. 自动下载：`vol -f mem.lime linux.pslist` 首次运行会按 banner 拉取官方符号（需联网）。
2. 本地目录：`-s ./symbols` 指向含 `<kernel>.json` 的目录。
3. 自建 ISF：`dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-$(uname -r) > linux.json`。

```bash
vol -f mem.lime banners
vol -f mem.lime -s ./symbols linux.pslist
vol -f mem.lime -h | grep linux        # 以实际列出的插件为准
```

| 插件 | 用途 |
|------|------|
| `linux.pslist` / `linux.pstree` | 进程链表与父子关系 |
| `linux.bash` | 从 bash 进程内存恢复命令历史 |
| `linux.malfind` | 可执行且非文件映射的内存段 |
| `linux.proc.Maps` | 每进程 VMA，看 `memfd`、匿名 RWX |
| `linux.sockstat` | 套接字与进程关联 |
| `linux.lsof` | 打开的文件描述符 |
| `linux.lsmod` | 已加载内核模块 |
| `linux.mountinfo` | 挂载点与设备 |
| `linux.ip.Addr` / `linux.ip.Link` | 网卡地址与链路信息 |
| `linux.elfs` | 进程映射的 ELF 文件 |
| `linux.envars` | 进程环境变量，常藏密钥 |
| `linux.check_syscall` / `check_idt` / `check_modules` | 内核 hook 与模块异常 |
| `linux.check_creds` / `check_afinfo` | 凭据结构与协议 hook |

### 进程与网络

`linux.pslist` 走 `task_struct` 链表，被摘链的进程看不到；与 `/proc` 数量、`linux.pstree`、`pstree` 输出对照能发现差异。容器里 `ps` 只看到命名空间内的进程，内存镜像是全局视角，两者对不上往往就是容器逃逸或隐藏进程。

网络三件套：`linux.sockstat`（socket 结构 → inode → pid）、`linux.lsof`（fd 反查）、`linux.ip.Addr`（网卡地址）。CTF 里最常问"哪个进程连了哪个 IP"，`sockstat` 的 `PID` 与 `Local Address` 直接给答案；`lsof` 还能看到被删除但仍打开的日志文件（`(deleted)`），这是恢复日志的关键。

```bash
vol -f mem.lime linux.sockstat | grep -v '0.0.0.0:0'
vol -f mem.lime linux.lsof --pid 1234
vol -f mem.lime linux.proc.Maps --pid 1234 | grep -iE 'memfd|rwx'
```

`memfd_create` + `fexecve` 是无文件落地的常见手法：`/proc/<pid>/maps` 里出现 `/memfd:xxx (deleted)`，磁盘上没有任何样本。发现后从 `linux.malfind` 或 `Maps` 定位地址段，用 `vol -f mem.lime linux.malfind --pid 1234` 查看并导出。

### bash history 与 shell 痕迹

bash 只在退出时把历史刷到 `~/.bash_history`，所以内存里的 bash 进程往往保留磁盘上没有的命令。`linux.bash` 直接遍历 `hist_entry` 结构，输出 `PID / CommandTime / Command`；时间戳是 epoch 秒。

磁盘侧补充：`~/.bash_history` 无时间戳（除非 `HISTTIMEFORMAT`），`~/.zsh_history` 带 epoch，`/root/.python_history`、`~/.mysql_history`、`~/.viminfo` 常被忽略。`HISTFILE=/dev/null`、`unset HISTFILE`、`history -c` 都会清掉磁盘痕迹但清不掉内存。

```bash
vol -f mem.lime linux.bash
strings -a mem.lime | grep -aE '^(curl|wget|nc|python3?|chmod|useradd) ' | sort -u
grep -aE '^#[0-9]{10}$' ~/.bash_history | head
```

### journald 与 auth.log

journald 是二进制格式：`/var/log/journal/<machine-id>/*.journal`，每条记录带 `__REALTIME_TIMESTAMP`（微秒）、`_PID`、`_UID`、`_COMM`、`_EXE`、`_CMDLINE`、`_SYSTEMD_UNIT`。离线用 `journalctl --file` 或 `-D` 指定目录，`-o json` 拿全字段，`-o export` 便于程序解析。

```bash
journalctl -D ./journal --no-pager -o short-iso --since "2026-11-01" -u ssh.service
journalctl --file ./system.journal -o json-pretty | head -40
journalctl -D ./journal -k --no-pager | grep -iE 'segfault|oom|module'
```

传统文本日志按发行版分：Debian/Ubuntu 用 `/var/log/auth.log`，RHEL/CentOS 用 `/var/log/secure`。关键行：`Accepted publickey for root from 1.2.3.4`、`Failed password`、`sudo: ... COMMAND=`、`useradd`、`passwd changed`、`session opened for user`。登录记录另有 `/var/log/wtmp`（成功）与 `/var/log/btmp`（失败），用 `last -f wtmp`、`lastb -f btmp`、`utmpdump wtmp` 读。

时间线对齐：journald 用 UTC 微秒，auth.log 用本地时间且无年份，跨年题必须结合文件 mtime 与 journal 的年份推断。

### 容器取证

Docker 导出的目录结构固定：`overlay2/<id>/diff` 是容器可写层，`lower` 指向只读层，`merged` 是挂载视图。镜像导出 tar 里有 `manifest.json`、`repositories`、每层 `<sha>/layer.tar` 与 `json`（含 `created_by`，等价于 Dockerfile 指令）。

```bash
grep -rl 'flag{' overlay2/*/diff 2>/dev/null
find overlay2/*/diff -name '.wh.*' 2>/dev/null     # whiteout = 被删除的文件
tar xf image.tar -C img/ && python3 -m json.tool img/manifest.json | head -30
```

容器日志在 `/var/lib/docker/containers/<id>/<id>-json.log`（JSON lines），K8s 在 `/var/log/pods/<ns>_<pod>_<uid>/<container>/0.log`。`/var/run/docker.sock` 可写等于宿主 root，是逃逸检测的重点。

镜像层里的删除是 whiteout（`.wh.<name>`），原文件仍在下一层 `layer.tar` 中，直接解层 tar 就能拿到；本题的"被删文件"通常这么恢复。

### LVM 与 LUKS

LVM 镜像不能直接 `mount`：先 `losetup -fP` 映射整盘，再 `pvscan/vgscan/lvscan` 识别，`vgchange -ay` 激活后挂载逻辑卷。取证场景建议只读：`vgchange -ay --readonly`（视 LVM 版本）或挂载时 `-o ro,noload`。

```bash
losetup -fP --show disk.img
pvs && vgs && lvs
vgchange -ay vg0
mount -o ro /dev/vg0/root /mnt/root
```

LUKS：头在分区起始处（LUKS1 主头 + 备份头在尾部；LUKS2 有主备两份 JSON 头），`cryptsetup luksDump` 看版本、cipher、key slot 与 KDF（PBKDF2/Argon2）。有口令就 `cryptsetup open --readonly`；只拿到头文件时用 `--header` 指定。

```bash
cryptsetup luksDump disk.img
cryptsetup luksHeaderBackup disk.img --header-backup-file hdr.img
cryptsetup open --readonly --header hdr.img disk.img dec
mount -o ro /dev/mapper/dec /mnt/luks
```

口令未知时只能离线爆破（hashcat/john 支持 LUKS KDF，成本随迭代次数上升），或从内存镜像里找 `/dev/mapper` 映射与明文密钥残留——解锁状态下密钥在 `dm_crypt` 结构里，这是"内存 + 加密盘"组合题的标准解法。

### 后门排查清单

| 位置 | 检查 |
|------|------|
| `/etc/ld.so.preload` | 非空即高危，`LD_PRELOAD` 劫持 |
| PAM | `/etc/pam.d/*` 里的 `pam_exec`、被改的 `pam_unix.so` |
| SSH | `authorized_keys`、`sshd_config` 的 `AuthorizedKeysCommand`、`PermitRootLogin` |
| 计划任务 | `/etc/cron.*`、`crontab -l`、`/var/spool/cron`、systemd timer |
| 自启 | `/etc/rc.local`、`init.d`、`profile.d`、`~/.bashrc`、`systemd/system` |
| SUID | `find / -perm -4000 -type f 2>/dev/null` |
| capabilities | `getcap -r / 2>/dev/null` |
| 内核模块 | `linux.lsmod`、`/lib/modules` 下无签名 `.ko`、`insmod` 日志 |
| 隐藏进程 | `pslist` vs `/proc` 计数、`check_syscall` 看 `sys_call_table` |
| eBPF | `bpftool prog list`、`/sys/fs/bpf` 残留 |

判据优先级：**能解释"谁在什么时候以什么身份执行了什么"** 的证据最有价值。单独的 SUID 文件、单独的 `authorized_keys` 只能算线索，必须与 auth.log/journald 的时间、bash 命令对上。

## 攻击链与解题流程

### Step 1：识别镜像与采集方式

```bash
file evidence.bin
xxd -l 32 evidence.bin
strings -a evidence.bin | grep -m3 'Linux version'
mmls evidence.bin 2>/dev/null || echo "not a disk image"
```

内存镜像里 `Linux version` 串给出内核版本，直接决定符号；磁盘镜像先算分区偏移（`Start × 512`）。两种镜像都存在时，先做磁盘拿"持久化"，再做内存拿"运行时"。

### Step 2：准备符号

```bash
vol -f mem.lime banners
vol -f mem.lime -s ./symbols linux.pslist || echo "symbols mismatch"
ls ./symbols | head
```

符号不匹配的典型报错是找不到 `task_struct` 成员或 `Unsatisfied requirement`。此时不要换插件硬试，先确认 banner 与 ISF 的内核版本一致；自建符号优先用发行版 debug 包的 `vmlinux`。

### Step 3：进程网络与内存异常

```bash
vol -f mem.lime linux.pslist > ps.txt
vol -f mem.lime linux.pstree > tree.txt
vol -f mem.lime linux.bash > bash.txt
vol -f mem.lime linux.sockstat > sock.txt
vol -f mem.lime linux.malfind > malfind.txt
```

看四类异常：父进程是 `sshd`/`systemd` 但子进程是 `sh -c`、进程名带随机串、`malfind` 命中、`sockstat` 连陌生 IP。命中后 `linux.proc.Maps --pid` 定位映射，`linux.elfs` 找可执行文件路径。

### Step 4：日志与登录时间线

```bash
journalctl -D ./journal --no-pager -o short-iso | grep -E 'sshd|sudo|useradd|passwd'
last -f ./wtmp | head -20
lastb -f ./btmp | head -20
```

顺序：首次成功登录 → 提权（sudo/SUID）→ 落地（wget/curl/解压）→ 持久化（cron/systemd/authorized_keys）→ 外联。每一段都要在日志或 bash 历史里有对应行，缺一段就回到内存找。

### Step 5：磁盘容器与加密卷

```bash
losetup -fP --show disk.img
vgchange -ay vg0 && mount -o ro /dev/vg0/root /mnt/root
grep -rl 'flag{' /mnt/root/var/lib/docker/overlay2/*/diff 2>/dev/null
```

容器题优先看 `diff` 层与 whiteout；加密题先 `luksDump` 确认槽位，有备份头就恢复，再考虑从内存找密钥。

### Step 6：后门与 flag

按 [后门排查清单](#后门排查清单) 顺序过一遍：预加载 → PAM → SSH → 计划任务 → 自启 → 权限位 → 内核。flag 常在 `authorized_keys` 注释、cron 命令、`envars`、`bash` 历史、容器层被删文件里。

```bash
grep -rai 'flag{' /mnt/root 2>/dev/null
vol -f mem.lime linux.envars | grep -iE 'flag|token|pass'
strings -a mem.lime | grep -oE 'flag\{[^}]{1,80}\}'
```

## 常见变体与绕过

- **无文件执行**：`memfd_create` + `fexecve`、`python -c`、`perl -e`；磁盘无样本，只能靠 `Maps` 的 `memfd:` 与 `malfind`。
- **历史清除**：`HISTFILE=/dev/null`、`history -c`、`unset HISTFILE`；内存 `linux.bash` 仍可能保留，注意采集时进程是否已退出。
- **日志破坏**：`/var/log/auth.log` 被 truncate 或软链到 `/dev/null`、`journalctl --vacuum-time=1s`；查文件 inode、大小突变与 journal 缺口。
- **LD_PRELOAD 与 PAM 后门**：`/etc/ld.so.preload`、`pam_exec.so` 一行命令；用 `dpkg -V` 校验包完整性可发现被替换的 `.so`。
- **rootkit hook**：`check_syscall`（`sys_call_table` 被改）、`check_idt`、`check_afinfo`（网络协议 hook）、`check_modules`（隐藏模块）。
- **SSH 后门**：`authorized_keys` 追加公钥、`AuthorizedKeysCommand`、sshd 被替换；对比 `sshd -T` 输出与包内二进制哈希。
- **容器逃逸**：`docker.sock` 挂载、`--privileged`、`/proc/1/root` 访问宿主；查容器启动参数与挂载表。
- **时间伪造**：`touch -r` 复制时间戳；对比 `$MFT` 类结构不适用于 ext4，改用 `debugfs` 的 `stat` 与日志时间。
- **加密盘**：LUKS 头被擦除但备份头仍在；或解锁后从内存拿 `dm_crypt` 密钥。
- **反取证删除**：`shred`、`srm`；ext4 的 journal 与未分配块仍可能留有旧内容，用 `debugfs`/`photorec` 兜底。

## 工具与脚本模板

```bash
# 内存镜像一条龙
vol -f mem.lime banners
vol -f mem.lime -s ./symbols linux.pslist
vol -f mem.lime -s ./symbols linux.bash
vol -f mem.lime -s ./symbols linux.sockstat
vol -f mem.lime -s ./symbols linux.malfind
vol -f mem.lime -s ./symbols linux.check_syscall

# 离线 journal
journalctl -D ./journal --no-pager -o short-iso --since "2026-11-01" > journal.txt
journalctl -D ./journal -o json --no-pager | jq -r '[.__REALTIME_TIMESTAMP,_PID,_COMM,_CMDLINE]|@tsv' | head

# 磁盘
mmls disk.img
fls -r -o 2048 disk.img | grep -iE 'flag|\.sh$|authorized_keys'
icat -o 2048 disk.img 12345 > out.bin
```

```python
# 从 journald JSON 还原登录/提权时间线
import json, datetime
def ts(us):
    return datetime.datetime.utcfromtimestamp(int(us) / 1e6).isoformat()
with open("journal.jsonl") as f:
    for line in f:
        e = json.loads(line)
        cmd = e.get("_COMM", "")
        if cmd in ("sshd", "sudo", "useradd", "passwd", "cron"):
            print(ts(e["__REALTIME_TIMESTAMP"]), cmd,
                  e.get("_PID"), e.get("_CMDLINE", "")[:120])
```

```python
# 扫描 Docker 导出层里的 whiteout 与被删文件
import os, tarfile
for root, dirs, files in os.walk("overlay2"):
    for fn in files:
        if fn.startswith(".wh."):
            print("deleted:", os.path.join(root, fn))
for name in os.listdir("img"):
    if name.endswith(".tar"):
        pass
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| `linux.pslist` 报符号错误 | banner 与 ISF 内核版本不一致 | 换符号目录或自建 ISF |
| 插件输出空表但不报错 | 内核结构偏移变化 | 用 `banners` 确认版本，别下"无异常"结论 |
| 内存镜像 `file` 识别不出 | 无文件头（raw/dd） | 用 `strings | grep 'Linux version'` 定版本 |
| bash 历史为空 | 进程已退出或 HISTFILE 重定向 | 换 `strings` 兜底，或找 `~/.bash_history` 备份 |
| auth.log 无年份 | syslog 格式省略年份 | 用文件 mtime 与 journal 年份推断 |
| journal 时间差 8 小时 | `__REALTIME_TIMESTAMP` 是 UTC 微秒 | 统一 UTC 再比较 |
| 容器里 `ps` 看不到宿主进程 | PID 命名空间隔离 | 用内存镜像全局视角 |
| LVM 卷不激活 | 需要 `vgchange -ay`，且 loop 要 `-P` | 先 `losetup -fP` 再扫描 |
| LUKS 打不开 | 头被擦或口令错 | `luksDump` 看槽位，试备份头 |
| 挂载后证据被改 | 未用只读/noload | `mount -o ro,noload`，先做哈希 |

验证顺序：哈希 → banner/符号 → 单点命中 → 日志与内存交叉。任何"只有内存有、磁盘没有"的结论，都要给出插件名、偏移与导出命令。

## 进阶方向

- 自建 ISF 与内核结构偏移：`dwarf2json`、`vmlinux` debug 包、跨发行版差异。
- 内核级取证：`check_*` 插件组合、eBPF 程序与 `bpf` 文件系统、`/proc/kallsyms` 对照。
- 容器与 K8s：containerd/docker 双栈、`etcd` 快照、Pod 日志与 `crictl` 记录。
- 加密卷：LUKS2 Argon2 参数、密钥槽取证、内存中 `dm_crypt` 结构定位。
- 大规模：Velociraptor 采集 Linux artifact，配合 `knowledge/forensics-network.md` 关联外联流量。

## 参考来源

- [Volatility 3 Documentation](https://volatility3.readthedocs.io/en/latest/) — 访问于 2026-11-28
- [Volatility 3 Linux Tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html) — 访问于 2026-11-28
- [Volatility 3 Symbol Tables](https://volatility3.readthedocs.io/en/latest/symbol-tables.html) — 访问于 2026-11-28
- [Volatility 3 Plugin API](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.html) — 访问于 2026-11-28
- [journalctl manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) — 访问于 2026-11-28
- [LiME (Linux Memory Extractor)](https://github.com/jtsylve/LiME) — 访问于 2026-11-28
- [Microsoft AVML](https://github.com/microsoft/avml) — 访问于 2026-11-28
