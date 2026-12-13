---
title: "CTF Misc - Linux memfd 无文件执行"
categories: ["misc"]
topics:
  - "memfd_create 与 MFD_ALLOW_SEALING 语义"
  - "execveat AT_EMPTY_PATH 执行 fd 内 ELF"
  - "fexecve 与 /proc/self/fd 回退路径"
  - "无文件执行的 ETXTBSY 时序陷阱"
  - "auditd 记录 /memfd: (deleted) 的方式"
  - "seccomp 与 AppArmor 对 memfd 的拦截面"
signals:
  - "`readlink /proc/<pid>/exe` 返回 `/memfd:payload (deleted)`"
  - "auditd SYSCALL 记录里 `exe` 字段以 `/memfd:` 开头且带 ` (deleted)` 后缀"
  - "`ls -l /proc/<pid>/fd` 某项显示 `memfd:name (deleted)` 且 `st_nlink` 为 0"
  - "`/proc/<pid>/maps` 出现 `r-xp` 且路径列为 `/memfd:name (deleted)`"
  - "系统调用 319（x86_64）或 279（aarch64）被 seccomp 拒绝并记入 audit 1326"
  - "同一 `msg_id` 下 PATH 记录 `name=(null)` 而 SYSCALL 记录 `exe` 有值"
  - "容器内 `memfd_create` 返回 EPERM 而 `openat` 写普通文件正常"
load_when: "看到进程 exe 指向 /memfd: 路径、auditd 出现 memfd_create 或 execveat 记录，需要判断无文件执行是否仍然可行、内核与 EDR 会在哪一层留证、该换哪条替代路线时加载"
---

# CTF Misc - Linux memfd 无文件执行

> **适用版本**：Linux 3.17+（memfd_create）/ 3.19+（execveat）；Ubuntu 22.04（5.15）、Ubuntu 24.04（6.8）、Debian 12（6.1）、RHEL 9（5.14）为基线，glibc 2.35 / 2.39
> **最后更新**：2026-12-13
> **覆盖**：memfd_create 的 flag 位与内核实现、execveat(AT_EMPTY_PATH)/fexecve 执行路径、ETXTBSY 与 F_SEAL_* 时序、auditd/eBPF/seccomp 观测面、O_TMPFILE 与注入类替代原语
> **参考**：man7 memfd_create(2)、execveat(2)、fcntl(2)、proc(5)；kernel.org tmpfs 文档；linux-audit/audit-userspace 源码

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

memfd 类无文件执行在主机上留下的不是“文件”，而是三样东西：一个 `(deleted)` 的 exe 名、一个内核审计记录、一段匿名可执行映射。判据围绕这三样展开。

| 观察点 | 含义 | 下一步 |
| --- | --- | --- |
| `readlink /proc/<pid>/exe` 为 `/memfd:xxx (deleted)` | 进程映像来自 memfd，磁盘上无对应路径 | 保存 `stat /proc/<pid>/exe`、`cat /proc/<pid>/maps`、`ls -l /proc/<pid>/fd` 三份快照再动进程 |
| auditd `type=SYSCALL` 中 `exe="/memfd:xxx (deleted)"` | 内核在执行时保留了 exe_file 名，audit 无法解析路径 | `ausearch -sc execveat -i` 与 `ausearch -sc memfd_create -i` 按 `msg_id` 关联 |
| audit `type=PATH` 记录 `name=(null)` 或 `(deleted)` | 没有 vfsmount 路径可解析，PATH 记录退化 | 只信 SYSCALL 的 `exe` 字段，不要指望 `-w` 路径规则能命中 |
| `/proc/<pid>/fd/N` 指向 `memfd:name (deleted)` | fd 尚未关闭，payload 还在内存里 | `dd if=/proc/<pid>/fd/N of=dump.bin` 后 `readelf -h`、`sha256sum` |
| `/proc/<pid>/maps` 有 `r-xp` + `/memfd:` | 内存页被映射为可执行 | 与 ELF 的 `PT_LOAD` 段数比对，段数与 maps 条目不符说明是 loader 自映射 |
| 系统调用号 319 / 279 出现或返回 EPERM | x86_64 / aarch64 的 memfd_create；EPERM 多为 seccomp 或 LSM | 查 `/proc/<pid>/status` 的 `Seccomp:` 与 `NoNewPrivs:`，再查 audit 1326 记录 |
| 进程出错 `ETXTBSY`（errno 26） | 可写 fd 未关闭就去 exec，`deny_write_access` 失败 | 反推 loader 实现，说明它没有走“重开只读 fd”的正确序列 |
| `/proc` 以 `hidepid=2` 挂载 | 跨 uid 看不到别人的 fd 与 exe | `mount \| grep ' /proc '`，取证必须从主机侧或有 CAP_SYS_PTRACE 的命名空间做 |
| `/proc/sys/kernel/yama/ptrace_scope` 为 1/2 | 非子进程 ptrace 受限，注入路线受限 | `cat` 该文件，决定走 memfd-exec 还是同 uid 注入 |
| 存在 `bpftool prog list` 里的 `sys_enter_memfd_create` 钩子 | 主机已部署针对性 eBPF 监控 | 换 O_TMPFILE 或解释器内执行路线，别硬闯 319 |
| `auditctl -l` 中无 memfd 相关规则 | 默认审计集不覆盖无文件执行 | 这既是攻击窗口也是检测缺口，处置时补规则再看历史 |

## 核心知识点

### memfd_create 的语义与 flag 位

`memfd_create(name, flags)` 在内部创建一个匿名 tmpfs inode 并返回 fd，返回的 fd 同时可读可写可执行（权限受 umask 影响，失败时用 `fchmod` 补）。它不落在任何可见挂载点上，因此在 `/proc/<pid>/maps` 与 `readlink` 里只能显示成 `memfd:<name>`，删掉链接后统一显示 `(deleted)`。

x86_64 上系统调用号是 319，aarch64 是 279；argv 寄存器布局是 `rdi=name`、`rsi=flags`，跟踪时直接看这两个寄存器就能拿到名字与标志。`flags` 的关键位：

| flag | 值 | 作用与边界 |
| --- | --- | --- |
| `MFD_CLOEXEC` | 0x0001 | exec 时自动关闭；想用同一 fd 做 execveat 时**不能**加 |
| `MFD_ALLOW_SEALING` | 0x0002 | 允许后续 `fcntl(F_ADD_SEALS)`；不设则 seal 返回 EPERM |
| `MFD_HUGETLB` | 0x0004 | 走 hugetlb，受 `/proc/sys/vm/nr_hugepages` 限制 |
| `MFD_HUGE_*` | `(size) << 26` | 与 MFD_HUGETLB 配合，低 6 位是 `MFD_HUGE_MASK`(0x3f) 内的页大小编码 |

seal 相关常量：`F_SEAL_SEAL` 0x0001、`F_SEAL_SHRINK` 0x0002、`F_SEAL_GROW` 0x0004、`F_SEAL_WRITE` 0x0008、`F_SEAL_FUTURE_WRITE` 0x0010（5.1+）；fcntl 命令号 `F_ADD_SEALS` 1033、`F_GET_SEALS` 1034。`F_SEAL_WRITE` 在存在可写 `MAP_SHARED` 映射时返回 EBUSY，这是 seal 链最常见的失败点。

`stat` 该 fd 会看到 `st_nlink = 0`、`st_dev` 不是任何可见 tmpfs 的设备号（内部 shm_mnt），`st_size` 等于写入长度。这两点是与 `/dev/shm` 下普通文件最直接的区别。

### 从 fd 到执行：execveat(AT_EMPTY_PATH) 与 fexecve

`execveat(dirfd, pathname, argv, envp, flags)` 在 Linux 3.19 引入，x86_64 号 322、aarch64 号 281，寄存器顺序 `rdi=dirfd, rsi=pathname, rdx=argv, r10=envp, r8=flags`。当 `pathname` 为空串且 `flags` 带 `AT_EMPTY_PATH`（0x1000）时，内核直接复用 `dirfd` 指向的 file 执行，不再做路径解析。

这一点的检测含义比利用含义更大：既然没有路径，基于挂载点/目录的规则（AppArmor 的路径匹配、fanotify 的 `FAN_OPEN_EXEC`、`auditctl -w /tmp -p x`）都拿不到事件。fanotify 依赖 vfsmount+dentry，memfd 的 inode 在内部 shm 挂载上，通常不会产生 `FAN_OPEN_EXEC`；这一点要用最小样例实测确认，不要照抄结论当证据。

`fexecve(3)` 是 glibc 封装：内核支持时走 `execveat(AT_EMPTY_PATH)`，否则回退到 `execve("/proc/self/fd/N")`。回退路径会被 `hidepid=2`、`/proc` 未挂载、chroot 缺 `/proc` 打断，报错是 ENOENT 而不是 EPERM，容易误判成权限问题。手写实现时用 `execveat` 更稳，因为它不依赖 procfs。

执行权限检查依旧按 inode 模式位走：memfd 默认权限是 `0777 & ~umask`，容器里常见 0700 或 0755；`fchmod(fd, 0700)` 是必要的保险。fd 至少要可读，`O_WRONLY` 打开的 fd 去 exec 会 EACCES。

### 时序陷阱：ETXTBSY、seal 与重开只读 fd

最常见的失败不是权限，而是顺序。内核在 exec 时对目标 inode 调 `deny_write_access`，只要还存在一个可写的打开文件描述就返回 ETXTBSY（errno 26）。`dup()` 复制的是同一个 file description，照样算可写；必须新开一个只读描述再关掉原来那个。

正确序列：

1. `memfd_create(name, MFD_ALLOW_SEALING)`，**不加** `MFD_CLOEXEC`；
2. `write` 全部字节，可 `fsync` 但非必须；
3. `fchmod(fd, 0700)`；
4. `newfd = open("/proc/self/fd/<fd>", O_RDONLY)`（此步需要 `/proc`）；
5. `close(fd)`，此时只剩只读描述；
6. `execveat(newfd, "", argv, envp, AT_EMPTY_PATH)`。

若不想依赖 `/proc`，可以省略第 4 步直接从 `O_RDONLY` 的 memfd 执行——但 memfd 是先写后执行，写入必须用可写 fd，所以“写完就关、再开只读”这一步绕不开，除非把写入和打开拆成两次 `memfd_create` 之间的 `sendfile`。

seal 链的顺序也有讲究：先 `F_SEAL_SHRINK|F_SEAL_GROW` 固定大小，再 `F_SEAL_WRITE` 禁止改写，最后 `F_SEAL_SEAL` 防止自己被撤销。一旦 `F_SEAL_SEAL` 生效就无法再改，做实验时容易把自己锁死，建议只读模式下不加最后一位。

### 观测面：auditd、tracepoint 与 /proc

audit 是唯一不依赖用户态插桩、默认就在内核里跑的记录面。两条规则即可覆盖：

```bash
auditctl -a always,exit -F arch=b64 -S memfd_create -k memfd_exec
auditctl -a always,exit -F arch=b64 -S execveat      -k memfd_exec
auditctl -a always,exit -F arch=b64 -S execve,execveat -F exit=-EACCES -k memfd_deny
```

`audit-userspace >= 2.4` 的 syscall 表已包含 `memfd_create`，老版本用数字 `-S 319` 代替（`ausyscall --dump | grep memfd` 自查）。命中的记录里，`type=SYSCALL` 的 `exe` 字段在执行完成后指向新映像，因此会显示 `/memfd:name (deleted)`；同时因为无法解析路径，配套的 PATH 记录 `name` 是 `(null)`，`cwd` 仍是调用者目录。`-F path=` 这类过滤对 memfd 全部无效。

eBPF 侧，`tracepoint:syscalls:sys_enter_memfd_create` 的参数是 `flags`、`uname`（`const char *`）、`uname_len`，直接 `str(args->uname)` 就能拿到名字；`sys_enter_execveat` 的 `fd`、`filename`、`flags` 三个参数足以区分“用 fd 执行”与“用路径执行”。性能上 tracepoint 比 kprobe 稳，且不受内核符号导出变化影响。

用户态轮询也能补一刀：枚举 `/proc/*/exe` 的 `readlink` 结果里含 `memfd:` 的项，成本是每进程一次 readlink，适合没有 eBPF 的应急脚本。`hidepid=2` 下只能看到自己的进程，取证要在主机 PID 命名空间里做。

### 容器与受限环境：seccomp、AppArmor、SELinux

seccomp 是第一道墙。Docker/containerd 的默认 profile 各版本差异较大，不要假设“默认放行”——用 `docker inspect --format '{{.HostConfig.SecurityOpt}}' <ctr>` 或 `crictl inspect <id>` 的 `seccomp` 段确认实际加载的 profile。被拦时 `memfd_create` 直接返回 EPERM，且 audit 会记 `type=SECCOMP`（1326），字段里有 `syscall=319`、`compat=0`，这比 EPERM 本身有用得多。

AppArmor 以路径为中介。memfd 没有路径，因此基于路径的 profile 规则（`/tmp/** rwix` 之类）对它的执行不做判定；但这不等于全通——profile 里若有 `deny /proc/*/fd/*` 或 `ptrace` 规则，第 4 步“重开只读 fd”会失败，表现为 open 返回 EACCES。Ubuntu 22.04/24.04 默认的 `docker-default` profile 对 `/proc/self/fd/*` 是放行的，改过的自定义 profile 不一定。

SELinux 按 inode 的 security label 判定，shmem inode 通常继承创建进程的 label，`unconfined_t` 下不拦；受限域（如 `container_t`）执行匿名内存映像可能触发 `denied { execute }`，用 `ausearch -m AVC`（1400）确认。三类 LSM 都不是“memfd 专用防线”，它们的拦截是副作用，报告里必须写清是哪一层、报什么错。

### 替代原语对比

| 原语 | 落地痕迹 | 执行方式 | 适用条件 |
| --- | --- | --- | --- |
| memfd_create | 无路径，exe 显示 `/memfd: (deleted)` | `execveat(AT_EMPTY_PATH)` 或 `/proc/self/fd` | 内核 3.17+/3.19+，seccomp 放行 |
| O_TMPFILE | inode 在真实文件系统，maps 显示 `/#<inode> (deleted)` | 同上 | 3.11+，目录可写，文件系统支持（ext4/xfs/tmpfs） |
| 写入后 `unlink` | audit PATH 保留原始文件名，fs journal 有残留 | `execve("/proc/self/fd/N")` | 磁盘可写，最容易被追 |
| `shm_open` | `/dev/shm/name` 可见，`st_nlink` 先 1 后 0 | 同上 | POSIX shm 可用，容量受 `/dev/shm` 限制 |
| ptrace 注入 | 不产生 exec 事件，只有匿名可执行映射 | 远端线程劫持 / `dlopen` 调用 | 同 uid + `ptrace_scope` 允许，或 CAP_SYS_PTRACE |
| 解释器内执行 | 无 memfd 无 exec，只有解释器进程 | `python -c`/`perl -e` 直接跑字节码 | 目标机有解释器，payload 语言匹配 |

选择顺序建议：seccomp 放行 319 → memfd；只放行 openat → O_TMPFILE；连写盘都禁 → 解释器或注入。每条路线都要记录“哪一层会留证”，否则打完不知道证据在哪。

## 攻击链与解题流程

### Step 1 环境探针：确认内核与拦截面

**目的**：在写任何 payload 之前确定 319/322 是否可用、`/proc` 是否可依赖、有没有针对性监控。

**命令**：

```bash
uname -r; uname -m
ausyscall --dump 2>/dev/null | grep -E 'memfd_create|execveat'   # 老 audit 包没有此工具就跳过
grep Seccomp /proc/self/status; grep NoNewPrivs /proc/self/status
mount | grep -E ' /proc | /dev/shm '
cat /proc/sys/kernel/yama/ptrace_scope
ls -l /proc/self/fd | head
bpftool prog list 2>/dev/null | grep -i -E 'memfd|execve' || echo 'no bpftool/no match'
```

**失败分支**：`ausyscall` 不存在（未装 audit）时改用 `grep -r __NR_memfd_create /usr/include/asm*/unistd*.h` 确认号；`Seccomp: 2` 且实测 `memfd_create` 返回 EPERM，说明被过滤，直接转 O_TMPFILE 路线；`/proc` 未挂载（chroot/scratch 容器）则放弃“重开只读 fd”的方案，改走静态 ELF + `execveat`。

### Step 2 最小可行性验证：执行一个只打印 uid 的桩

**目的**：用最小 ELF 验证“写 memfd → 重开只读 → execveat”整条链，避免把 ELF 本身的问题误判成拦截。

**命令**：

```bash
cat > /tmp/hi.c <<'EOF'
#include <stdio.h>
#include <unistd.h>
int main(void){ printf("uid=%d exe=%s\n", getuid(), "/proc/self/exe"); fflush(stdout); return 0; }
EOF
gcc -static -O2 -o /tmp/hi /tmp/hi.c 2>/dev/null || cc -static -O2 -o /tmp/hi /tmp/hi.c
python3 - <<'PY'
import os, ctypes
libc = ctypes.CDLL(None, use_errno=True)
fd = libc.syscall(319, b"stage0", 0x0002)          # memfd_create(name, MFD_ALLOW_SEALING)
assert fd >= 0, ("memfd_create failed", ctypes.get_errno())
os.write(fd, open("/tmp/hi","rb").read())
os.fchmod(fd, 0o700)
rfd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)   # 只读重开，绕开 ETXTBSY
os.close(fd)
pid = os.fork()
if pid == 0:
    os.execve(f"/proc/self/fd/{rfd}", ["stage0"], {"PATH":"/usr/bin:/bin"})
os.waitpid(pid, 0)
PY
```

**失败分支**：ETXTBSY（errno 26）说明可写 fd 没关干净，`dup` 不算；EPERM 来自 seccomp/LSM，去查 audit 1326 的 `syscall` 字段；ENOEXEC 说明写入的字节不是合法 ELF 或架构不匹配（`readelf -h` 看 `Machine`）；子进程无输出但退出码 0，多半是 `printf` 缓冲未 flush，加 `fflush` 或写 stderr。

### Step 3 落地实际 payload 并控制 fd 生命周期

**目的**：把真实 ELF 送进内存并决定 fd 谁持有，直接决定取证方能不能 dump 回样本。

**命令**：

```bash
# 用 python 把 payload 灌进 memfd 后 execveat，父进程保留 fd 以便重复执行
python3 - <<'PY'
import os, ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
MFD_ALLOW_SEALING = 0x0002
payload = open(sys.argv[1] if len(sys.argv)>1 else "payload.elf","rb").read()
fd = libc.syscall(319, b"svc", MFD_ALLOW_SEALING)
os.write(fd, payload); os.fchmod(fd, 0o700)
libc.fcntl(fd, 1033, 0x0001|0x0002|0x0004)   # F_ADD_SEALS: SEAL|SHRINK|GROW，固定大小
rfd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY); os.close(fd)
argv = (ctypes.c_char_p*2)(b"svc", None)
envp = (ctypes.c_char_p*1)(None)
libc.execveat(rfd, b"", argv, envp, 0x1000)   # AT_EMPTY_PATH
print("execveat failed errno=", ctypes.get_errno())
PY
```

**失败分支**：seal 返回 EBUSY 说明有可写映射残留，去掉 `F_SEAL_WRITE` 只留 SHRINK/GROW；动态链接的 payload 报 ENOENT 是找不到 `PT_INTERP`（容器里常缺 `/lib64/ld-linux-x86-64.so.2`），改静态编译或自己带 loader；`execveat` 返回 EINVAL 多为 `flags` 不是 0x1000 或 pathname 不是空串。

### Step 4 观测面取证：同步抓 audit / tracepoint / proc

**目的**：确认这条路线在当前主机上到底留了什么，作为“能否被发现”的实证。

**命令**：

```bash
# 终端 A：规则与状态
auditctl -a always,exit -F arch=b64 -S memfd_create -k mfd
auditctl -a always,exit -F arch=b64 -S execveat -k mfd
auditctl -l | grep mfd; auditctl -s | grep -E 'enabled|backlog|lost'
# 终端 B：跑 Step 2/3 的样例
# 终端 C：关联记录
ausearch -k mfd -i | grep -E 'type=(SYSCALL|PATH|EXECVE)|exe=|name='
# 旁证
find /proc -maxdepth 2 -name exe -lname '*memfd*' 2>/dev/null
bpftrace -e 'tracepoint:syscalls:sys_enter_memfd_create { printf("%s %s\n", comm, str(args->uname)); }'
```

**失败分支**：`ausearch` 无结果先看 `auditctl -s` 的 `enabled`——0 表示审计关闭、2 表示规则已锁；`lost` 非 0 说明 backlog 溢出（`-b` 太小），要把 `-b 8192` 调大重测；bpftrace 报 `Could not resolve symbol` 改用 tracepoint 而不是 kprobe；容器内 audit 看不到宿主记录，属正常隔离，取证必须到主机侧。

### Step 5 检测侧复现与收尾

**目的**：把“攻击面”转成“检测面”，交付可复用的规则与预期字段，而不是只交一个能跑的 loader。

**命令**：

```bash
# 检测规则落盘（重启后仍生效）
cat >> /etc/audit/rules.d/50-memfd.rules <<'EOF'
-a always,exit -F arch=b64 -S memfd_create -k mfd_exec
-a always,exit -F arch=b64 -S execveat      -k mfd_exec
-w /proc/sys/kernel/yama/ptrace_scope -p wa -k ptrace_scope
EOF
augenrules --load 2>/dev/null || service auditd restart
# 回归验证：应能同时看到 memfd_create 与 execveat 两条 SYSCALL
ausearch -k mfd_exec -ts recent -i | head -40
# 清理实验残留（只清自己造的，别乱删系统文件）
rm -f /tmp/hi /tmp/hi.c
```

**失败分支**：`augenrules` 不存在（老发行版）改用 `auditctl -R /etc/audit/rules.d/50-memfd.rules`；写入 rules.d 报 `Operation not permitted` 说明审计规则已被 `-e 2` 锁定，需重启才能改——这本身是强检测信号，说明主机有意防篡改；`ausearch -ts recent` 语法在 audit 3.x 上要写成 `-ts recent` 可用，若报错改 `-ts today`。

## 常见变体与绕过

1. **O_TMPFILE 替代 memfd** → 适用条件：`memfd_create` 被 seccomp 拦但目录可写；与主线差异：inode 在真实文件系统，`/proc/<pid>/maps` 显示 `/#<inode> (deleted)`，且文件系统 journal 与 `debugfs` 可恢复残留。
2. **写入后 unlink 再执行** → 适用条件：任何可写目录；差异：audit PATH 记录保留原始文件名，`lsof +L1` 可看到未链接 inode，是最容易被取证的一条。
3. **`fexecve(3)` 而非手写 `execveat`** → 适用条件：glibc 环境、不想自己算寄存器；差异：glibc 可能回退到 `/proc/self/fd`，`hidepid=2` 或 `/proc` 缺失时表现为 ENOENT，且 audit 里出现的是 `execve` 而非 `execveat`。
4. **`/proc/self/fd/N` 直接 `execve`** → 适用条件：懒得写 syscall；差异：多出一次 `openat`，audit 里能看到该 open 的路径 `/proc/self/fd/N`，时间线更完整。
5. **`MFD_HUGETLB` 巨型页** → 适用条件：`/proc/sys/vm/nr_hugepages > 0` 或 THP 可用；差异：`st_size` 语义不同（按 huge page 取整），容量受限，但内容同样在内存且无路径。
6. **父进程持有 fd、子进程执行** → 适用条件：需要重复执行同一 payload；差异：父进程 fd 表长期暴露 payload，取证方 `dd` 一下就能拿到完整样本，隐蔽性反而更差。
7. **ptrace/`process_vm_writev` 注入** → 适用条件：同 uid 且 `ptrace_scope<=1`，或有 CAP_SYS_PTRACE；差异：完全没有 exec 事件，检测面转到 `ptrace` 审计（`-S ptrace`）与匿名 `r-xp` 映射，ES/EDR 若没订阅 ptrace 就是盲区。
8. **解释器内执行（`python3 -c`/`perl -e`）** → 适用条件：目标有解释器、payload 能重写成脚本；差异：无 memfd 无 exec，`exe` 仍是 `/usr/bin/python3`，检测要靠命令行长度、异常 `mmap` 与父子进程链。
9. **`memfd` + `dlopen` 加载 .so** → 适用条件：需要在不换进程的情况下加载代码；差异：`dlopen` 只能吃路径，必须 `/proc/self/fd/N`，`maps` 里出现 `/memfd:lib (deleted)` 的 `r-xp` 段，但没有 exec 事件。
10. **静态 musl 二进制** → 适用条件：容器缺 glibc 或 loader；差异：体积更小、无 `PT_INTERP`，`maps` 里没有 ld.so 条目，检测方少一个抓手，但 rust/musl 的 `__libc_start_main` 特征仍可被 YARA 命中。

## 工具与脚本模板

1. **strace**：跟踪 `-f -e trace=memfd_create,execveat,execve,openat`，加 `-yy` 把 fd 翻译成 `memfd:name`，是验证时序最快的手段。
2. **bpftrace**：一行 hook `tracepoint:syscalls:sys_enter_memfd_create`，打印 `comm` 与 `str(args->uname)`；加 `-c` 直接跟被测命令。
3. **auditctl / ausearch / aureport**：`-S memfd_create` 与 `-S execveat` 建规则，`ausearch -k <key> -i` 关联 `msg_id`；`aureport -f` 按文件出汇总。
4. **osquery**：`SELECT pid, path FROM process_memory_map WHERE path LIKE '%memfd%';` 以及 `SELECT * FROM process_open_files` 找未链接 inode。
5. **sysdig**：`sysdig -p '%proc.name %fd.name' evt.type=memfd_create`，与 Falco 规则共用事件源。
6. **tracee（Aqua）**：内置 `memfd_create` 事件，`tracee --events memfd_create,execveat --output json`，适合容器场景。
7. **sysmon for Linux**：以 eBPF 采集进程/文件事件，`sysmon -?` 确认当前版本实现的 EventID 子集（常见 1/3/5/11/23），可作轻量替代。
8. **gdb**：`catch syscall memfd_create` 与 `catch syscall execveat`，配合 `x/s $rdi` 读名字，用于逆向 loader。
9. **readelf / objdump**：`readelf -h -l -d` 看 `Machine`、`PT_INTERP`、`NEEDED`；`objdump -d` 确认入口点不是 0。
10. **seccomp-tools**：`seccomp-tools dump ./binary` 导出过滤规则，确认 319 是否在 allowlist；`seccomp-tools disasm` 读 BPF。
11. **lsof**：`lsof +L1` 找未链接但被持有的文件，`lsof -p <pid>` 看 `memfd` 项，作为 `ls -l /proc` 的补充。
12. **dd + sha256sum + strings**：从 `/proc/<pid>/fd/N` 直接 dump 内存样本并做哈希、查字符串，落成 IOC 前必做。
13. **fanotify 自测脚本**：用 `FAN_OPEN_EXEC` 监控挂载点，对 memfd 执行应无事件——用它证明“fanotify 看不到”，别只凭印象。

可复制的验证脚本（Python 3.8+，只用标准库；输入一个 ELF 路径，输出子进程的 `uid` 与 `/proc/self/exe`，用于确认整条链）：

```python
#!/usr/bin/env python3
# memfd_exec.py —— 把本地 ELF 写入 memfd 并 execveat(AT_EMPTY_PATH) 执行
# 输入: argv[1] = 待执行的 ELF 路径；输出: 子进程 stdout，失败时打印 errno 与符号名
# 依赖: Linux 3.19+（execveat）、glibc；不需要 root
import os, sys, ctypes, errno

NR = {"x86_64": (319, 322), "aarch64": (279, 281)}   # (memfd_create, execveat)
MACH = os.uname().machine
assert MACH in NR, f"unsupported arch {MACH}"
libc = ctypes.CDLL(None, use_errno=True)

MFD_ALLOW_SEALING = 0x0002
F_ADD_SEALS, F_SEAL_SEAL, F_SEAL_SHRINK, F_SEAL_GROW = 1033, 0x0001, 0x0002, 0x0004
AT_EMPTY_PATH = 0x1000

def memfd(name: bytes, flags: int) -> int:
    """优先用 glibc 导出的 memfd_create，老 libc 回落 syscall(2)"""
    fn = getattr(libc, "memfd_create", None)
    if fn is not None:
        fn.restype, fn.argtypes = ctypes.c_int, [ctypes.c_char_p, ctypes.c_uint]
        return fn(name, flags)
    return libc.syscall(NR[MACH][0], name, flags)

def cstr_array(items):
    """构造以 NULL 结尾的 char* 数组，供 execveat 使用"""
    arr = (ctypes.c_char_p * (len(items) + 1))()
    for i, s in enumerate(items):
        arr[i] = s
    arr[len(items)] = None
    return arr

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: memfd_exec.py <elf> [args...]", file=sys.stderr)
        return 2
    data = open(sys.argv[1], "rb").read()
    if data[:4] != b"\x7fELF":
        print("not an ELF file", file=sys.stderr)
        return 2

    fd = memfd(b"mfd_demo", MFD_ALLOW_SEALING)      # 不加 MFD_CLOEXEC，否则 exec 前就被关
    if fd < 0:
        e = ctypes.get_errno()
        print(f"memfd_create: {errno.errorcode.get(e)} ({e})", file=sys.stderr)
        return 1

    try:
        off = 0
        while off < len(data):                      # 大文件不要一次 write，短写要循环
            off += os.write(fd, data[off:off + 65536])
        os.fchmod(fd, 0o700)                        # umask 可能把默认权限压到 0600
        libc.fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW)
    except OSError as exc:
        print(f"write/seal: {exc}", file=sys.stderr)
        return 1

    # 关键：可写 fd 未关会让 exec 返回 ETXTBSY(26)；dup() 无效，必须新开只读描述
    rfd = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY)
    os.close(fd)

    argv = cstr_array([os.fsencode(a) for a in sys.argv[1:]])
    envp = cstr_array([os.fsencode(f"{k}={v}") for k, v in os.environ.items()])
    libc.execveat(ctypes.c_int(rfd), ctypes.c_char_p(b""), argv, envp,
                  ctypes.c_int(AT_EMPTY_PATH))
    e = ctypes.get_errno()                          # 只有失败才会走到这里
    print(f"execveat: {errno.errorcode.get(e)} ({e})", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())
```

运行后在目标进程里看 `readlink /proc/self/exe` 应为 `/memfd:mfd_demo (deleted)`；若仍显示脚本自身路径，说明 `execveat` 失败并打印了 errno，按上面的分支表逐条排除。

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 用 `dup` 而不是新开只读 fd | `execveat` 返回 ETXTBSY（26） | `python3 -c 'import os,errno;print(errno.errorcode[26])'` 对照，再改成 `open("/proc/self/fd/N", O_RDONLY)` 后重试 |
| 忘了 `fchmod` | EACCES，且 errno 不指明权限位 | `os.fstat(fd).st_mode` 打印，与 umask 一起看，补 `fchmod(0700)` |
| 先关 fd 再 `execve("/proc/self/fd/N")` | ENOENT，误以为是 seccomp | `ls -l /proc/self/fd` 确认 fd 已消失，改为先重开再关 |
| 认为 auditd 会给出 PATH 记录 | 只有 `name=(null)` | `ausearch -k mfd -i \| grep -E 'type=PATH\|name='` 实测 |
| 动态链接 payload 在精简容器里跑不起来 | ENOENT，报错指向 interpreter | `readelf -l payload \| grep INTERP`，缺 loader 就静态编译 |
| 以为 fanotify 能抓到 memfd 执行 | 监控端零事件，误判“没执行” | 写最小 fanotify 脚本挂 `FAN_OPEN_EXEC`，对比普通文件与 memfd 两种执行 |
| 把 seccomp 的 EPERM 当成 LSM 拦截 | audit 里出现 1326 记录 | `ausearch -m SECCOMP -i` 看 `syscall=`，再到 `/proc/<pid>/status` 看 `Seccomp:` |
| `hidepid=2` 下跨用户读 fd 失败 | EACCES，`/proc/<pid>/fd` 列不出来 | `mount \| grep ' /proc '`，从主机 PID 命名空间或有 CAP_SYS_PTRACE 的环境重取 |
| 清掉 fd 以为可以灭迹 | `(deleted)` 只是链接名，audit 早已落盘 | 执行后立刻 `ausearch -ts recent -k mfd`，确认记录不可撤回 |
| 把 `st_nlink=0` 当唯一判据 | `/dev/shm` 下 unlink 后同样是 0 | 同时看 `st_dev` 与 `readlink`，memfd 的 dev 不对应任何可见 tmpfs |

## 进阶方向

1. **内核源码路径**：`mm/memfd.c`（memfd 主体，早期在 `mm/shmem.c`）、`fs/exec.c` 的 `do_open_execat` 与 `deny_write_access`、`fs/open.c` 的 `build_open_flags`（`AT_EMPTY_PATH` 处理），读完能把本文每条失败分支对到具体返回码。
2. **内存取证**：memfd 的页在 page cache 与进程页表里都有副本，`volatility3` 的 Linux 插件与 `strings` 扫描能从内存 dump 里恢复完整 ELF（找 `\x7fELF` 头 + `PT_LOAD` 自检），练习“执行完即无痕”的反面。
3. **eBPF LSM 检测**：`security_bprm_check` 与 `security_mmap_file` 两个钩子比 syscall tracepoint 更难绕，值得写一个最小 LSM 记录 `bprm->file` 是否来自 shmem，并与 audit 事件做字段对照。
4. **容器运行时演进**：对比 Docker/containerd/CRI-O 默认 seccomp profile 中 `memfd_create` 的取舍，以及 gVisor/Kata 对匿名内存执行的模拟差异，判断“换运行时”是否等于“换检测面”。
5. **完整性度量**：IMA 的 `measure func=FILE_CHECK` 依赖路径解析，memfd 无路径会导致“执行但不被度量”，这是审计盲区的根因，值得用 `ima-ng` 模板实测并把结论写进检测基线。

## 参考来源

- [memfd_create(2) — Linux manual page](https://man7.org/linux/man-pages/man2/memfd_create.2.html) （访问于 2026-12-13）
- [execveat(2) — Linux manual page](https://man7.org/linux/man-pages/man2/execveat.2.html) （访问于 2026-12-13）
- [fexecve(3) — Linux manual page](https://man7.org/linux/man-pages/man3/fexecve.3.html) （访问于 2026-12-13）
- [fcntl(2) — F_ADD_SEALS / F_SEAL_* 定义](https://man7.org/linux/man-pages/man2/fcntl.2.html) （访问于 2026-12-13）
- [proc(5) — /proc/pid/fd、hidepid 与 /proc/pid/exe](https://man7.org/linux/man-pages/man5/proc.5.html) （访问于 2026-12-13）
- [tmpfs 文档 — memfd 的 shmem 后端](https://www.kernel.org/doc/html/latest/filesystems/tmpfs.html) （访问于 2026-12-13）
- [auditctl(8) — 规则语法与 -S/-F/-k](https://man7.org/linux/man-pages/man8/auditctl.8.html) （访问于 2026-12-13）
- [linux-audit/audit-userspace — syscall 名称表与 ausearch](https://github.com/linux-audit/audit-userspace) （访问于 2026-12-13）
- [aquasecurity/tracee — memfd_create 事件实现](https://github.com/aquasecurity/tracee) （访问于 2026-12-13）
