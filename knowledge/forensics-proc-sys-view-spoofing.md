---
title: "CTF Forensics - /proc 与 /sys 视图伪造"
categories: ["forensics"]
topics:
  - "readdir 链与 filldir64 的劫持点"
  - "fd、task、mounts 三类目录项的过滤语义"
  - "syscall 与 netlink sock_diag 的独立实现"
  - "cgroup 与 namespace 的残留锚点"
  - "用户态 LD_PRELOAD 伪装的生效边界"
signals:
  - "`ls /proc` 缺少某 pid 而 `stat /proc/<pid>/status` 成功"
  - "`/proc/self/mountinfo` 条数少于 `/proc/1/mountinfo`，且 `findmnt` 与二者都不一致"
  - "`/proc/<pid>/fd` 列为空但 `/proc/<pid>/fdinfo/<n>` 可读"
  - "`ss -e` 显示 inode 而 `ss -p` 无进程，`/proc/net/tcp` 该 inode 也在"
  - "`/sys/fs/cgroup/.../cgroup.procs` 里有 pid，而 `/proc/<pid>` 打不开"
  - "`getdents64` 返回的 `d_reclen` 不是 8 的倍数，或 `d_name` 里出现内嵌 NUL"
  - "`/proc/<pid>/status` 的 `Threads:` 大于 `/proc/<pid>/task` 的条目数"
  - "`/etc/ld.so.preload` 的 mtime 晚于已安装软件包的最后更新时间"
load_when: "同一目录或同一 pid 的列表、按名访问、链接读取三种视角互相矛盾时，用本文区分是 readdir 层过滤、用户态 preload 伪装还是 namespace/hidepid 造成的视角差异"
---

# CTF Forensics - /proc 与 /sys 视图伪造
> **适用版本**：Linux 4.7–6.12（`iterate_shared` 之后的目录迭代接口）；sysfs 自 3.14 起经 kernfs 渲染；cgroup v2 参照 systemd 247+ 的 unified 默认
> **最后更新**：2026-12-14
> **覆盖**：`getdents64` 原始流判读、`filldir64` 与 per-fs `iterate_shared` 的过滤点、fd/task/mounts 对账、`sock_diag` 与 seq_file 交叉、cgroup 与 NSpid 锚点
> **参考**：man7 的 getdents(2)、proc(5)、namespaces(7)、cgroups(7)，以及 kernel.org 的 proc 文档
> **边界**：`misc-linux-ldpreload-rootkit` 讲用户态 preload 的注入与 hook 实现，`forensics-linux-memory` 讲镜像层取证；本文只处理「视图被改后如何用另一条实现路径反证」，不展开两文的注入细节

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
| `ls` 少一条，`stat` 却成功 | 过滤发生在 readdir 层，`lookup` 路径未动 | `stat /proc/<pid>/status` |
| `ls` 成功但 `open` 报 `ENOENT` | 方向相反的缺口：目录项来自缓存或被伪造，实际 lookup 失败 | `strace -e openat ls /proc` |
| `d_reclen` 非 8 倍数或 `d_name` 内嵌 NUL | 缓冲区被用户态改写，内核不会产生这种字节 | 解析原始 getdents 流 |
| `Threads:` 大于 `task/` 条目数 | `proc_task_readdir` 被过滤，`signal->nr_threads` 仍真实 | 对比 `/proc/<pid>/task` 与 status |
| `fd` 空而 `fdinfo` 可读 | `proc_fd_readdir` 与 `proc_fdinfo` 是两条 `proc_ops` | `ls /proc/<pid>/fdinfo` |
| `mountinfo` 与 `mounts` 条数不等 | 两者格式不同但来源同一（`/proc/<pid>/mountinfo` 与 `mounts` 都读 `nsproxy->mnt_ns`），差异即篡改 | `findmnt --list` |
| `ss -p` 全部缺进程而 `ss -e` 有 inode | `ss -p` 依赖扫 `/proc/*/fd` 做 inode→pid，fd 面被过滤 | `ss -e -tnp` |
| `/sys/module` 条目少于 `/proc/modules` | sysfs 走 kernfs，模块链走 list_head，两套渲染器 | `ls /sys/module` |
| `NSpid` 行有 2+ 层而 `ps -o pid` 只有 1 层 | 处在嵌套 pid namespace，不是隐藏 | `cat /proc/1/status \| grep NSpid` |
| `cgroup.procs` 有 pid 而 `/proc/<pid>` 不存在 | pid 已被回收/或 /proc 被过滤；cgroup 的 `cgroup.events` 可判存活 | `cat .../cgroup.events` |

所有判据背后是同一个结构性事实：**内核为同一对象提供了多条互不共享代码的呈现路径**（list_head 枚举、`seq_file`、`kernfs`、`sock_diag`、`cgroupfs`），伪造一条就会在另一条上露出来。

## 核心知识点

### readdir 链：从 `getdents64` 到 `filldir64`

调用链固定为四段，任一段都可挂：

1. 用户态 `getdents64(2)`，syscall 号 x86_64 为 217；
2. `ksys_getdents64()` 分配 `struct getdents_callback64`，设置 `ctx.actor = filldir64`；
3. `iterate_dir(file, &ctx)` 取 `inode_lock_shared()`，调 `file->f_op->iterate_shared`（4.7 起；此前是 `iterate`，独占锁）；
4. per-fs 的 readdir（`proc_pid_readdir`、`ext4_readdir`、`kernfs_fop_readdir`）逐个 `dir_emit()`，最终落到 `filldir64()` 把一条 `struct linux_dirent64` 写进用户缓冲。

`struct linux_dirent64` 的头 19 字节是 `u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type`，`d_name` 从第 19 字节开始，`d_reclen` 按 `ALIGN(19 + namelen + 1, 8)` 计算——**所以合法值的 `d_reclen` 一定是 8 的倍数，且最小 24**。这条恒等式是检测改写的最硬判据，比数条目数可靠得多。

`filldir64` 的返回值语义要分清：返回 0 表示继续，非 0 表示「缓冲已满、停止」，`iterate_dir` 会把它翻译成「本次读到的字节数」。把返回值改成负数会让 `getdents64` 直接返回 `EINVAL`，用户态 `ls` 报 `Reading directory ...: Invalid argument`——这是一个自曝式失败，成熟样本不会这么干。

### 三类目录项与各自的过滤点

- **fd 面**：`/proc/<pid>/fd` 由 `proc_fd_readdir` 生成，条目是 `struct proc_fdinfo`；`/proc/<pid>/fd/<n>` 的 `readlink` 走 `proc_fd_link`；`/proc/<pid>/fdinfo/<n>` 是独立的 `proc_fdinfo_operations`。过滤 `readdir` 只让人看不见，`readlink` 和 `fdinfo` 都还能命中——**三条路径里只要留下两条，就能反推被藏的那个 fd 号**（fd 号是连续的整数，缺号即线索）。
- **task 面**：`/proc/<pid>/task` 用 `proc_task_readdir` 列线程，`/proc/<pid>/status` 的 `Threads:` 取自 `signal->nr_threads`，`/proc/<pid>/stat` 的第 20 个字段是 `num_threads`。三处数字不一致即说明有一条被改；线程组里被摘链的线程仍会参与调度，`/proc/<tid>/status` 用 tid 直访可以命中。
- **mounts 面**：`/proc/<pid>/mountinfo` 每行 7 个固定字段加若干可选字段（`shared:`、`master:`、`propagate_from:`、`unbindable`），第 1 个是 `mnt_id`；`/proc/<pid>/mounts` 只有 6 个字段且没有 `mnt_id`；`/proc/<pid>/mountstats` 是另一套。`/etc/mtab` 在新系统上通常是指向 `/proc/self/mounts` 的符号链接，一旦被换成静态文件，就会与 `findmnt`（读 mountinfo）系统性不一致。

### syscall 与 netlink：socket 的两套实现

`/proc/net/tcp` 系列是 `seq_file`：`tcp4_seq_show` 从 `tcp_hashinfo` 的 established 哈希桶逐条打印，字段是十六进制文本，最后一列是 inode。`ss` 走 `NETLINK_SOCK_DIAG`（family 4），内核侧 `inet_diag_dump_icsk` 遍历同一批哈希，返回的是 `struct inet_diag_msg` 二进制。两者**遍历同一数据结构但序列化代码完全不同**，所以：

- 只改 `tcp4_seq_show`：`/proc/net/tcp` 干净，`ss` 照旧能看到；
- 只改 diag handler：`ss` 空，`/proc/net/tcp` 照旧；
- 要想两边一致，必须同时挂两处，成本翻倍且引入两套 hook 的时序差异。

inode 是这条对账线的锚：`socket` 的 inode 号在 `/proc/net/tcp` 末列、`ss -e` 的 `ino:`、`/proc/<pid>/fd` 的 `socket:[<ino>]` 三处出现。`ss -p` 之所以能显示进程，是因为它扫 `/proc/*/fd` 建 inode→pid 的映射——fd 面被过滤时，`ss -p` 会「有 socket 无主」，这是一个非常典型的组合缺口。

### cgroup 与 namespace 的残留锚点

- `cgroup.procs` 由 `cgroup_procs_show` 打印 `task_tgid_vnr()`，是**独立于 `/proc` readdir** 的枚举；`cgroup.threads` 才是线程粒度，两者别混用。`cgroup.events` 的 `populated 0/1` 反映「该 cgroup 下还有没有 task」，可以直接证明进程是否存活，即使 `/proc` 里看不见。
- `/proc/<pid>/cgroup` 在 v2 只有一行 `0::/path`；在 v1 是「层级id:控制器列表:路径」多行。判据形态完全不同，先看挂载的 fs 类型（`stat -f -c %T /sys/fs/cgroup`）再选判据。
- `NSpid:` 行只在存在嵌套 pid namespace 时出现，值从 init ns 逐层到当前 ns。三个值代表三层：宿主 pid、外层容器 pid、内层容器 pid。**它是把「容器内 pid」翻译成「宿主 pid」的唯一无歧义锚**，比 `ps` 的猜测可靠。
- `/proc/<pid>/ns/pid` 的 `readlink` 给出 `pid:[4026531836]` 形式的 inode 号，同一 namespace 的所有进程共享该号；跨采集点比对 inode 号即可判断「两个进程是否在同一 ns」，不需要依赖任何 pid 数字。

### 用户态伪装：LD_PRELOAD 的生效边界

`LD_PRELOAD` 只能改变**动态链接进程**的库函数行为，边界很清晰：

- 只影响调用被 hook 符号的进程。`ls`、`ps`、`ss` 都动态链接 glibc，会被改；`busybox` 静态编译、Go 写的工具（`crictl`、`falco`）不经过 glibc 的 `readdir`，不受影响。
- 直接发 syscall（`syscall(SYS_getdents64, ...)`）绕开整个 libc 层。
- setuid 二进制在 `AT_SECURE` 下**忽略** `LD_PRELOAD`（`secure-execution mode`），所以用 `/usr/bin/sudo` 这类程序看目录往往能看到真相。
- 痕迹：`/proc/<pid>/maps` 会列出被 preload 的 `.so` 路径；`/etc/ld.so.preload` 是全系统生效的落点，其 `mtime`/`ctime` 与包管理回执（`dpkg -S`、`rpm -V`）对不上就是改过的证据；`ld.so.cache` 的 mtime 也会被 `ldconfig` 或手工改动刷新。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| `getdents(2)` 老 ABI | 只在 32 位 compat 路径上被使用，glibc 在 64 位下走 `getdents64` | 只挂 `getdents` 的老样本对现代发行版完全无效 |
| `iterate` → `iterate_shared`（4.7，2016） | 目录迭代从独占锁改为共享锁，函数指针换名 | 4.7 前写死的偏移与符号名全部失效 |
| `filldir` / `filldir64` 并存 | `filldir` 服务 32 位 compat，`filldir64` 服务 64 位 | 只挂 `filldir` 会漏掉全部 64 位进程，是常见半成品特征 |
| sysfs 经 kernfs（3.14+） | `/sys` 的 readdir 统一由 `kernfs_fop_readdir` 提供 | 改「各子系统自己的 readdir」的写法早已无效 |
| `mountinfo`（2.6.26+） | 带 `mnt_id`/`parent_id`，可发现「挂载被隐藏」 | `/etc/mtab` 成了符号链接，静态副本反而成为破绽 |
| cgroup v2 unified（systemd 247+ 默认） | `/proc/<pid>/cgroup` 只剩 `0::` 一行 | v1 时代的「按控制器多行比对」判据在主流发行版上失效 |
| `hidepid=` 挂载选项（3.3+） | 非 root 看不到他人 pid，`stat` 同样失败 | 与 hook 的判别点：`stat` 是否也失败 |
| `prctl(PR_SET_MM)`（`CONFIG_CHECKPOINT_RESTORE`） | 可改 `comm`/`argv` 区域，`PR_SET_MM_ARG_START` 需 `CAP_SYS_RESOURCE` | 仍在，但只影响 `cmdline`；`/proc/<pid>/stat` 的 `comm` 在括号内，需另改 |

## 攻击链与解题流程

### Step 1：抓一次未经用户态缓冲的目录流

**目的**：跳过 `readdir(3)` 的 32KB 缓冲，直接看内核写进用户缓冲的字节，判断有没有人改过 `d_reclen`/`d_off`/`d_name`。

**命令**：

```bash
python3 - <<'PY'
import ctypes, os, struct
libc = ctypes.CDLL("libc.so.6", use_errno=True)
fd = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY)
buf = ctypes.create_string_buffer(65536)
n = libc.getdents64(fd, buf, 65536)
raw = buf.raw[:n]; off = 0
while off + 19 <= n:
    ino, doff, reclen, dtype = struct.unpack_from("<QqHB", raw, off)
    name = raw[off+19:off+reclen].split(b"\0", 1)[0]
    print(f"{ino:>8} {doff:>10} reclen={reclen:<4} type={dtype} {name.decode(errors='replace')}")
    off += reclen
PY
```

**失败分支**：`n < 0` 时 `ctypes.get_errno()` 给出 `EINVAL`，说明 `reclen` 或返回长度被改坏（这本身就是结论）；`/proc` 在容器里是独立挂载点时条目会很少，属正常；不带 `O_DIRECTORY` 打开会得到 `ENOTDIR`。

### Step 2：按名访问反证

**目的**：readdir 只是「列举」，`lookup` 是另一套代码。按名能打开就说明对象存在，缺口在列举侧。

**命令**：

```bash
pid=$(awk '{print $1}' /proc/self/stat)   # 先用自证 pid
for i in $(seq 1 "$(cat /proc/sys/kernel/ns_last_pid)"); do
  [ -r "/proc/$i/status" ] && ! ls -d "/proc/$i" >/dev/null 2>&1 && echo "hidden: $i"
done
python3 -c 'import os; print(os.stat("/proc/1/root/proc").st_ino)'   # 从 init ns 侧再列一次
```

**失败分支**：`/proc/<pid>/root` 需要 `CAP_SYS_PTRACE` 或同 uid，否则 `EACCES`——换用 `nsenter -t 1 -p ls /proc`（同样需要权限）；`ns_last_pid` 在容器内是命名空间内的值，不能直接与宿主 pid 比。

### Step 3：fd、task、mounts 三处对账

**目的**：把「同一对象的多条呈现路径」逐对比较，定位被改的那一条。

**命令**：

```bash
p=$$; ls -l /proc/$p/fd | wc -l; ls /proc/$p/fdinfo | wc -l
grep '^Threads:' /proc/$p/status; ls /proc/$p/task | wc -l
grep -c . /proc/self/mountinfo; grep -c . /proc/self/mounts; findmnt --list | wc -l
readlink /etc/mtab; stat -c '%N %y' /etc/mtab
```

**失败分支**：`fdinfo` 条目数天然可以少于 `fd`（部分 fd 无 fdinfo，如 `cwd`/`root` 不在 fd 目录里），差 1–2 条属正常，差很多才可疑；`mounts` 比 `mountinfo` 少若干行是正常的——`mounts` 会省略部分伪文件系统与 `mnt_id`，比较时先按挂载点集合去重。

### Step 4：socket 两路交叉并回溯 inode

**目的**：用 `sock_diag` 与 `seq_file` 两套实现互证，再用 inode 把人找回来。

**命令**：

```bash
ss -e -tan | awk 'NR>1{print $NF}' | sort -u > /tmp/ss_ino.txt
awk 'NR>1{print $NF}' /proc/net/tcp | sort -u > /tmp/proc_ino.txt
diff /tmp/ss_ino.txt /tmp/proc_ino.txt | head
for p in /proc/[0-9]*; do ls -l "$p/fd" 2>/dev/null | grep -o 'socket:\[[0-9]*\]'; done | sort -u
```

**失败分支**：`ss -e` 的 inode 在部分版本是 `ino:` 前缀而非末列，先 `ss -e -tan | head -1` 看表头；容器内 `/proc/net/tcp` 只显示当前 netns，宿主侧需 `nsenter -t 1 -n`；非 root 时 `ss -p` 无进程属权限问题而非篡改。

### Step 5：cgroup 与 namespace 定锚，再落到镜像

**目的**：用 cgroup 的独立枚举与 NSpid 把「看不见」翻译成「存在但被过滤」，并在镜像上复核数量。

**命令**：

```bash
stat -f -c %T /sys/fs/cgroup
grep -c . /sys/fs/cgroup/system.slice/cgroup.procs
cat /sys/fs/cgroup/system.slice/cgroup.events
for p in /proc/[0-9]*; do awk '/^NSpid:/{print FILENAME, $0}' "$p/status" 2>/dev/null; done | head
python3 -m volatility3 -f mem.raw linux.proc.Maps
```

**失败分支**：`/sys/fs/cgroup` 未挂载（精简容器常见）时改用 `/proc/1/cgroup` 与 `systemd-cgls`；`cgroup.events` 在 v1 不存在，v1 看 `tasks` 文件是否为空；镜像侧插件名随 volatility3 版本变化，缺插件时退化为 `linux.pslist` 与字符串扫描。

## 常见变体与绕过

1. **按 `d_name` 前缀过滤**：只吞掉以特定前缀开头的条目，其余原样；`ls` 看起来「少了几个」，条目数变化但不破坏 reclen 恒等式，只能靠「应到未到」的对象名反推。
2. **改 `d_reclen` 让条目粘连**：把一条的 `reclen` 撑到覆盖下一条，消费方按 reclen 前进就会整段跳过。破绽是 reclen 不再等于 `ALIGN(19+namelen+1, 8)`，用 Step 1 的解析一比就露。
3. **改 `d_off` 跳段**：不动数据，只把 `d_off` 往后挪，`seekdir`/`telldir` 语义被破坏；`ls -U`（不排序、按目录顺序）会跳过整段，而 `ls` 因为重排可能看不出来。
4. **按调用者身份决定行为**：在 hook 里读 `current_cred()`，只对非 root 或非特定 `comm`（如 `ls`、`ps`）过滤；取证时用 root + 陌生工具名往往能看到全量，这本身是可利用的旁路。
5. **hook `proc_pid_readdir` 的 seq_file 而不碰 `filldir64`**：影响面更大（同时改掉 `/proc` 的 `ls` 与部分 `/proc/*/fd` 渲染），但会让 `proc` 的实现版本暴露——不同内核对 `proc_pid_readdir` 的签名不同，挂错直接 panic。
6. **只改 `/proc/<pid>/cmdline`**：把 argv 区域清零，`ps` 显示空命令；`/proc/<pid>/stat` 括号里的 `comm`、`/proc/<pid>/exe`、`/proc/<pid>/maps` 的映射路径都还是真名。
7. **替换 `/etc/mtab` 为静态文件**：`mount` 命令读它，`findmnt` 读 `mountinfo`，`/proc/mounts` 又是第三条；三份不一致时，`mnt_id` 只存在于 `mountinfo`，静态副本根本无法伪造该字段。
8. **sysfs 单层过滤**：只在 `kernfs` 层按 dentry 名跳过 `/sys/module` 下的某目录，`/proc/modules` 未动；两边一对比即暴露，且 `/sys/module/<name>/sections/.text` 用绝对路径仍可读。
9. **`LD_PRELOAD` 只 hook `readdir64`**：影响 `ls`/`find`，但 `find` 在部分版本用 `fts(3)` 走 `readdir`，`busybox ls` 完全不受影响；静态工具是最省事的对照。
10. **清 `/proc/*/fd` 的链接目标而非条目**：`ls -l` 显示 `socket:[?]` 或 `pipe:[?]`，条目数正确、reclen 正确，只有 `readlink` 结果被换；此时 `fdinfo` 与 `ss` 的 inode 会对不上。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读性 | 备注 |
| --- | --- | --- | --- |
| `ls -U` / `find` | 按目录顺序列举 | 只读 | `-U` 不做排序，能暴露 `d_off` 改动 |
| 自写 `getdents64` 解析 | 看原始字节 | 只读 | 本文 Step 1 |
| `stat` / `openat` | 按名反证 | 只读 | 与 readdir 不同源 |
| `strace -e trace=getdents64,openat` | 观察 syscall 层行为 | 只读 | 用 `ptrace`，不受用户态 hook 影响 |
| `ss -e -tanp` | `sock_diag` 路径 | 只读 | 需 `CAP_NET_ADMIN` 才显示进程 |
| `cat /proc/net/tcp` | `seq_file` 路径 | 只读 | 与 `ss` 对账 |
| `lsof -i -n -P` | 扫 `/proc/*/fd` 建立 inode→pid | 只读 | 受 fd 面过滤影响 |
| `findmnt --list` | 读 `mountinfo` | 只读 | 与 `/etc/mtab` 对比 |
| `nsenter -t 1 -p/-n` | 换 namespace 视角 | 需权限 | 需 `CAP_SYS_ADMIN` |
| `lsns` | 列 namespace 与成员数 | 只读 | 交叉验证 NSpid |
| `systemd-cgls` | cgroup 树与成员 | 只读 | 独立于 `/proc` 枚举 |
| `busybox`（静态） | 绕过 `LD_PRELOAD` | 只读 | 最便宜的对照工具 |
| `volatility3 linux.proc.Maps` | 镜像侧进程与映射 | 只读 | 需符号 |

下面这段脚本只读运行，把 Step 1 的原始流解析成结构，并做三项自洽性检查（`reclen` 对齐、`d_off` 单调、`d_name` 合法）：

```python
#!/usr/bin/env python3
# 只读：解析 /proc 的原始 getdents64 流，检查内核不该产生的字节形态
# 不写文件、不修改任何系统状态
import ctypes
import os
import struct
import sys

HDR = 19          # linux_dirent64 固定头：u64 ino + s64 off + u16 reclen + u8 type
MIN_RECLEN = 24   # ALIGN(19 + 1 + 1, 8)


def raw_dirents(path):
    """直接调 getdents64，绕过 libc 的 readdir 缓冲"""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        buf = ctypes.create_string_buffer(65536)
        n = libc.getdents64(fd, buf, 65536)
        if n < 0:
            errno = ctypes.get_errno()
            raise OSError(errno, os.strerror(errno))
        return buf.raw[:n]
    finally:
        os.close(fd)


def main(target="/proc"):
    try:
        data = raw_dirents(target)
    except OSError as exc:
        print(f"[!] getdents64 失败：{exc}", file=sys.stderr)
        return 2

    off, prev_off, names = 0, -1, []
    bad_reclen, bad_order, bad_name = [], [], []
    while off + HDR <= len(data):
        ino, doff, reclen, dtype = struct.unpack_from("<QqHB", data, off)
        name = data[off + HDR:off + reclen].split(b"\0", 1)[0]
        # 检查 1：reclen 必须是 8 的倍数且不小于 24
        if reclen < MIN_RECLEN or reclen % 8 != 0:
            bad_reclen.append((off, reclen, name[:32]))
        # 检查 2：d_off 应当递增（内核用它做续读游标）
        if doff <= prev_off:
            bad_order.append((off, prev_off, doff, name[:32]))
        prev_off = doff
        # 检查 3：名字里不能有内嵌 NUL，也不该为空
        if not name or b"\0" in data[off + HDR:off + reclen].rstrip(b"\0"):
            bad_name.append((off, name[:32]))
        names.append(name)
        off += reclen

    print(f"[*] 目标={target} 字节={len(data)} 条目={len(names)} 解析结束偏移={off}")
    print(f"[*] reclen 异常 = {len(bad_reclen)}，d_off 非递增 = {len(bad_order)}，名字异常 = {len(bad_name)}")
    for tag, items in (("reclen", bad_reclen), ("d_off", bad_order), ("name", bad_name)):
        for it in items[:5]:
            print(f"[!] {tag} 异常：{it}")
    # 数字条目（pid）的连续性只在 /proc 上才有意义，其他目录跳过
    pids = sorted(int(x) for x in names if x.isdigit())
    if pids:
        gaps = [(a, b) for a, b in zip(pids, pids[1:]) if b - a > 1]
        print(f"[*] pid 条目 {len(pids)} 个，最大 {pids[-1]}，跳号段 {len(gaps)} 处")
    return 0 if not (bad_reclen or bad_order or bad_name) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/proc"))
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `hidepid=2` 当过滤 hook | 非 root 看不到 pid，条目少 | `findmnt -no OPTIONS /proc` 看 `hidepid=`；root 重跑 |
| 把 pid namespace 当缺失 | 容器内 `/proc` 只有几条 | `grep NSpid /proc/1/status` 有 2 层即 ns |
| 用 `ls` 判断条目数 | `ls` 会过滤掉 `.`/`..` 且可能排序 | 用 `ls -U -a` 或原始 getdents 流 |
| 把 `mounts` 少行当篡改 | `mounts` 本来就省略部分挂载 | 按挂载点集合比，不按行数比 |
| 把 `fdinfo` 少条目当过滤 | 部分 fd 无对应 fdinfo | 差 1–2 条正常，差成比例才可疑 |
| 把 `ss -p` 空当 socket 隐藏 | 非 root 缺 `CAP_NET_ADMIN` | `ss -e` 有 inode 就说明 diag 路径通 |
| 把 `LD_PRELOAD` 当全系统生效 | 静态工具、setuid 程序看不到效果 | 用 `busybox ls` 对照，看 `/proc/<pid>/maps` |
| 把 `cgroup.procs` 空当进程已退出 | 进程可能只是被迁到子 cgroup | `cgroup.events` 的 `populated` 与 `nr_descendants` |

判断顺序建议写死成三步：**先确认是不是视角问题（ns/hidepid/权限）→ 再确认是不是列举层（原始 getdents 流）→ 最后才怀疑内核 hook**。反过来先怀疑 hook，会在容器或加固挂载选项上浪费大量时间。

## 进阶方向

1. **`d_off` 与 `telldir` 的语义破坏程度**：`d_off` 被改后 `seekdir`/`rewinddir` 的行为在 glibc 与 musl 上差异如何，是否会造成「读两遍结果不同」（未验证）。
2. **`open_by_handle_at` 与 `name_to_handle_at`**：用文件句柄绕过列举直接打开，需要 `CAP_DAC_READ_SEARCH`，是区分「列举缺口」与「访问缺口」的干净手段。
3. **kernfs 层的过滤粒度**：`kernfs_fop_readdir` 与 `kernfs_dop_revalidate` 的关系，缓存的有效 dentry 是否会让过滤失效（未验证）。
4. **`/proc/net/*` 在 netns 切换时的缓存**：`seq_file` 的 `seq_open`/`single_open` 是否保留上次游标，影响「过滤后能否读到尾部」。
5. **`LD_AUDIT` 与 `glibc` 的 `readdir` 缓冲**：audit 库能否在 `readdir` 缓冲层做更隐蔽的改写，以及 `LD_AUDIT` 在 setuid 下的行为。
6. **镜像里恢复被过滤的 dirent**：page cache 中的目录页可能保留改写前的字节，能否作为「改写前」的证据（未验证）。

## 参考来源

- [getdents(2) — Linux manual page](https://man7.org/linux/man-pages/man2/getdents.2.html) （访问于 2026-12-14）
- [proc(5) — Linux manual page](https://man7.org/linux/man-pages/man5/proc.5.html) （访问于 2026-12-14）
- [namespaces(7) — Linux manual page](https://man7.org/linux/man-pages/man7/namespaces.7.html) （访问于 2026-12-14）
- [cgroups(7) — Linux manual page](https://man7.org/linux/man-pages/man7/cgroups.7.html) （访问于 2026-12-14）
- [readdir(3) — Linux manual page](https://man7.org/linux/man-pages/man3/readdir.3.html) （访问于 2026-12-14）
- [ss(8) — Linux manual page](https://man7.org/linux/man-pages/man8/ss.8.html) （访问于 2026-12-14）
- [The /proc Filesystem — kernel.org](https://docs.kernel.org/filesystems/proc.html) （访问于 2026-12-14）
- [fs/readdir.c — elixir.bootlin.com](https://elixir.bootlin.com/linux/latest/source/fs/readdir.c) （访问于 2026-12-14）
- [volatility3 — Volatility Foundation](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
