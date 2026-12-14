---
title: "CTF Pwn - memfd_create 与 fexecve"
categories: ["pwn"]
topics:
  - "memfd 匿名文件与 MFD_* flag 语义"
  - "fexecve/execveat(AT_EMPTY_PATH) 执行路径"
  - "无文件执行的痕迹面与 argv/comm 异常"
  - "MFD_NOEXEC_SEAL 与 vm.memfd_noexec 分层"
  - "两阶段 ELF 装载与 seccomp 白名单约束"
signals:
  - "/proc/<pid>/exe 指向 /memfd:name (deleted)"
  - "磁盘上找不到与进程映像对应的可执行文件"
  - "filter 放行 memfd_create/execveat 却封 execve"
  - "fexecve 返回 ENOENT 且 fd 带 FD_CLOEXEC"
  - "memfd_create 返回 EPERM（vm.memfd_noexec=2）"
  - "maps 出现 /memfd: 且权限列为 r-xp"
  - "argv[0] 与 /proc/pid/comm 不一致"
  - "stage2 由上游现场拼装，无落盘文件"
load_when: "目标出现 memfd 匿名文件、fexecve/execveat 无文件执行、/proc/pid/exe 显示 (deleted)，或只有 write/mmap 原语需要现场拼装 ELF 并执行时加载本文"
---

# CTF Pwn - memfd_create 与 fexecve

> **适用版本**：Linux 3.17+（memfd_create）、3.19+（execveat）、glibc ≥2.27（fexecve 改走 execveat）、6.3+（MFD_EXEC/MFD_NOEXEC_SEAL 与 vm.memfd_noexec）
> **最后更新**：2026-12-14
> **覆盖**：从匿名文件创建、stage2 ELF 现场拼装到 fexecve/execveat 无文件执行的完整链路，含策略分层、痕迹面与受限环境回退
> **参考**：man-pages memfd_create(2)/fexecve(3)、内核 userspace-api/mfd_noexec、LWN memfd noexec 讨论
> **边界**：只处理「匿名文件 → 执行」这一条链；memfd_secret/shm_open 类载体见 `pwn-memfd-fexecve.md`，受限 IO 装载见 `pwn-kernel-pipe-vmsplice.md`，权限翻转与自映射执行见 `pwn-wx-two-step.md`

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

先确定「是不是 memfd」「能不能执行」「执行后还剩什么痕迹」三个问题，再决定要不要打这条路。

| 观察到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| `readlink /proc/<pid>/exe` 输出 `/memfd:xxx (deleted)` | 进程映像来自匿名 inode，磁盘无对应文件 | 抓 `/proc/<pid>/maps` 中 `r-xp /memfd:` 段与 fd 表 |
| `ls -l /proc/<pid>/exe` 有 `x` 位但 `stat` 找不到磁盘 inode | 典型的 memfd 执行结果 | 用 `ls -l /proc/<pid>/fd` 找父进程遗留的 fd |
| 目标目录干净，进程却已跑完 stage2 | 两阶段装载：stage1 落地即抹除 | 查 socket/管道对端与父进程残留 fd |
| `fexecve` 返回 `-1/ENOENT` | fd 带 `FD_CLOEXEC` 且目标是 `#!` 脚本 | 改成 ELF，或去掉 CLOEXEC（见 man-pages BUGS） |
| `fexecve` 返回 `-1/ENOSYS` | 内核无 `execveat` 且 `/proc` 不可用 | 核内核版本与 `/proc` 挂载；改 `O_TMPFILE` 路线 |
| `memfd_create` 返回 `-1/EPERM` | `vm.memfd_noexec=2`，显式 `MFD_EXEC` 被拒 | 读 `/proc/sys/vm/memfd_noexec` 确认档位 |
| `memfd_create` 成功但 `mmap(PROT_EXEC)` 得 `EACCES` | inode 无 X 位（NOEXEC_SEAL 默认或已 `F_SEAL_EXEC`） | `fcntl(fd, F_GET_SEALS)` 看是否含 `F_SEAL_EXEC` |
| filter 只放行 `memfd_create`/`write`/`execveat` | 白名单是为无文件执行定制的 | 直接构造 `execveat(fd,"",…,AT_EMPTY_PATH)` |
| `execve` 被杀但 `execveat` 放行 | 过滤器按 syscall 号区分，未做族级拦截 | 换 syscall 号即可，注意参数布局 |
| `argv[0]` 形如 `/dev/fd/3` | 执行的是 fd 上的脚本，解释器回读该路径 | 判明是 ELF 还是脚本，脚本需保留 fd 不 CLOEXEC |

## 核心知识点

### 三层语义：inode、inode 的 X 位、命名空间策略

`memfd_create()` 返回的是指向 tmpfs 内部匿名 inode 的 `O_RDWR` fd：初始 size 为 0，必须先 `ftruncate()` 再 `mmap()` 或 `pwrite()`；`name` 只影响 `/proc/self/fd/N` 的 `readlink` 结果（固定前缀 `memfd:`，上限 249 字节），不参与任何查找，因此同名文件互不影响。

能否执行由三层叠加决定：

1. **inode 的 X 位**：历史上 memfd 一律带 X（这正是 Chromium 提「非可执行 memfd」的动因），所以 `mmap(PROT_EXEC)` 与 `execveat` 都放行。
2. **创建期 flag**：6.3 起 `MFD_NOEXEC_SEAL` 直接创建 NX 并置 `F_SEAL_EXEC`（不可再改），`MFD_EXEC` 显式要求 X 位。
3. **pid 命名空间 sysctl**：`vm.memfd_noexec` 的 0/1/2 三档决定「两个 flag 都不写」时的默认行为，子命名空间继承创建时的值，且每次调用会从当前 ns 向 root 取**最严格**的设置。

### 执行路径 A/B/C：fexecve、execveat、/proc/self/fd

- **A. `fexecve(fd, argv, envp)`**：glibc 2.27 起，若内核支持 `execveat()` 就用 `execveat(fd,"",…,AT_EMPTY_PATH)`；更老的 glibc（≤2.26）走 `/proc/self/fd/N`，要求 `/proc` 已挂载。
- **B. `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`**：3.19 起，不依赖 `/proc`，是「纯 fd 执行」的最短路径。脚本场景下传给解释器的 `argv[0]` 会变成 `/dev/fd/N`（或 `/dev/fd/N/P`）。
- **C. `execve("/proc/self/fd/N", …)`**：需要 `/proc` 与路径解析权限，但实现最简单；fd 指向的 inode 即使标注 `(deleted)` 也能被 procfs 正常解析。

三者共同的硬约束是「inode 必须有 X 位」；A、B 的差别只在 `/proc` 依赖与 `CLOEXEC` 容忍度：`CLOEXEC` 对 ELF 无害（内核在 exec 时直接用 fd），对脚本致命（解释器启动时 fd 已关，报 `ENOENT`）。

| 路径 | 额外依赖 | 最短调用 | 典型失败 |
| --- | --- | --- | --- |
| A `fexecve` | glibc ≥2.27 且内核有 `execveat` | `fexecve(fd, argv, envp)` | glibc ≤2.26 退 `/proc`，报 `ENOSYS` |
| B `execveat` | 内核 ≥3.19 | `execveat(fd,"",argv,envp,AT_EMPTY_PATH)` | 脚本 + `CLOEXEC` → `ENOENT` |
| C `/proc/self/fd/N` | `/proc` 已挂载 | `execve("/proc/self/fd/N", argv, envp)` | `/proc` 未挂载或路径被策略拦截 |

### 时效性：当前版本窗口与失效分层

| 能力/机制 | 引入 | 当前状态（2026-12） | 失效或被谁取代 |
| --- | --- | --- | --- |
| `memfd_create` | 3.17 | 可用，主线仍在 | 无取代；`shm_open`/`O_TMPFILE` 是并行选项 |
| `fexecve` 的 `/proc` 回退 | glibc ≤2.26 | 已退出主流发行版 | 被 glibc ≥2.27 的 `execveat` 实现取代 |
| `execveat` + `AT_EMPTY_PATH` | 3.19 | 可用 | 无取代；脚本场景受 CLOEXEC 限制 |
| `MFD_NOEXEC_SEAL` / `MFD_EXEC` | 6.3 | 可用，但**默认档位随命名空间** | 取代了「memfd 必然可执行」的 2014–2023 默认假设 |
| `vm.memfd_noexec` = 0/1/2 | 6.3 | 可用，pidns 级、取最严格 | 无取代；这是策略开关而非补丁 |
| `F_SEAL_EXEC` | 6.3 | 可用，设置后不可撤销 | 使「先 NX 创建、事后 chmod +x」的绕过彻底失效 |
| `MFD_HUGETLB` | 4.14 | 可用（需 `CAP_IPC_LOCK` 或 hugetlb 组） | 与 `MFD_ALLOW_SEALING` 组合的文档自相矛盾，见易错表 |

两个必须记住的版本事实：

- man-pages 6.20（2026-02-08）的 `memfd_create(2)` **仍只列出** `MFD_CLOEXEC`/`MFD_ALLOW_SEALING`/`MFD_HUGETLB`，没有 `MFD_EXEC`/`MFD_NOEXEC_SEAL`。要确认 flag 存在，只能查内核 `Documentation/userspace-api/mfd_noexec.rst` 与头文件 `linux/memfd.h`。文档滞后是这条链上最常见的误判来源。
- 容器镜像里 `vm.memfd_noexec` 常为 1（默认 NX、但允许显式 `MFD_EXEC`）。此时「不带 flag 的 memfd」不可执行，而「带 `MFD_EXEC` 的 memfd」可以——判断时必须读当前命名空间的实际值，不能照抄宿主。

### 痕迹面：exe、maps、comm、fd 与 audit

- `/proc/<pid>/exe`：指向 `/memfd:name (deleted)`，是「无文件执行」最直接的证据，也是检测侧最廉价的采集点。
- `/proc/<pid>/maps`：出现 `r-xp` 且路径为 `/memfd:` 的段；若执行过 `mprotect`，权限列会留在最终状态。
- `comm`：通常取被执行对象的「文件名」，memfd 场景下会退化成你给的 name 或空串；它与 `argv[0]` 不一致本身就是弱信号。
- fd 表：父进程持有 memfd 直到子进程 exec；若父进程不关，取证方可在事后从 `/proc/<ppid>/fd/N` 把 stage2 整份取出，这也是 CTF 里复盘 payload 的常用手段。
- audit/eBPF：`execveat` 记录里 path 为空、fd 号很小；对比 `execve` 记录缺少路径字段，聚合规则很容易区分。

### 两阶段装载：stage1 的最小职责

stage1 的契约应当只有五步，任何多余动作都会放大暴露窗口：

1. 从已连接的 fd（socket/管道）读长度前缀与 body，循环处理短读与 `EINTR`；
2. `memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING)`；
3. `ftruncate()` 到最终长度后 `pwrite()` 整块写入（顺序反过来也可以，但 `mmap` 前必须定长）；
4. `F_ADD_SEALS` 加 `F_SEAL_WRITE|F_SEAL_SHRINK|F_SEAL_GROW`，冻结内容；
5. `execveat()` 或 `fexecve()`。

写一半就 exec 会得到 `ENOEXEC`；`ftruncate` 之后再写不会改变已映射页的可见性，但会改变 `mmap` 长度语义，务必先定长。若 inode 缺 X 位，`fchmod(fd, 0700)` 只在**未被 `F_SEAL_EXEC` 冻结**时有效。

### 受限环境：seccomp 白名单与 no_new_privs

- 装 filter 需要 `no_new_privs=1` 或 `CAP_SYS_ADMIN`；CTF 容器通常已经 nnp=1。
- seccomp filter **跨 exec 保留**：stage2 起来后仍受同一套白名单约束，所以「exec 完就自由了」是错的，stage2 的 open/read 必须也在白名单里。
- 封 `memfd_create` 时改 `O_TMPFILE`/`shm_open`（见 `pwn-memfd-fexecve.md`）；封 `execveat` 但放 `execve` 时改 `/proc/self/fd/N`。
- 封整个 exec 族但放 `mprotect` 时，应转「不 exec，直接映射执行」路线（见 `pwn-wx-two-step.md`），此时 memfd 只是载体而非执行入口。

### 与容器运行时共存：这条链为什么没被整体封死

内核文档把动机写得很直白：runc 依赖「memfd 的 seal + 可执行」把二进制内容复制后执行，因此**不能**一刀切掉 memfd 的执行能力，否则容器运行时先坏。6.3 的解法是「分档 sysctl + 显式 flag」而不是删除能力，这带来三个工程后果：

1. 同一台宿主机上，宿主的 `vm.memfd_noexec` 与容器内的值可能不同——判断必须进目标命名空间读，不能照抄宿主。
2. `MFD_EXEC` 是「合法声明」：用它既能通过 `=1` 档的策略，也让检测侧看到一次显式请求，属于「声明式对抗」，比隐式默认更容易被聚合规则区分。
3. 检测侧的常见聚合是「`execveat` + memfd 映像 + 父进程不是运行时」，因为 runc 的 memfd 生命周期极短且很快被 seal；长命 memfd 反而是更强的信号。

另外注意 6.6 引入的 `PR_MDWE_NO_INHERIT`：父进程启用 MDWE 后，子进程可以不再继承该策略。它不改变 memfd 的 X 位，但会改变「子进程能否把匿名页变成可执行」的答案，跨链分析时要和 `pwn-wx-two-step.md` 一起看。

## 攻击链与解题流程

### Step 1：确认三层能力面

**目的**：确认内核、glibc、策略三层同时允许「匿名文件 → 执行」，避免在不可能的路上耗费时间。

**命令**：
```bash
uname -r; ldd --version | head -1
cat /proc/sys/vm/memfd_noexec 2>/dev/null || echo "no-sysctl(<6.3)"
seccomp-tools dump ./chall 2>/dev/null | sed -n '1,40p'
```

**失败分支**：没有 sysctl 说明内核 <6.3，memfd 默认带 X，可直接 fexecve；sysctl=2 则 memfd 执行被策略拒绝，改走 `O_TMPFILE` 或纯 `mprotect` 路线；`seccomp-tools` 报错时用 `strace -f -e trace=seccomp,memfd_create,execveat` 兜底。

### Step 2：准备 stage2

**目的**：得到一个不依赖磁盘路径、不依赖解释器的 ELF，最好静态链接以摆脱 `ld.so` 与库路径。

**命令**：
```bash
cat > s2.c <<'EOF'
#include <unistd.h>
int main(void){char b[256];long n;while((n=read(3,b,sizeof b))>0)write(1,b,n);return 0;}
EOF
gcc -static -O2 -o s2 s2.c && readelf -h s2 | grep -E 'Type|Entry'
```

**失败分支**：缺 static libc 时用 `musl-gcc -static`；体积受限时改手写 `_start` 的极简 ELF，只留 `read/write/mmap/execveat` 四条 syscall（见 `pwn-shellcode-syscall-only.md`）；动态链接的 stage2 在 `chroot`/无库环境会死在 `ld.so`，不要用。

### Step 3：写入 memfd 并冻结

**目的**：把 stage2 变成可执行的匿名 inode，并用 seal 阻断写入侧 TOCTOU。

**命令**：
```c
int fd = memfd_create("s2", MFD_CLOEXEC | MFD_ALLOW_SEALING); /* = 0x0003，全版本可用 */
ftruncate(fd, len);
pwrite(fd, buf, len, 0);
fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW);
```

**失败分支**：`EPERM` 来自 `vm.memfd_noexec=2` 或 seccomp 封 `memfd_create`；`EINVAL` 说明 flags 含老内核不认识的位（此时退回 `0x0003`，不要硬拼 `MFD_EXEC`）。

### Step 4：用 fd 换映像

**目的**：不经过任何路径解析，直接把当前进程映像替换为 stage2。

**命令**：
```c
char *argv[] = {"s2", NULL};
syscall(SYS_execveat, fd, "", argv, environ, AT_EMPTY_PATH);
/* glibc ≥2.27 亦可：fexecve(fd, argv, environ); */
```

**失败分支**：`ENOENT` 多为「目标是脚本 + fd 带 CLOEXEC」；`EACCES` 为 inode 无 X 位；`ENOSYS` 为无 `execveat`，退 `/proc/self/fd/N` + `execve`。

### Step 5：验证痕迹与回退

**目的**：确认「无文件」成立、filter 仍随进程生效，并留下可复盘的证据。

**命令**：
```bash
pid=$(pgrep -n s2); readlink /proc/$pid/exe; grep -c memfd /proc/$pid/maps
readlink /proc/$pid/fd/* 2>/dev/null | sort -u | head
```

**失败分支**：`exe` 指向真实路径说明走的是 `execve` 而非 fd 路径；`maps` 出现 `rwxp` 说明存在 W+X，检测侧更显眼，应改走两步权限翻转（见 `pwn-wx-two-step.md`）。

## 常见变体与绕过

1. **纯 glibc `fexecve`**：代码最短，依赖 glibc ≥2.27；静态链接或 musl 环境需单独验证是否真的走 `execveat`。
2. **手写 `execveat` + `AT_EMPTY_PATH`**：摆脱 `/proc` 与 glibc 版本，代价是要自己排 `argv`/`envp` 指针数组。
3. **`/proc/self/fd/N` + `execve`**：实现最省事；失效条件是 `/proc` 未挂载、或 filter 封了带路径的 `execve`。
4. **先 NX 后 `fchmod` 加 X**：仅在 inode 未被 `F_SEAL_EXEC` 冻结时成立；6.3+ 的 `MFD_NOEXEC_SEAL` 会把这条路彻底封死。
5. **显式 `MFD_EXEC`**：在 `vm.memfd_noexec=1` 的系统上仍能执行，是「容器默认 NX」场景下的标准解法；档位为 2 时直接 `EPERM`。
6. **`F_SEAL_WRITE` 后再映射**：防的是对端在 seal 前改写内容；对「自己写自己执行」的场景收益有限，但能稳定复现。
7. **父留 fd、子 exec**：父进程不关 fd，子进程 exec 后仍可从 `/proc/<ppid>/fd` 取回 stage2，适合需要多次重放的题目。
8. **不 exec：memfd + `mmap(PROT_EXEC)`**：零 `execveat` 事件，但要求 inode 有 X 位且映射可执行，跨到 `pwn-wx-two-step.md` 的领域。
9. **`O_TMPFILE` + `/proc/self/fd`**：匿名程度相近，但文件属于某个挂载点，可能受 `noexec` 影响，痕迹比 memfd 多一层路径。
10. **跨 ABI 执行**：i386 兼容层下用 `int 0x80` 发 `execveat`（编号不同），细节见 `pwn-seccomp-arch-bypass.md`。

## 工具与脚本模板

- `readlink /proc/<pid>/exe`：一眼判定 memfd 执行，最常用的 triage 命令。
- `ls -l /proc/<pid>/fd`：找父进程遗留的匿名 fd 与 socket 对端。
- `grep memfd /proc/<pid>/maps`：看执行段权限与偏移，判断是否二次 `mprotect`。
- `seccomp-tools dump ./chall`：把 BPF 反编译成白名单，决定走哪条执行路径。
- `strace -f -e trace=memfd_create,execveat,execve,fcntl,ftruncate`：验证每一步的真实返回值。
- `bpftrace -e 'tracepoint:syscalls:sys_enter_execveat{printf("%d %s\n",pid,comm)}'`：无侵入观察 `execveat` 调用。
- `auditctl -a always,exit -F arch=b64 -S execveat -k memfd_exec`：落到 audit 日志，适合复盘比赛流量。
- `readelf -h/-l stage2`：确认入口、段权限与是否需要解释器。
- `pwntools`：`ELF`/`shellcraft` 拼 stage2，`p.recvuntil` 对齐长度前缀。
- `gdb -ex 'catch syscall execveat'`：断在 exec 前检查 fd 与 argv 布局。
- `fcntl(F_GET_SEALS)` 一行探针：确认 `F_SEAL_EXEC` 是否已置位（值 `0x0020`）。

下面脚本只做能力探测：创建空 memfd 验证 flag、读 sysctl、在子进程里对 `/bin/true` 试一次 `execveat`，不写入任何 payload。

```python
#!/usr/bin/env python3
"""memfd_probe.py —— 只读/最小原语的能力探测，不携带任何 payload"""
import ctypes, errno, fcntl, mmap, os, sys

MFD_CLOEXEC, MFD_ALLOW_SEALING, MFD_EXEC, MFD_NOEXEC_SEAL = 0x1, 0x2, 0x10, 0x8
F_GET_SEALS, F_SEAL_EXEC = 1034, 0x0020          # 数值取自 linux/fcntl.h
AT_EMPTY_PATH = 0x1000

def seals(fd):
    try:
        return fcntl.fcntl(fd, F_GET_SEALS)
    except OSError as e:
        return f"err({e.errno})"

def main():
    print("kernel :", os.uname().release)
    p = "/proc/sys/vm/memfd_noexec"
    print("noexec :", open(p).read().strip() if os.path.exists(p) else "absent(<6.3)")
    fd = os.memfd_create("probe", MFD_ALLOW_SEALING)      # 无 X 要求，最保守
    os.ftruncate(fd, 4096)
    print("seals  :", seals(fd))
    try:                                                   # 不带 flag 的 memfd 能否映射执行
        mmap.mmap(fd, 4096, prot=mmap.PROT_READ | mmap.PROT_EXEC).close()
        print("exec   : default memfd maps PROT_EXEC ok")
    except OSError as e:
        print("exec   : denied", e.errno, "(NX by policy)")
    for name, flag in (("MFD_EXEC", MFD_EXEC), ("MFD_NOEXEC_SEAL", MFD_NOEXEC_SEAL)):
        try:
            os.close(os.memfd_create("probe2", flag))
            print(f"flag   : {name} accepted")
        except OSError as e:
            print(f"flag   : {name} rejected errno={e.errno}")
    if not os.path.exists("/bin/true"):
        return print("execveat: skip (/bin/true missing)")
    libc = ctypes.CDLL(None, use_errno=True)               # 子进程里试 AT_EMPTY_PATH
    pid = os.fork()
    if pid == 0:
        t = os.open("/bin/true", os.O_RDONLY)
        argv = (ctypes.c_char_p * 2)(b"/bin/true", None)     # NULL 结尾，少一个就踩越界
        envp = (ctypes.c_char_p * 2)(b"PATH=/usr/bin:/bin", None)
        libc.execveat(t, b"", argv, envp, AT_EMPTY_PATH)
        os._exit(ctypes.get_errno() or 1)
    _, st = os.waitpid(pid, 0)
    print("execveat:", "ok" if st == 0 else f"failed(exit={os.waitstatus_to_exitcode(st)})")

main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| `fexecve` 报 `ENOENT`，fd 明明有效 | 目标带 `#!` 且 fd 有 `FD_CLOEXEC`，解释器读不到脚本 | `readlink /proc/self/fd/N` 看是否脚本；改 ELF 或去 CLOEXEC |
| `mmap(PROT_EXEC)` 报 `EACCES` | `MFD_NOEXEC_SEAL` 默认档或已 `F_SEAL_EXEC` | `fcntl(F_GET_SEALS)` 看是否含 `0x0020` |
| `memfd_create` 返回 `EINVAL` | flags 含老内核未知位（如 6.3 前的 `MFD_EXEC`） | `uname -r` 对照；降级为 `0x0003` |
| `execveat` 返回 `EINVAL` | `flags` 不是 `AT_EMPTY_PATH`，或 `path` 非空 | `strace` 看 a0..a4；确认 fd 指向文件而非目录 |
| 子进程 exec 后匿名 fd 消失 | `MFD_CLOEXEC` 在 exec 时关闭 | 父进程保留一份 fd；或子进程先 `dup` 到非 CLOEXEC |
| 执行成功但 `argv[0]` 变成 `/dev/fd/3` | 走的是脚本解释器路径，内核重写了 `argv[0]` | `cat /proc/<pid>/cmdline` 核对，必要时显式构造 `argv` |
| 容器里 `vm.memfd_noexec=1`，宿主为 0 | sysctl 按 pidns 继承，创建时取最严格 | 在目标进程自己的命名空间内读取该文件 |
| 静态 stage2 体积过大无法一次写入 | 静态 glibc 带入大量代码，`ftruncate` 与写入被截断 | `size stage2` 与长度前缀比对；改 musl 或手写 `_start` |

## 进阶方向

- **载体替换**：`memfd_secret`（不出现在 `maps`）、`shm_open` + `ftruncate`、`O_TMPFILE`，取舍见 `pwn-memfd-fexecve.md`。
- **装载链**：只给 `openat2`/`sendfile`/`splice` 时如何把 stage2 搬进内存，见 `pwn-kernel-pipe-vmsplice.md`。
- **权限翻转**：不走 exec、直接把匿名页变成可执行，覆盖 MDWE/PKU 边界，见 `pwn-wx-two-step.md`。
- **痕迹伪装**：`PR_SET_VMA_ANON_NAME`（5.17+）给匿名段起合法名字，干扰 `maps` 审计；它与 `/proc/pid/exe` 的 `(deleted)` 组合，正是检测侧区分「正常 JIT」与「memfd 执行」的两个抓手。
- **ABI 维度**：同一套 load 逻辑在 `int 0x80`/x32 下重写，用于绕过只认 x86_64 编号的过滤器，见 `pwn-seccomp-arch-bypass.md`。
- **跨架构**：ARM64 的 `svc #0` 与 PAC/BTI 入口约束，见 `pwn-arm64-pac-mte.md`；Android 上 memfd 执行还要过多道 SELinux `execmod` 检查，思路同源但策略层更厚。
- **检测侧研究**：eBPF 挂钩 `sched_process_exec` 采样 `/proc/pid/exe`，与 runc 正常用 memfd 的行为区分，见 `misc-linux-ebpf-evasion.md`。
- **工程化**：把 stage1 压到最小 syscall 集（read/write/memfd_create/ftruncate/execveat），既降体积也降审计面，是后续所有变体的共同基线。

## 参考来源

- [memfd_create(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
- [execveat(2) — Linux man-pages](https://man7.org/linux/man-pages/man2/execveat.2.html)（访问于 2026-12-14）
- [fexecve(3) — Linux man-pages](https://man7.org/linux/man-pages/man3/fexecve.3.html)（访问于 2026-12-14）
- [Introduction of non-executable mfd — Linux kernel docs](https://docs.kernel.org/userspace-api/mfd_noexec.html)（访问于 2026-12-14）
- [Enabling non-executable memfds — LWN.net](https://lwn.net/Articles/918106/)（访问于 2026-12-14）
- [Add F_SEAL_EXEC from Linux 6.3 — libc-alpha](https://sourceware.org/pipermail/libc-alpha/2023-August/151125.html)（访问于 2026-12-14）
- [proc(5) — /proc/pid/exe 与 /proc/pid/fd 语义](https://man7.org/linux/man-pages/man5/proc.5.html)（访问于 2026-12-14）
- [pwntools — CTF 装载与交互工具链](https://github.com/Gallopsled/pwntools)（访问于 2026-12-14）
