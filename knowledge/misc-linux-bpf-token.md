---
title: "CTF Misc - BPF token 非特权加载"
categories: ["misc"]
topics: ["BPF token", "bpffs", "user namespace", "CAP_BPF", "eBPF 加载"]
signals: ["bpffs 挂载参数含 delegate_cmds", "进程持有 bpf-token 匿名 fd", "无 CAP_BPF 却成功 prog_load", "audit 出现 BPF_TOKEN_CREATE", "fdinfo 里有 bpf token 字段", "unprivileged_bpf_disabled=2 仍加载成功", "bpffs 位于私有 mount namespace", "加载器 attr 带 token_fd"]
load_when: "题目出现 bpffs 挂载选项、bpf-token fd、无 CAP_BPF 的 eBPF 加载或容器内 token 委派时加载本文，重点还原 6.9+ 的委派路径与取证面。"
---

# CTF Misc - BPF token 非特权加载

> **适用版本**：Linux 6.9 及以上（2024 年引入，6.12 LTS 与 6.15 为常见窗口），旧内核无此路径
> **最后更新**：2026-12-14
> **覆盖**：BPF token 的创建、bpffs 委派挂载选项、接收端 token_fd、权限交集、fdinfo/审计枚举与常见误判。
> **参考**：内核源码 `kernel/bpf/token.c`、`include/uapi/linux/bpf.h`、bpffs 文档与 LWN 的 token 系列文章。
> **边界**：与 `knowledge/misc-linux-ebpf-evasion.md` 的分工：它讲主机侧 eBPF 的加载、隐藏与检测，本文讲 6.9+ 的 token 委派模型、bpffs 挂载选项与 token 的枚举面。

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

BPF token 是内核 6.9 引入的一种「能力凭证」：有权限的一方先挂载 bpffs 并声明可委派的命令、map、prog、attach 类型，再从该挂载点创建 token，把 token fd 传给没有 CAP_BPF 的进程，后者就能在委派范围内加载 eBPF。CTF 题通常给你一个容器、一段加载器代码或一份 fdinfo，让你判断「它凭什么能加载」。先看这些信号：

1. `mount` 或 `/proc/self/mountinfo` 里 bpffs 的挂载选项带 `delegate_cmds=`、`delegate_maps=`、`delegate_progs=`、`delegate_attachs=`。
2. `/proc/<pid>/fd` 中出现 `anon_inode:bpf-token` 一类的匿名 inode，且不是普通 map/prog fd。
3. 进程 `CapEff` 里没有 `cap_bpf` 或 `cap_sys_admin`，但 `BPF_PROG_LOAD` 返回成功。
4. `kernel.unprivileged_bpf_disabled=2` 已设置，加载仍然成功，说明能力来源不是该 sysctl。
5. `audit` 日志中 `op=BPF_TOKEN_CREATE`，或 bpf 类记录里出现 token 创建参数。
6. bpffs 挂载点位于非初始 user namespace，或挂在私有 mount namespace 里，宿主机 `findmnt` 看不到。
7. 加载器源码里 `bpf_attr` 结构体多出一个 `token_fd` 字段，或调用方在 `prog_load` 前先做了一次 `BPF_TOKEN_CREATE`。
8. 已 pin 的 map/prog 出现在非常规路径（如 `/tmp/.bpf`、`/run/user/<uid>/bpf`），且属主与挂载点一致。
9. 同一进程既持有 token fd，又持有 bpffs dir fd；关闭 token 后加载立即变成 `EPERM`。
10. 容器 runtime 配置里出现 `CAP_SYS_ADMIN` 只给 init 进程，业务进程仅继承 token，典型的「一次挂载、多处委派」。

三个先行判断：内核是否 ≥ 6.9、bpffs 是否带委派选项、token 是否还在 fd 表里。前两个决定题目是否成立，第三个决定你能不能复现加载；很多题看着像「非特权 eBPF 漏洞」，实际只是把 token 当成了普通 fd 传下去。

## 核心知识点

### token 解决的委派问题

6.9 之前，加载 eBPF 基本只有两条路：进程自带 `CAP_BPF`（或 `CAP_SYS_ADMIN`），或者管理员把 `kernel.unprivileged_bpf_disabled` 设为 0 开放非特权加载。前者对容器、系统服务、多租户场景太粗，后者是全局开关、风险不可控。token 的设计目标是把「能不能加载」从全局能力拆成「可以加载哪几类对象、能做哪几类操作」的细粒度委派。

关键点是 token 不复制 capability，而是一个可传递的对象：谁拿到 token fd，谁就在 token 声明的范围内获得 BPF 权限，不需要 `CAP_BPF`。这让「父进程挂载 bpffs、子进程加载程序」成为可能，也让权限审计从「看 capability」变成「看 fd 表和挂载选项」。CTF 里如果只盯着 `CapEff`，会漏掉整条路径。

另一个设计约束是 token 绑定 user namespace：token 的能力上限由拥有该 bpffs 实例的 user namespace 与挂载时的委派选项共同决定。换言之，在初始命名空间里随便挂一个 bpffs 并不会凭空造出「万能 token」；带委派选项的挂载本身就要求挂载者在对应命名空间里有 `CAP_SYS_ADMIN`。这是 token 不破坏权限模型的根本原因，也是题目里「为什么这个容器能挂、那个不能」的分界线。

| 路径 | 能力来源 | 主要限制 |
| --- | --- | --- |
| `CAP_BPF` / `CAP_SYS_ADMIN` | 进程 capability | 粗粒度，容器与多租户难分配 |
| `unprivileged_bpf_disabled=0` | 全局 sysctl | 一开全开，多数发行版默认已收紧 |
| BPF token | bpffs 委派 + token fd | 受四个委派维度与 userns 约束 |

三者不是替代关系：token 出现后，`CAP_BPF` 仍是宿主机管理员的常用路径，`unprivileged_bpf_disabled=0` 仍是最粗的全局开关。

### BPF_TOKEN_CREATE 与 fd 生命周期

`BPF_TOKEN_CREATE` 是 bpf() 的一个命令号，输入是一个指向 bpffs 目录的 fd（挂载点或其子目录），输出是一个新的 token fd。命令号与 `bpf_attr` 的具体布局以目标内核的 `include/uapi/linux/bpf.h` 为准，不同版本可能追加字段；写利用或检测工具时不要硬编码结构体大小，按头文件里的 union 来。

token 是匿名 inode，生命周期跟随 fd：所有引用关闭后 token 被释放，之后再拿旧 fd 去加载只会得到 `EBADF`。token 同时持有对 bpffs 挂载与所属 user namespace 的引用，因此即使挂载点被卸载，只要 token fd 还开着，token 仍然有效；反过来，`umount` 成功并不代表权限已经收回。这一点在取证时经常被忽略：只看挂载表会得出「已经卸载、风险解除」的错误结论。

token 不能凭空提权。创建时内核会检查调用者对 bpffs 的访问权，并把挂载选项里的四个委派位图复制进 token；之后每次用 token 加载，内核再做一次「token 位图 ∩ 本次请求」的判定。所以一个只委派了 `BPF_MAP_CREATE` 的 token，拿去 `BPF_PROG_LOAD` 一定失败，即使调用者自己以为拿到了「BPF 权限」。

token 的生命周期可以按 fd 拆成五段：

1. 创建：打开 bpffs 目录，调用 `BPF_TOKEN_CREATE`，得到 token fd。
2. 继承或传递：fork 继承，或通过 `SCM_RIGHTS` 传给另一进程；未设 `CLOEXEC` 时 exec 也会保留。
3. 使用：每次加载把 `token_fd` 填进 attr，内核校验位图与请求的交集。
4. 释放：所有引用关闭后 token 释放，再拿旧 fd 使用会得到 `EBADF`。
5. 残留：卸载挂载点不会吊销已创建的 token，token 仍持有挂载与 userns 引用。

所以「卸载 bpffs 就安全了」是错误结论，必须确认 fd 表里没有存活的 token。

### bpffs 挂载选项：四个委派维度

带委派的 bpffs 用四个挂载选项描述可委派范围：`delegate_cmds`（允许的 bpf 命令）、`delegate_maps`（允许创建的 map 类型）、`delegate_progs`（允许加载的 prog 类型）、`delegate_attachs`（允许的 attach 类型）。四个维度彼此独立，缺省即「不委派」。挂载时指定这些选项需要相应 user namespace 的 `CAP_SYS_ADMIN`；带委派选项的 bpffs 一般出现在非初始 user namespace，这样 token 的权限天然被关在容器或租户范围内。

选项值通常是位掩码或类型编号列表，写法随内核版本演进。解题时不要凭记忆拼数字，直接从目标内核的 uapi 头文件或 `bpftool feature` 的输出反推；如果题目只给挂载字符串，先把每个数字翻译成「命令/类型」再谈能不能加载。

四维独立带来一个常见误区：只委派 prog 类型而不委派 attach 类型，程序能加载但不能挂到目标钩子；只委派 attach 而不委派 prog，连程序都编不出来。CTF 里「加载成功但没效果」的题，多半是 attach 维度被卡住，而不是程序写错。

| 选项 | 控制什么 | 常见错误 |
| --- | --- | --- |
| `delegate_cmds` | 允许哪些 bpf() 命令 | 只给 map 命令却尝试 prog_load |
| `delegate_maps` | 允许创建的 map 类型 | 请求类型不在位图内，返回 EPERM |
| `delegate_progs` | 允许加载的 prog 类型 | 程序能编译但不能加载 |
| `delegate_attachs` | 允许的 attach 类型 | 加载成功但挂不上钩子 |

### 接收端：attr.token_fd 与权限交集

接收方在对应的 bpf() 命令 attr 里填 `token_fd`，内核据此跳过「调用者是否有 `CAP_BPF`」的检查，改为检查 token 的位图。哪些命令支持 `token_fd`、字段放在 attr 的哪个位置，以目标内核 uapi 为准；不是所有 bpf() 命令都接受 token，map 的更新、查询这类操作通常仍按原有权限模型走。

权限判定是交集而不是并集：token 说可以加载 tracing 程序，但调用者请求的 prog 类型不在 `delegate_progs` 里，结果仍是 `EPERM`；token 说可以 attach，但目标钩子类型不在 `delegate_attachs` 里，同样失败。内核返回的错误码往往是 `EPERM` 或 `EINVAL`，单看错误码分不清是「没有 token」还是「token 不覆盖」，需要结合 fdinfo 与挂载选项一起看。

还有一个容易忽略的边界：token 只解决 BPF 子系统的权限，不解决其它子系统。用 token 加载的程序要挂到某个钩子上，仍需该钩子本身的访问条件（比如 `perf_event_open` 的 `perf_event_paranoid`、cgroup 目录的写权限）。题目里「token 有了、程序加载了、attach 还是失败」通常卡在这一层。

接收端排错可以按下面五条顺序走：

- 确认 `token_fd` 确实来自目标 bpffs，而不是别的挂载点或过期 fd。
- 确认 attr 大小与内核 uapi 一致，字段没有错位。
- 确认请求的 prog/map/attach 类型在对应位图内。
- 确认 token 没有在 exec 时被 `CLOEXEC` 关掉。
- 确认钩子本身的权限（`perf_event_paranoid`、cgroup 写权限）。

五条全部通过仍然 `EPERM` 时，才去怀疑内核回填不完整或 LSM 拦截。

### 枚举面：fdinfo、bpffs pin 与审计

token 的取证入口主要有四个。第一是 `/proc/<pid>/fd` 与 `fdinfo`：token fd 指向匿名 inode，fdinfo 里会显示 bpf token 相关信息，具体字段名随内核版本变化，不要把它当成稳定接口。第二是挂载表：`/proc/self/mountinfo` 里 bpffs 的 `super options` 会带 `delegate_*`，这是判断「是否存在委派挂载」的最快方式。第三是 bpffs 里的 pin：程序与 map 可以 pin 到文件系统，路径、属主与创建时间能还原投递顺序。第四是审计：创建 token 会走 bpf 审计路径，`op` 字段可能出现 `BPF_TOKEN_CREATE`（以该版本 audit 实现为准），结合 `pid`、`comm`、`cap_*` 可以定位「谁挂的、谁传的」。

枚举时要注意命名空间视角：容器里的 `/proc` 只显示本命名空间的进程，宿主机看到的 fd 表又是另一套。若题目给的是容器镜像或快照，先确认 `/proc` 是否挂载、PID 命名空间是否隔离，再决定用 `lsfd` 还是直接读 `fdinfo`。很多「找不到 token fd」的情况不是没有，而是看错了命名空间。

| 入口 | 能看到 | 注意 |
| --- | --- | --- |
| `/proc/<pid>/fd` | 匿名 inode 与 fd 号 | 需要目标进程的 ptrace 权限 |
| `fdinfo` | bpf token 相关字段 | 字段名随版本变化 |
| mountinfo | `delegate_*` 挂载选项 | 看的是挂载命名空间视角 |
| bpffs pin | prog/map 路径与 mtime | 未 pin 的对象看不到 |
| audit | `BPF_TOKEN_CREATE` 与 pid/comm | 依赖审计规则是否开启 |

五个入口里，mountinfo 最稳定，fdinfo 最直接，审计最适合还原时间线；三者结论冲突时，以目标命名空间的视角为准。

### 时效性：当前版本窗口与失效分层

| 分层 | 结论 | 版本/年份锚点 |
| --- | --- | --- |
| 仍然成立 | `BPF_TOKEN_CREATE`、`token_fd`、四个 `delegate_*` 挂载选项的语义 | 6.9（2024）引入，6.12 LTS（2024）与 6.15（2025）延续 |
| 仍然成立 | token 是对象能力而非 capability，关闭 fd 即失去使用权 | 6.9 起语义未变 |
| 条件可用 | 带委派选项挂载 bpffs 需要所属 user namespace 的 `CAP_SYS_ADMIN` | 6.9 起如此，非初始命名空间是常见前提（校验以 inode.c 为准） |
| 窗口收窄 | 各发行版回填策略不同，老 LTS 可能没有 token 或只回填部分校验 | 6.10–6.12 的稳定版修复以具体 stable 提交为准 |
| 已失效 | 6.9 之前「靠 token 免 CAP_BPF」的路径不存在 | 2024 年前的内核只能走 `unprivileged_bpf_disabled=0` |
| 仅历史题 | `unprivileged_bpf_disabled=0` 时代无门槛加载 | 现在多数发行版默认 2，仅作为题面背景 |

版本判断要落到具体发行版内核，而不是只看主线版本号。6.12 LTS 带 token，但某个 6.12 的发行版内核可能关掉了 `CONFIG_BPF_SYSCALL` 之外的实验选项，或者只回填了安全修复、没有完整 token 支持。题目若给 `uname -r`，先查该内核的 config 与 stable 提交，再下结论。

题目同时给出内核版本与挂载信息时，先按版本划窗口，再按挂载选项验证；两者矛盾时以实际挂载为准。

## 攻击链与解题流程

### Step 1：确认内核是否具备 token 路径

**目的**：排除「题目环境根本没有 token」的情况，避免把普通 `CAP_BPF` 当成 token 委派。

**命令**：

```bash
uname -r
grep -E 'CONFIG_BPF_SYSCALL|CONFIG_BPF_JIT|CONFIG_USER_NS' /boot/config-$(uname -r) 2>/dev/null
grep -i -E 'token' /usr/include/linux/bpf.h 2>/dev/null | head
cat /proc/sys/kernel/unprivileged_bpf_disabled
bpftool feature probe 2>/dev/null | grep -i -E 'token|unprivileged' | head
```

**失败分支**：`grep` 无输出且 `bpftool feature` 不认识 token，说明内核头文件或内核本身太旧（< 6.9），转 `misc-linux-ebpf-evasion.md` 的普通加载路径；`bpftool: command not found` 时用 `python3` 直接读 `/usr/include/linux/bpf.h` 或 `strings /proc/kallsyms | grep bpf_token`。

### Step 2：定位带委派选项的 bpffs

**目的**：找到 token 的创建源，确认四个委派维度分别是什么。

**命令**：

```bash
findmnt -t bpf -o TARGET,OPTIONS
grep -E 'bpf' /proc/self/mountinfo
# 逐个挂载点看 super options 里的 delegate_*
awk '$0 ~ /bpf/ {print}' /proc/self/mountinfo | sed 's/ - .*//'
```

**失败分支**：只有 `/sys/fs/bpf` 且没有 `delegate_*`，说明没有委派挂载，需要自己 `unshare -Ur -m` 后挂载（实验环境）；`findmnt: command not found` 时直接读 mountinfo；挂载点存在但 `delegate_*` 全为空，token 创建后什么都不能做，属配置错误而非利用失败。

### Step 3：创建 token 并观察 fd

**目的**：复现 `BPF_TOKEN_CREATE`，确认返回的 fd 类型与 fdinfo 字段；attr 字段名（如 `bpffs_fd`）以目标内核 `include/uapi/linux/bpf.h` 的 `token_create` 结构为准。

**命令**：

```bash
# 最小 C 探针：只创建 token，不加载程序；命令号取自目标内核 uapi
cat > token_probe.c <<'EOF'
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
int main(void) {
    int bpffs = open("/sys/fs/bpf", O_RDONLY | O_DIRECTORY);
    union bpf_attr attr = {0};
    attr.token_create.bpffs_fd = bpffs;
    int fd = syscall(__NR_bpf, BPF_TOKEN_CREATE, &attr, sizeof(attr));
    perror("BPF_TOKEN_CREATE");
    if (fd >= 0) { printf("token fd=%d\n", fd); sleep(30); }
    return 0;
}
EOF
gcc -O2 -o token_probe token_probe.c && ./token_probe &
ls -l /proc/$!/fd 2>/dev/null
cat /proc/$!/fdinfo/* 2>/dev/null | head -40
```

**失败分支**：`BPF_TOKEN_CREATE: Operation not permitted` 说明调用者对该 bpffs 没有访问权，或挂载没有委派选项；`Invalid argument` 多半是 `bpffs_fd` 不是目录 fd，或 attr 大小与内核不匹配；`Function not implemented` 说明内核没有 token 支持；fd 创建成功但 `ls` 看不到，检查是否被 `CLOEXEC` 关掉或进程已退出。

### Step 4：用 token 加载最小程序

**目的**：验证权限交集，确认「加载成功但 attach 失败」发生在哪一层。

**命令**：

```bash
# 在 Step 3 的进程里把 token_fd 填进 prog_load 的 attr；以下为结构示意
cat > load_with_token.c <<'EOF'
#include <linux/bpf.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <string.h>
int load(int token_fd) {
    struct bpf_insn insns[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    char log[4096] = {0};
    union bpf_attr attr = {0};
    attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    attr.insn_cnt = sizeof(insns) / sizeof(insns[0]);
    attr.insns = (unsigned long)insns;
    attr.license = (unsigned long)"GPL";
    attr.log_buf = (unsigned long)log;
    attr.log_size = sizeof(log);
    attr.log_level = 1;
    attr.token_fd = token_fd;
    int fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0) write(2, log, strnlen(log, sizeof(log)));
    return fd;
}
EOF
```

**失败分支**：`EPERM` 且 verifier 日志为空，说明卡在 token 位图而不是程序本身，回到 Step 2 核对 `delegate_progs`；`EACCES` 常见于 token 已关闭或 fd 不是 token；`E2BIG` 是 attr 超出内核预期，按 uapi 缩小结构体；verifier 日志有具体指令报错时才是程序问题。

### Step 5：取证与清理

**目的**：把「谁创建、谁传递、加载了什么」串成时间线，并确认清理不会留下可用 token。

**命令**：

```bash
ls -l /proc/*/fd 2>/dev/null | grep -i bpf
for p in /proc/[0-9]*; do grep -l -i token "$p/fdinfo"/* 2>/dev/null; done
find /sys/fs/bpf -maxdepth 3 -printf '%TY-%Tm-%Td %TH:%TM %u %p\n' 2>/dev/null
ausearch -m bpf -ts recent 2>/dev/null | grep -i token | tail -20
```

**失败分支**：`ausearch: command not found` 或没有 bpf 记录，说明审计未开或该内核不上报 token 事件，改用 fdinfo 与挂载表交叉验证；`/proc/*/fd` 权限不足时在容器内看，或对镜像做离线解析；pin 目录为空但程序仍在运行，说明程序未 pin，只能靠 fd 表与 bpftool 的 prog 列表定位。

## 常见变体与绕过

### 变体 1：容器内 userns + bpffs 委派

在容器里 `unshare -Ur -m` 后挂载带 `delegate_*` 的 bpffs，token 权限被关在该 userns 内。机制差异是挂载发生在非初始命名空间；检测差异是 mountinfo 里的 userns 归属与宿主机视角缺失。

### 变体 2：systemd 服务持有 token 并 SCM_RIGHTS 传递

由特权服务创建 token，通过 Unix socket 把 fd 传给 worker。机制差异是能力与进程解耦；检测差异是 worker 无 `CAP_BPF` 却有 bpf-token fd，且 socket 两端 fd 号不同。

### 变体 3：只委派 map 类型

token 只允许创建 map，不允许加载程序，题目要求用已有 map 做数据面攻击。机制差异是委派维度被裁剪；检测差异是 `delegate_maps` 非空而 `delegate_progs` 为空。

### 变体 4：token + BPF link 的 attach 委派

程序用 token 加载，attach 走 BPF link，`delegate_attachs` 决定能挂哪类钩子。机制差异是加载与挂载分离；检测差异是 link fd 与 prog fd 的创建时间、link 类型。

### 变体 5：只委派命令不委派类型

`delegate_cmds` 允许 `BPF_PROG_LOAD`，但 `delegate_progs` 为空，加载任何类型都失败。机制差异是「命令级」与「类型级」两道门；检测差异是同一 token 下 map 能建、prog 不能建。

### 变体 6：私有 mount namespace 隐藏挂载

把 bpffs 挂到私有命名空间，宿主机 `findmnt` 看不到，只有进入该命名空间才能枚举。机制差异是挂载可见性；检测差异是 `/proc/<pid>/mountinfo` 与宿主机的差异。

### 变体 7：token fd 泄漏给子进程

fork/exec 时未设 `CLOEXEC`，token 被无关子进程继承。机制差异是 fd 继承；检测差异是子进程 fd 表里的 bpf-token 与父进程一致。

### 变体 8：关闭 token 后继续使用已加载程序

token 只影响加载，已加载的程序与 link 不因关闭 token 而失效。机制差异是对象生命周期独立；检测差异是 fd 表里没有 token，但 prog/link 仍在运行。

### 变体 9：发行版回填不完整

主线有 token，发行版只回填了部分校验，某些命令仍走旧权限路径。机制差异是补丁集不完整；检测差异是同一操作在不同命令上表现不一致，需逐条对照 stable 提交。

### 变体 10：把 token 当成「提权漏洞」误判

token 依赖挂载时的委派，本身不提权；题目若声称「普通用户拿到 token 就能 root」，多半混入了其它漏洞。机制差异是能力来源；检测差异是 token 位图与实际可做的操作是否匹配。

## 工具与脚本模板

1. `uname` / `/boot/config-*`：确认内核版本与 `CONFIG_BPF_SYSCALL`、`CONFIG_USER_NS`。
2. `bpftool`：`feature probe`、`prog show`、`map show`、`link show`，token 相关子命令以 `bpftool --help` 为准。
3. `bpftrace`：快速验证程序能否 attach，以及内核是否允许某类钩子。
4. `findmnt` / `/proc/self/mountinfo`：读 bpffs 的 `delegate_*` 挂载选项。
5. `lsfd` / `ls -l /proc/*/fd`：枚举匿名 inode 与 token fd。
6. `capsh --print` / `getpcaps`：确认进程是否真的没有 `CAP_BPF`。
7. `strace -f -e bpf`：观察 bpf() 命令号、attr 与返回值，定位失败在创建还是加载。
8. `auditctl` / `ausearch`：查 bpf 类审计与 `BPF_TOKEN_CREATE`。
9. `unshare`：在实验环境构造非初始 user namespace 与 mount namespace。
10. `gcc` + 内核 uapi 头：编译最小探针，避免依赖 bpftool 的版本差异。
11. `python3`：离线解析 mountinfo 与 fdinfo，适合镜像取证。
12. 只读盘点脚本：不创建 token，只报告现有委派面。

```python
#!/usr/bin/env python3
"""只读盘点：列出 bpffs 委派挂载与持有 bpf-token fd 的进程。"""
import os
import re

def mounts():
    with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if " - bpf " not in line:
                continue
            left, _, right = line.partition(" - ")
            opts = left.split()[5] if len(left.split()) > 5 else ""
            print(f"[mount] {left.split()[4]} opts={opts}")

def fds():
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                target = os.readlink(os.path.join(fd_dir, fd))
                if "bpf-token" in target:
                    print(f"[fd   ] pid={pid} fd={fd} -> {target}")
        except (FileNotFoundError, PermissionError):
            continue

mounts()
fds()
```

## 易错点与验证

| 现象 | 原因 | 验证方式 |
| --- | --- | --- |
| 有 token 但加载仍 `EPERM` | 请求的类型不在 `delegate_progs` 内 | 读挂载选项；用最小程序逐类型试 |
| `BPF_TOKEN_CREATE` 返回 `EINVAL` | `bpffs_fd` 不是目录，或 attr 与内核不匹配 | 用 `open(..., O_DIRECTORY)`；按 uapi 对齐结构体 |
| 挂载表里没有 `delegate_*` | 挂载时未指定，或看的是宿主机命名空间 | 进容器命名空间看 `/proc/<pid>/mountinfo` |
| token fd 找不到 | 进程已退出，或 fd 被 `CLOEXEC` 关闭 | 看 fdinfo；在 fork 前检查 flags |
| 卸载 bpffs 后仍能加载 | token 持有挂载引用，卸载不等于吊销 | 关闭 token fd 再试，应变成 `EBADF`/`EPERM` |
| `unprivileged_bpf_disabled=2` 却成功 | 能力来自 token，不走该 sysctl | 对比有无 token 的两次加载 |
| audit 无 token 记录 | 审计未开或内核不上报 | `auditctl -l`；改用 fdinfo/mountinfo |
| 加载成功但 attach 失败 | `delegate_attachs` 未覆盖，或钩子本身权限不足 | 看 link 类型与 `perf_event_paranoid` |

## 进阶方向

1. 逐版本对比 `kernel/bpf/token.c` 与 uapi，整理 token 字段、命令号与校验逻辑的演进表。
2. 研究 token 与 BPF link 的组合：link 创建时是否也接受 token，哪些 link 类型不支持。
3. 在容器 runtime 里复现「父进程挂载、子进程加载」，测量 token 传递前后的权限差异。
4. 建立 fdinfo/mountinfo/audit 三源关联脚本，把「创建—传递—加载—attach」还原成时间线。
5. 分析发行版回填差异，找出「主线有、发行版没有」的校验点，作为题目环境识别依据。

## 参考来源

- [BPF 文档索引](https://docs.kernel.org/bpf/index.html)（访问于 2026-12-14）
- [bpf() 系统调用 API 文档](https://docs.kernel.org/bpf/syscall_api.html)（访问于 2026-12-14）
- [BPF 常见问题](https://docs.kernel.org/bpf/faq.html)（访问于 2026-12-14）
- [kernel/bpf/token.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/kernel/bpf/token.c)（访问于 2026-12-14）
- [kernel/bpf/inode.c（bpffs 挂载选项）](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/kernel/bpf/inode.c)（访问于 2026-12-14）
- [include/uapi/linux/bpf.h](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/include/uapi/linux/bpf.h)（访问于 2026-12-14）
- [bpf(2) 手册页](https://man7.org/linux/man-pages/man2/bpf.2.html)（访问于 2026-12-14）
- [kernel sysctl 文档](https://docs.kernel.org/admin-guide/sysctl/kernel.html)（访问于 2026-12-14）
