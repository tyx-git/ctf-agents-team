---
title: "CTF Pwn - LSM 与安全模块：策略绕过与提权路径"
categories: ["pwn"]
topics:
  - "LSM hook 框架与 security_* 调用点"
  - "SELinux 策略加载与 enforcing 切换；AppArmor profile 与 /proc/self/attr"
  - "Landlock 规则集与 ABI 版本"
  - "capability 与 no_new_privs 的组合语义"
  - "BPF LSM 程序类型与常见策略绕过"
signals:
  - "/sys/kernel/security/lsm 列出 capability,yama,landlock，说明 LSM 栈已注册且可按名定位模块"
  - "存在 /sys/fs/selinux 或 /sys/module/apparmor，说明对应 LSM 在运行并带策略"
  - "/proc/sys/kernel/unprivileged_bpf_disabled 为 0，且 /sys/kernel/security/lsm 含 bpf，可挂 LSM 程序"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - LSM 与安全模块：策略绕过与提权路径

> **适用版本**：Linux 5.15–6.12 主线（Landlock 需 5.13+，`lsm_id` 与三档 order 需 6.4+，BPF LSM 需 5.7+），CTF 常见 5.15 / 6.1 / 6.6 定制内核
> **最后更新**：2026-12-10
> **覆盖**：LSM hook 链与 `security_*` 调用点、SELinux 与 AppArmor 的策略面、Landlock 规则集与 ABI、capability 与 no_new_privs 的组合语义、BPF LSM，以及拿到内核读写之后怎么拆掉策略门再读 flag
> **参考**：内核 `security/` 源码与 `Documentation/userspace-api/` 下的 LSM 与 Landlock 文档、SELinux Project、AppArmor 官方文档、`bpf` LSM 内核 selftests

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

LSM 题的第一步永远不是打洞，而是搞清楚"谁在拒绝我"。同一个 `EACCES` 可能来自 DAC、capability、SELinux、AppArmor、Landlock 或链上的 BPF 程序，六者的绕法完全不同；先读下面六个信号，按后文的决策表把范围压到一层。

**信号：`/sys/kernel/security/lsm` 可读**：内容是按生效顺序列出的模块名，`capability` 一定在其中（开了 lockdown 时它可能排在 `lockdown` 之后），后面跟 `yama`、`integrity`、`selinux`、`apparmor`、`landlock`、`bpf` 的子集。列出谁，就直接决定了后面拆哪一层；文件 0444，要先挂上 securityfs 才看得见。

**判读：`/proc/self/attr/current` 的返回值形态**：回显 `u:r:域:s0` 是 SELinux，回显 `profile (enforce)` 或 `unconfined` 是 AppArmor。两者都返回时说明 SELinux 与 AppArmor 同时编进内核，但通常只有一个生效，看 `/sys/kernel/security/lsm` 的完整列表确认。

**信号：存在 `/sys/fs/selinux`（selinuxfs）**：能挂载并读到 `enforce`、`policyvers`、`class/`，说明内核编了 SELinux 且没有带 `selinux=0`。`enforce` 为 1 就是 enforcing；写它需要 `CAP_MAC_ADMIN`，普通 root 也可能写不动。

**信号：存在 `/sys/module/apparmor/parameters/enabled`**：`enabled` 给 Y/N，`mode` 给全局模式。AppArmor 是路径型策略，`/proc/self/attr/current` 里 `unconfined` 表示没有 profile 约束，此时文件访问只剩 DAC 与 capability。

**判读：`/proc/self/status` 里 `NoNewPrivs: 1` 或 `Seccomp: 2`**：说明用户态沙箱已落地，`setuid`、file capability 全部失效，Landlock 与 seccomp 只能继续叠加、不能撤销。此时再谈"exec 一个 setuid 程序提权"是死路。

**信号：`/proc/sys/kernel/unprivileged_bpf_disabled` 为 0**：无特权 BPF 仍可用，但只覆盖 socket filter 一类；真正的 `BPF_PROG_TYPE_LSM` 仍要 `CAP_BPF` 加 `CAP_PERFMON`。若 `/sys/kernel/security/lsm` 里出现 `bpf`，说明有 LSM 程序挂在链上，策略可能来自 BPF 而不是 SELinux。

判读决策（按序命中即停）：

1. 列表里有 `selinux` 且 `enforce` 为 1：先想"关 enforcing 或换 sid"，AppArmor 这时基本可以忽略。
2. 只有 `apparmor`：看 `/proc/self/attr/current`，`unconfined` 就把注意力转回 DAC 与 capability，别过度设计。
3. 只有 `landlock`：说明沙箱是题目自己在用户态做的，先找 restrict 之前打开的 fd 或 ABI 缺口。
4. 列表里有 `bpf`：先 `bpftool link list` 确认钩子存在，策略可能完全来自 BPF 程序而不是 SELinux。

## 核心知识点

### 1. LSM hook 链与 security_* 调用点

`security/security.c` 是分发中心：每个 `security_xxx()` 包装一条 hook，模块用 `DEFINE_LSM()` 声明、用 `LSM_HOOK_INIT()` 把函数挂进 hook 表（6.11 及以前是 `security_hook_heads` 的 hlist，6.12 起换成 `static_calls_table` 静态调用）。链上按生效顺序调用，遇到第一个非零返回值就停，所以用户态通常只看到 `EACCES`（SELinux/AppArmor 的典型值）或 `EPERM`（capability 的典型值）。

- `security_bprm_check()` 在 `execve` 读完文件、替换映像之前调用，SELinux 的域转换与 AppArmor 的 profile 切换都在这里；返回负值则 `execve` 失败，进程留在旧域。
- `security_bprm_creds_for_exec()` 更早，负责算新 cred：commoncap 在这里处理 setuid 位与文件 capability，`no_new_privs=1` 时把 `bprm->secureexec` 置 1 并跳过提权。想劫持 exec 后的身份，动这条链比事后 `commit_creds` 更细。
- `security_file_open()` 与 `security_inode_permission()` 是读 flag 的必经点；Landlock 的读权限在 open 时判一次，open 成功之后再 `read` 不复查，这是"先 open 再 restrict 仍可读"的根因。
- `security_task_fix_setuid()`、`security_task_prctl()`、`security_ptrace_access_check()` 分别管 setuid 收尾、`PR_SET_NO_NEW_PRIVS` 这类敏感 prctl、以及 ptrace 与 yama。
- 对象 blob：`lsm_blob_sizes` 的 `lbs_cred`/`lbs_file`/`lbs_inode`/`lbs_superblock` 决定每个对象尾部追加多少字节，`lsm_cred()` 用固定偏移取自己那段。`cred->security` 里 SELinux 的 `sid` 是"改一个字段就换域"的最短路径。
- 6.4 起 `DEFINE_LSM()` 的 order 收敛成 `LSM_ORDER_FIRST`（capability、lockdown）、`LSM_ORDER_MUTABLE`（yama/selinux/apparmor/bpf）、`LSM_ORDER_LAST`（landlock）三档；landlock 必须最后，它要把其他 LSM 的判定当上游再叠一层。
- 顺序由 `CONFIG_LSM` 与命令行 `lsm=` 决定，启动日志有一行 `LSM: initializing lsm=...`；能让模块不加载的启动参数，永远比运行期硬拆省事。
- `security_add_hooks()` 在模块 init 时一次性注册，hook 头与静态调用表都落在 `__ro_after_init` 段；运行期改它们要先处理只读映射（关 CR0.WP 或让任意写打到 rodata），不是拿个写原语就能改。
- 链的短路语义容易误判：第一个拒绝之后，排在后面的模块根本不会被调用；反过来把"放行"的模块排前面也没有意义，链上没有"多数票"。
- hook 参数形态决定可控面：`file_open` 给 `struct file *`，`inode_permission` 给 `inode` 与 `mask`，`bprm_check` 给 `linux_binprm *`；改 hook 参数里的字段（例如 `bprm->cred`）比改返回值更隐蔽。
- 6.12 起 hook 调用从链表换成 static call 直跳，改 `security_hook_heads` 在新内核上直接失效，得改 `static_calls_table` 里的目标；老内核才是链表，动手前用两个符号名各 grep 一遍。

### 2. SELinux：策略加载、enforcing 与域转换

selinuxfs 挂在 `/sys/fs/selinux`：`enforce` 是 enforcing 开关（写 `0` 等价 `setenforce 0`），`policyvers` 报内核支持的最高策略版本，`load` 接受编译好的二进制策略，`class/` 与 `policy/` 暴露类与权限名。这些节点的写操作都要 `CAP_MAC_ADMIN`。

- 策略加载：写 `load` 触发 `security_load_policy()`，先校验 magic 与版本（必须不超过 `policyvers`），再走 `policydb_read()`；版本不匹配时 `dmesg` 会留下 `SELinux: policy load failed` 一类记录，这是最常见失败。
- 状态量：全局 `struct selinux_state selinux_state`，字段 `enforcing`、`checkreqprot`、`policycap`。`avc_has_perm_noaudit()` 在 `enforcing` 为 0 时只写审计不返回拒绝，这是"拿到任意写先写一个 0"的理论依据。
- 关 enforcing 不等于策略消失：`neverallow` 只在编译期生效，运行期仍有类型计算，只是不拦；SELinux 还支持按域 permissive，不是全局一刀切。
- 域转换：`selinux_bprm_check_security()` 用 `security_transition_sid()` 算新 scontext，`execve` 到带 `entrypoint` 的域就换域；`/proc/self/attr/current` 回显 `u:r:域:s0`，`/proc/self/attr/exec` 可预置下一次 exec 的域。
- 文件侧：flag 的标签来自 `file_contexts`，`ls -Z` 看 `tcontext`，`dmesg` 里 `avc: denied { read } ... tclass=file` 给出被拒的完整三元组；uid 变成 0 但域还是 `untrusted_app` 时，读 flag 照样 `EACCES`。
- 利用侧三条腿：把 `selinux_state.enforcing` 写 0；把当前 `cred->security` 指向的 `task_security_struct` 的 `sid`/`osid` 改成 `SECINITSID_KERNEL`(1) 或某个 permissive 域；patch `avc_has_perm` 开头为 `xor eax,eax; ret`。前者要符号地址，中者只要 cred 地址，后者要文本段写权限。
- 按域 permissive 比全局关更隐蔽：`semanage permissive -a 域` 会在 `policydb->permissive_map` 里置位，`avc_has_perm` 先查这张位图；改一个位比改 `enforcing` 的动静小。
- 策略加载 errno 对照：`EINVAL` 多为版本或 magic 不符，`ENOMEM` 是策略过大，`EPERM` 是缺 `CAP_MAC_ADMIN`；先看这三个再读内容，能省掉一半调试。
- `checkreqprot` 自 5.7 起固定为 0 并逐步废弃，别再把它当开关；`/sys/fs/selinux/avc/cache_stats` 给命中率，新规则不生效时先怀疑 AVC 缓存。
- 题目侧：`seinfo -t` 列类型，`sesearch -A -s 域 -t 类型 -c file` 查现有 allow 规则，比对着 `chcon` 盲试快得多。
- 策略未加载时 `selinux_initialized()` 为假，多数 hook 直接返回 0；别把"没策略"当成"策略放行"，先确认 `/sys/fs/selinux/policy` 能否读出内容。
- AVC 以 `(ssid, tsid, tclass, perms)` 为键，`sid` 与 `osid` 分别用于当前判定和 exec/ptrace 的旧值检查；只改一个字段时行为可能只变一半，两个一起改更稳。

### 3. AppArmor：profile 与 /proc/self/attr

AppArmor 是路径型 MAC：profile 用 `/usr/bin/**` 这类路径通配把程序绑到规则集上，没被任何 profile 命中的进程处于 `unconfined`，等同普通 DAC。模块参数在 `/sys/module/apparmor/parameters/`，`enabled` 给 Y/N，`mode` 给全局模式（enforce/complain/kill）。

- 策略接口在 apparmorfs：`/sys/kernel/security/apparmor/` 下的 `.load`、`.replace`、`.remove` 与 `profiles/`；写策略要 `CAP_MAC_ADMIN`，且得先挂 securityfs，而挂载 securityfs 本身要 `CAP_SYS_ADMIN`。
- 当前身份：读 `/proc/self/attr/current` 得 `profile (enforce)` 或 `unconfined`；写 `changeprofile <name>` 切到已加载的 profile，写 `exec <name>` 只影响下一次 `execve`。较新内核另给 `/proc/self/attr/apparmor/current`，避免与 SELinux 抢同一个 attr 文件。
- profile 里的 `ix`/`ux`/`px`/`cx` 决定 exec 后是否换 profile：`ux` 是以 unconfined 执行，`px` 是继承父 profile，`cx` 是子 profile。目标 profile 若放行 `ux /bin/sh`，直接 exec 就出沙箱，不需要内核漏洞。
- 模式：`complain` 只记日志不拒绝，`enforce` 拒绝并审计，`kill` 直接杀进程。`dmesg` 里的 `apparmor="DENIED"` 记录带 `profile=`、`name=`、`requested_mask=`，比 SELinux 的 avc 直白。
- 绕过：有内核写时改 `aa_g_profile_mode`（符号名按目标 vmlinux 复核）或直接清当前 `aa_label` 上的模式位；有 root 但无 `CAP_MAC_ADMIN` 时打不开 apparmorfs，只能走 `ux`/`px` 规则或找 `change_hat` 的遗留面。
- `aa_change_profile()` 的 `AA_CHANGE_ONCE` 让切换只能单向，`AA_CHANGE_TEST` 只校验不切换；栈式 profile（`&` 语法）还会把父子规则做交集，别假设切进去就完全自由。
- `apparmor_parser -Q` 只编译不加载，`-r` 替换、`-R` 删除；拿不到策略源文件时，可以直接 dump 内核里的 profile 结构反推规则。
- 规则按路径匹配，硬链接与 bind mount 会让同一 inode 有多条路径，规则粒度与绕过点都在这里；`mount --bind` 到白名单目录是常见思路。
- 写 `/proc/self/attr/current` 只改当前 task，线程之间不同步；多线程程序里可以用它制造"一个线程受限、另一个不受限"的错位。
- `pam_apparmor` 在登录时切 profile，容器题里常被用来把 shell 关进受限 profile；遇到 ssh 或 su 入口的题，先看 `/etc/pam.d/` 有没有挂它。

### 4. Landlock：规则集与 ABI 版本

Landlock 是唯一给无特权进程用的可叠加 LSM：三个 syscall 组一套规则集，规则只收紧不放松，`restrict_self` 之后进程与全部子孙永久受限，没有任何撤销接口。

```c
int fd = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
/* attr.handled_access_fs 置位的权限从此由 Landlock 接管 */
struct landlock_path_beneath_attr pb = { .allowed_access = ALLOW, .parent_fd = open("/", O_PATH) };
syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
syscall(SYS_landlock_restrict_self, fd, 0);
```

- ABI 查询：`landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`，flags 传 1，返回 1 到 N；ABI 1 是 5.13 的基础文件权限，2 是 5.19 的 `REFER`，3 是 6.2 的 `TRUNCATE`，4 是 6.7 的 TCP bind/connect，5 是 6.10 的 `IOCTL_DEV`，6 是 6.12 的 `scoped`（抽象 unix socket 与信号）。再往后按返回号实测，别背表。
- `struct landlock_ruleset_attr` 是 `handled_access_fs`、`handled_access_net`、`scoped` 三个 `__u64`；`struct landlock_path_beneath_attr` 是 `allowed_access` 加 `__s32 parent_fd` 的 packed 结构，`sizeof` 为 12。
- 权限位：`EXECUTE` 1<<0、`WRITE_FILE` 1<<1、`READ_FILE` 1<<2、`READ_DIR` 1<<3、`REMOVE_DIR` 1<<4、`REMOVE_FILE` 1<<5、`MAKE_*` 1<<6 到 1<<12、`REFER` 1<<13、`TRUNCATE` 1<<14、`IOCTL_DEV` 1<<15。
- 硬约束：`restrict_self` 要求调用方有 `CAP_SYS_ADMIN` 或已置 `no_new_privs`，否则 `EPERM`；ABI 11 起可用 `LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS` 把置位与成功绑定。层数上限 16，超了返回 `E2BIG`；内核没开或启动时被禁则 `EOPNOTSUPP`。
- 已知缺口：open 早于 restrict 的 fd 仍可 `read`/`mmap`，用 `SCM_RIGHTS` 传一个进去就绕过；`/proc/<pid>/fd/*` 与 nsfs 里的特殊对象无法被规则显式覆盖；`chroot` 不被禁止（`mount`/`pivot_root` 才是）；`IOCTL_DEV` 只对新打开的 fd 生效。
- 网络规则：`struct landlock_net_port_attr` 是 `allowed_access` 加 `port` 两个 `__u64`，`port` 为 0 表示允许 autobind；`LANDLOCK_RULE_NET_PORT` 只在 ABI 4+ 可用，旧内核上添加该规则返回 `EINVAL`。
- 语义细节：重复添加同一对象按位或合并 `allowed_access` 而非覆盖，想收紧只能新建规则集再叠一层；跨目录 rename/link 在 `REFER` 未授权时返回 `EXDEV` 而不是 `EACCES`，脚本要按 errno 分流。
- ABI 8 之前 `restrict_self` 只作用于调用线程，同进程的其他线程不受限；多线程目标里这是最省事的绕过面。denial 走 audit 子系统而非普通 printk，审计被关时只能靠行为对照确认规则是否生效。

### 5. capability 与 no_new_privs 的组合语义

`security/commoncap.c` 把 capability 做成第一个 LSM：`cap_capable()` 拿 `cred->cap_effective` 与 user namespace 里的目标集比较，`cap_bprm_creds_from_exec()` 在 exec 时从文件 xattr `security.capability` 和 setuid 位算新 cred。

```c
prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0);   /* 1 = 已锁死，不可逆 */
capget(&hdr, data);                       /* 读 CapEff/CapPrm/CapBnd 位图 */
/* no_new_privs=1 时，exec 带 setuid 或 file cap 的程序，euid 也不会变 */
```

- `no_new_privs` 置位后，`cap_bprm_creds_for_exec()` 把 `bprm->secureexec` 置 1，setuid 与 file capability 都失效，`execve` 仍成功但 euid 不变；`prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` 一旦置位不可清除，arg2 非 1 直接 `EINVAL`。
- 这条语义是用户态沙箱的地基：seccomp 过滤器在无 `CAP_SYS_ADMIN` 时要求它，Landlock 在无 `CAP_SYS_ADMIN` 时也要求它。反过来，若目标里它没置位，`execve` 一个带 cap 的二进制就是合法提权，不必打内核。
- `capset` 的约束是新 effective/permitted 必须是旧集合的子集，除非有 `CAP_SETPCAP`；bounding set 只能减不能加，`PR_CAPBSET_DROP` 不可逆；`SECBIT_NOROOT` 让 uid 0 不再自动拿全量 cap。
- `commit_creds(prepare_kernel_cred(0))` 给的是 uid 0 加全量 cap，但它只改 `cred`，不改 LSM 域。SELinux 判的是 `sid` 不是 uid，所以这一步之后读 flag 仍可能 `EACCES`。
- 顺序建议：先拿 cap/root（打内核），再拆 LSM（写 `enforcing`、换 `sid`、patch 判定函数），最后读 flag；两件事都不做就只会在 `avc: denied` 里空转。
- 排查用 `grep -E 'Cap(Eff|Prm|Bnd|Amb)|NoNewPrivs|Seccomp' /proc/self/status`，配合 `capsh --decode=` 把十六进制翻成名字，能一眼看出是 cap 不够还是策略挡住。
- `cap_capable()` 比的是目标 user namespace 的 `ns_capable`，嵌套 userns 里的 root 只对该 namespace 有效，出 namespace 就回到 0 cap；容器题里"root 却不是 root"多半是这一条。
- `PR_SET_KEEPCAPS` 让 setuid 后保留 permitted，effective 仍被清，要恢复得自己 `capset`；`SECBIT_NO_SETUID_FIXUP` 阻止 setuid 时重置 cap，容器运行时常用这套组合。
- `/proc/sys/kernel/cap_last_cap` 给最大 cap 号，遍历 `capget` 时按它设边界；`AT_SECURE` 在 auxv 里，glibc 靠它决定是否降权，自己写 loader 时注意这条会影响 setuid 行为。

### 6. BPF LSM：程序类型与策略绕过

`bpf` LSM 允许用 BPF 程序挂原生 hook，5.7 以 KRSI 名义合入。它只有内核编了 `CONFIG_BPF_LSM` 且 `bpf` 出现在 `CONFIG_LSM`（或 `/sys/kernel/security/lsm`）时才生效，程序类型是 `BPF_PROG_TYPE_LSM`。

- 挂载方式与 `BPF_PROG_TYPE_TRACING` 相同：程序加载时用 `attach_btf_id` 指向某个 `bpf_lsm_*` hook，再用 `bpf_link_create()` 建 link（早期内核走 raw tracepoint 的 btf_id 路径）。要有 `CAP_BPF` 加 `CAP_PERFMON`，老内核等价于 `CAP_SYS_ADMIN`。
- hook 由 `kernel/bpf/bpf_lsm.c` 给每个可挂点生成一个弱符号 nop，常见有 `bpf_lsm_file_open`、`bpf_lsm_inode_permission`、`bpf_lsm_bprm_check_security`、`bpf_lsm_task_fix_setuid`；返回值语义与原生 hook 相同，0 放行、负 errno 拒绝。
- 校验：`bpf_lsm_verify_prog()` 要求程序的 `attach_btf` 确实是 LSM 类型；可睡眠 hook 与不可睡眠 hook 分开判定，在 `inode_permission` 这类不可睡眠点里调会睡眠的 helper 会被拒。
- 绕过：有 root 就 `bpf_link_detach()` 或关掉 link fd 拆自己的钩子；有内核写就把 `link->prog` 换成放行程序或清掉 trampoline；纯用户态则找 hook 的判定粒度问题——只比对 `dentry->d_name.name` 的 hook 可以用 bind mount、硬链接或 `/proc/self/fd` 重开绕过。
- 识别：`bpftool prog list` 看类型为 `lsm` 的程序与 `attach_btf_id`，`bpftool link list` 看挂了哪些；`/proc/sys/kernel/unprivileged_bpf_disabled` 为 1 或 2 时，这条路只剩已加载程序本身可利用。
- 注意 BPF LSM 只增不减：链上已有 `selinux`/`apparmor` 时，BPF 程序的 0 只是不额外拒绝，不能让上游的拒绝变成放行。
- `bpftool btf dump file /sys/kernel/btf/vmlinux format c` 里能直接找到全部 `bpf_lsm_*` 原型，比翻源码快，也能确认目标 hook 在本版本是否存在。
- link 被 pin 在 bpffs 时关 fd 不会 detach，要先删 pin；`bpf_link_detach()` 到 5.7 之后才稳定，老内核只能靠关 fd 或卸载程序集。
- 可睡眠与不可睡眠 hook 的 helper 白名单不同，`bpf_lsm_is_sleepable_hook()` 是分界线；写绕过程序前先确认目标 hook 落在哪一侧，否则加载就被拒。
- `unprivileged_bpf_disabled=2` 时连 JIT 与大部分 map 都受限，BPF LSM 只剩"已加载程序本身可被利用"这一条路，别再花时间自己挂程序。

## 攻击链与解题流程

内核 pwn 到了 `commit_creds` 那一步只完成一半，剩下的读完 flag 才是收尾。下面五步按"先认清拒绝来源，再拆门，最后验证"排列，每步的命令都可以直接粘。

### Step 1：盘清 LSM 栈与当前身份

**目的**：确认哪几层 LSM 在跑、自己被判在哪个域，决定后面拆全局策略还是改局部凭据。
**命令**：`cat /sys/kernel/security/lsm`、`cat /proc/self/attr/current`、`grep -E 'Cap(Eff|Prm|Bnd)|NoNewPrivs|Seccomp' /proc/self/status`、`uname -r` 四条一起跑，再 `dmesg | grep -iE 'LSM: initializing|landlock|apparmor'` 看启动顺序。
**失败分支**：securityfs 没挂时 `/sys/kernel/security/lsm` 不存在，改看 `/proc/filesystems` 里有没有 `selinuxfs`、`/sys/module/apparmor` 是否可读；两处都没有说明只剩 capability，回到普通内核提权。

### Step 2：定位到底是谁在拒绝

**目的**：把"权限不够"拆成 DAC、capability、LSM 三类，避免在错误的层上浪费时间。
**命令**：`dmesg | grep -E 'avc: denied|apparmor="DENIED"'`，SELinux 看 `scontext`/`tcontext`/`tclass`，AppArmor 看 `profile=`/`name=`/`requested_mask=`；再 `ls -lZ /flag` 与 `getfacl /flag` 对照。
**失败分支**：`dmesg` 被 `dmesg_restrict=1` 挡住时读 `/dev/kmsg` 或 `/var/log/audit/audit.log`；审计被关时只能靠对照实验——同一份 flag 换个路径、换个 fd 重开，观察 errno 变化。

### Step 3：先拿内核原语，再谈策略

**目的**：LSM 的判定在内核里，用户态绕不过去；先把任意读、任意写或 `commit_creds` 拿到手。
**命令**：按目标漏洞走常规内核链，落地后确认 `id` 与 `/proc/self/status` 的 `CapEff` 已变；再 `cat /proc/kallsyms | grep -E ' selinux_state$| security_hook_heads$| static_calls_table$'` 取全局量地址（两个 hook 表符号按版本二选一）。
**失败分支**：`kptr_restrict=1` 时 kallsyms 全 0，改从 `/sys/module/*/sections/`、root 视图的 kallsyms 或直接扫 `vmlinux` 符号表拿偏移；`CONFIG_RANDOMIZE_BASE` 下记得先泄漏基址。

### Step 4：拆掉当前域的门

**目的**：让读 flag 的那次 `open` 通过 LSM 判定，优先选代价最小、副作用最少的一条。
**命令**：`selinux_state.enforcing` 写 0；或把 `cred->security` 指向的 `task_security_struct.sid`/`osid` 改成 1（kernel 域）；或把当前 `aa_label` 的模式位清掉；Landlock 没有撤销接口，只能改规则集对象或 patch 判定函数。
**失败分支**：写 0 后仍 `EACCES`，说明拒绝来自 AppArmor 或 BPF LSM，回去看 Step 2 的日志；改 `sid` 后 `avc` 变成 `tcontext` 不匹配，说明文件标签不在你换到的域权限集里，改换 permissive 域或直接 patch `avc_has_perm`。

### Step 5：读 flag 并验证没有被二次拦截

**目的**：确认拿到的确实是 flag，而不是被 seccomp 或 fd 层截断的半截内容。
**命令**：`cat /flag` 之外再试 `open` 加 `read` 的裸 syscall、`sendfile` 到 stdout、`/proc/self/fd` 重开，三路都成功才算通；最后 `dmesg | tail` 确认没有新的 denied 记录。
**失败分支**：`open` 成功但 `read` 返回 `EPERM`，多半是 seccomp 而非 LSM，回到 `seccomp-tools dump` 看过滤器；读到的是空文件或旧内容，检查是不是 overlay 或 bind mount 下的另一份。

收尾渠道选最短的那条：能改状态量就不 patch 代码，能换域就不拆模块，能 detach link 就不打 verifier。

## 常见变体与绕过

- 变体：root 已拿到（`uid=0`、`CapEff=ffffffffff`），读 flag 仍 `EACCES` → 应对：这是 SELinux/AppArmor 的域检查，不是 DAC；先看 `dmesg` 的 avc 或 apparmor 记录，再决定写 `enforcing` 还是换 `sid`。
- 变体：`/sys/fs/selinux` 存在但 `enforce` 写不进去 → 应对：写它要 `CAP_MAC_ADMIN`，容器里的 root 常缺这一位；改打 `selinux_state.enforcing` 字段或 `avc_has_perm`，别在 sysfs 上死磕。
- 变体：flag 被 profile 的路径规则挡住，但 `/bin/sh` 在 `ux` 白名单里 → 应对：直接 `execve("/bin/sh")` 出沙箱，这是 AppArmor 的配置错误，不需要内核漏洞。
- 变体：题目用 Landlock 做用户态沙箱，进程本身没有内核漏洞 → 应对：找 restrict 之前打开的 fd（含 stdin/stdout、日志 fd、socket），用 `SCM_RIGHTS` 或 `/proc/self/fd/N` 复用；再看 ABI 版本，低版本不拦 `truncate`、`ioctl`、TCP。
- 变体：`no_new_privs` 没置位，题目只靠 setuid 二进制守 flag → 应对：`execve` 带 file capability 或 setuid 的程序即可提权；先 `getcap -r /` 扫一遍，别急着打内核。
- 变体：`/sys/kernel/security/lsm` 里出现 `bpf`，且 `bpftool link list` 有 lsm 类型 link → 应对：先看该程序比对什么字段，只比文件名的用 bind mount 或硬链接绕；有 root 则直接 detach link。
- 变体：`lsm=` 启动参数把模块顺序改过，`landlock` 不在最后 → 应对：说明出题人改了 `CONFIG_LSM`，landlock 的叠加语义可能不完整，重点测"先 open 后 restrict"和"继承给子进程"两处是否符合预期。
- 变体：只剩 capability 一层，`CapEff` 看起来是全量但写 `/etc/shadow` 失败 → 应对：查 `CapBnd` 与 `securebits`，bounding set 被砍时 `CapEff` 再满也拿不到被裁掉的位。

## 工具与脚本模板

- 环境侦察
    - `cat /sys/kernel/security/lsm`：一行列出全部生效模块，配合 `dmesg | grep 'LSM: initializing'` 看真实加载顺序，两者不一致时以启动日志为准。
    - `cat /proc/self/attr/current` 与 `cat /proc/self/attr/exec`：分别给当前域与下次 exec 的域，SELinux 形如 `u:r:域:s0`，AppArmor 形如 `profile (enforce)`。
    - `grep -E 'Cap(Eff|Prm|Bnd|Amb)|NoNewPrivs|Seccomp' /proc/self/status`：一行拿到 capability 位图、`no_new_privs` 与 seccomp 模式，判断是否已被用户态沙箱锁死。
- 策略观测
    - `dmesg | grep -E 'avc: denied|apparmor="DENIED"'`：LSM 拒绝的唯一低成本证据，SELinux 给 `scontext`/`tcontext`/`tclass`，AppArmor 给 `profile`/`name`/`requested_mask`。
    - `ls -Z /flag; getfacl /flag; getcap -r / 2>/dev/null`：分别看 SELinux 标签、POSIX ACL、文件 capability，三样一起才能排除 DAC 与 file cap 的干扰。
    - `cat /sys/fs/selinux/policyvers; cat /sys/fs/selinux/enforce; ls /sys/fs/selinux/class | head`：确认策略版本、enforcing 状态与可用类，写 `load` 之前先对版本。
    - `cat /sys/module/apparmor/parameters/enabled /sys/module/apparmor/parameters/mode`：确认 AppArmor 是否启用与全局模式，`complain` 下拒绝只记日志，容易误判成"没拦住"。
- 规则与程序
    - `aa-status` 与 `bpftool prog list` / `bpftool link list`：前者列已加载 profile 与模式，后者列 lsm 类型程序及其 `attach_btf_id`，确认策略来源。
    - `seccomp-tools dump ./chall`：确认沙箱里是否还有 seccomp，`read`/`open` 被拦时先修 seccomp 再谈 LSM，别把两者混为一谈。
    - `sesearch -A -s 域 -t 类型 -c file` 与 `seinfo -t`：枚举现有 SELinux allow 规则与类型表，定位被拒的那一条，比 `chcon` 乱试可靠。
- 内核侧
    - `pahole -C selinux_state -C task_security_struct -C aa_label vmlinux`：把 `enforcing`、`sid`/`osid`、`aa_label` 模式位的偏移钉死，别用二手偏移表。
    - `grep -E ' (selinux_state|security_hook_heads|static_calls_table|aa_g_profile_mode)$' /proc/kallsyms`：拿全局量与 hook 表地址，配合任意写直接改状态，比 patch 代码页稳。

## 易错点与验证

| 现象 | 原因 | 对策 |
|---|---|---|
| `uid=0` 但 `cat /flag` 仍 `EACCES`，`dmesg` 有 `avc: denied` | SELinux 判 `sid` 不判 uid，`commit_creds` 没换域 | 写 `selinux_state.enforcing` 为 0，或把 `task_security_struct.sid` 改成 kernel 域 |
| 写了 `/sys/fs/selinux/enforce` 返回 `EPERM` | 该节点要 `CAP_MAC_ADMIN`，容器 root 的 bounding set 里常被去掉 | 改内核里的 `enforcing` 字段，或在提权前先确认 `CapBnd` 是否含该位 |
| Landlock 规则加完仍能读 flag | 读权限在 `open` 时判，fd 是 restrict 之前打开的 | 关闭继承 fd 后再测，或用 `SCM_RIGHTS` 复现"先开后禁"的绕过 |
| `landlock_restrict_self` 恒 `EPERM` | 未置 `no_new_privs` 且没有 `CAP_SYS_ADMIN` | 先 `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)`，或改用 ABI 11 的 `NO_NEW_PRIVS` 标志 |
| `execve` 一个 setuid 程序后 euid 没变 | `no_new_privs=1`，`bprm->secureexec` 已置位 | 该路径已死，改打内核或找未置位的子进程；先查 `/proc/self/status` 的 `NoNewPrivs` |
| AppArmor 的 `mode` 是 complain，规则却像生效了 | complain 只记日志不拒绝，真正拒绝来自 SELinux 或 DAC | 用 `dmesg` 的 `apparmor="DENIED"` 与 avc 记录分别定位，别把两层混在一起 |

验证要点：

- 每改一个状态量，先读回原值再写，用同一路径复读确认生效；`enforcing` 这类字段写 0 后应能从 `/sys/fs/selinux/enforce` 看到回显变化。
- 用"同一份 flag 三种打开方式"做对照：普通 `open`、`/proc/self/fd` 重开、`sendfile`，三者行为不一致说明拦在 open 层而不是 read 层。
- 关掉一个假设就记一次 `dmesg` 尾部与 `/proc/self/status`，收尾时能解释"为什么第二次写 0 没生效"。
- 在 `vmlinux` 上用 `pahole` 核对结构体偏移后再落地，别把 6.1 的偏移套到 6.6 的题上。
- BPF LSM 相关的题，先用 `bpftool link list` 确认钩子存在再设计绕过，程序可能只是审计用途、根本没有拒绝路径。

## 进阶方向

- LSM hook 的 static call 优化：6.12 起热点 hook 改为直跳，`security_hook_heads` 让位给 `static_calls_table`，按版本验证还能改哪一个，是把"改链表"经验迁移到新内核的关键。
- `cred->security` blob 的跨 LSM 布局：多个 LSM 同时开启时每个模块按 `lsm_blob_sizes` 占一段，改错偏移会同时破坏 AppArmor 与 SELinux 的判定，是练手布局的好目标。
- SELinux 策略的二进制格式：`policydb_read()` 的 magic、版本、符号表与 `avtab`，读懂后可以伪造一份极简策略让内核加载成 permissive。
- Landlock 的规则集对象：`struct landlock_ruleset` 与 `landlock_hierarchy` 的引用计数、`LANDLOCK_RULE_PATH_BENEATH` 的红黑树，是"用户态沙箱被内核漏洞拆掉"的少见面。
- BPF LSM 与 verifier 的交界：LSM 程序的返回值处理、可睡眠 hook 限制，以及 `bpf_link` 生命周期，都是策略绕过与内核提权的双重入口。
- capability 的 user namespace 语义：`ns_capable()` 与 `cap_capable()` 在嵌套 namespace 里的判定差异，常在容器题里被当成"root 却不是 root"。
- AppArmor 的 profile 栈与 `change_hat`：栈式 profile 的交集语义、hat 的魔术 token，是纯用户态逃逸里最容易被忽略的一层。
- 审计面本身也是信息源：`auditctl -l` 看规则、`/var/log/audit/audit.log` 看原始记录，很多题把关键线索留在被拒日志而不是 flag 路径上。

## 参考来源

1. Linux 内核 `security/` 目录：`security.c` 的 hook 分发、`commoncap.c` 的 capability 语义、`selinux/`、`apparmor/`、`landlock/` 三个模块的实现。
2. 内核文档 `Documentation/userspace-api/` 下的 LSM 与 Landlock 章节：LSM 栈的顺序、Landlock 的 ABI 表与限制。
3. 内核文档 `Documentation/admin-guide/LSM/` 下的 AppArmor、SELinux、Yama 章节：模块开关、启动参数与接口位置。
4. SELinux Project 官方文档与 `setools` 工具集：策略语言、`avc` 日志字段、`audit2allow` 的用法。
5. AppArmor 官方文档与 `apparmor` 用户态工具：profile 语法、`aa-status`、`apparmor_parser`。
6. man 2 landlock_create_ruleset / landlock_add_rule / landlock_restrict_self 与 man 7 landlock：结构体字段、错误码与 ABI 版本语义。
