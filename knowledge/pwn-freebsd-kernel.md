---
title: "CTF Pwn - FreeBSD 内核利用基础"
categories: ["pwn"]
topics:
  - "FreeBSD 内核对象与 UMA 分配器"
  - "系统调用入口与 copyin/copyout"
  - "Jail 与 capability 模式"
  - "内核信息泄漏与提权原语"
signals:
  - "目标是 FreeBSD 内核模块或 bhyve/jail 环境"
  - "存在可写 /dev 设备或自定义 sysctl 处理函数"
  - "崩溃落在 copyin/copyout 或 UMA 相关帧"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - FreeBSD 内核利用基础

> **适用版本**：FreeBSD 12.x – 14.x，amd64 为主、少量 arm64；内核模块题、jail 越狱题与 bhyve 宿主题通用
> **最后更新**：2026-12-10
> **覆盖**：UMA 与 malloc(9) 分配器、syscalls.master 与 sysent 表、copyin/copyout 语义、cdevsw 与 si_drv1 生命周期、jail 与 Capsicum、ucred/sysent/cdevsw 提权原语、KASLR 泄漏与 kgdb 调试
> **参考**：FreeBSD Architecture Handbook、FreeBSD 手册 jail 与 devfs 章节、uma(9)/malloc(9)/copyin(9)/make_dev(9) 手册页、Capsicum 论文、bhyve 与 vmm(4) 设计文档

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

判读句：附件里没有 `bzImage` 却给了 `kernel`/`vmlinux`/`*.ko` 与一个 QEMU 启动脚本时，先假定是 FreeBSD 而不是 Linux。
判读句：看到 `kldstat`、`kenv`、`freebsd-version` 这类只存在于 FreeBSD 的命令，说明 Linux 的 `msg_msg`/`pipe_buffer`/`modprobe_path` 一整套原语全部失效。
判读句：看到 `/dev` 下有自建字符设备且权限是 `crw-rw-rw-`，说明攻击面在 `cdevsw` 的 `d_ioctl`/`d_write`，而不是通用内核堆。
判读句：看到 `sysctl -a` 里出现非标准前缀（`kern.vuln.*`、`security.ctf.*`），说明题目把漏洞放在 `sysctl` handler 的长度或权限校验上。
判读句：看到进程被 `cap_enter` 或 `security.jail.jailed=1` 圈住，说明目标是越狱/逃逸，光有内核写原语还不够。

看到启动脚本里 `-kernel` 指向的文件被 `file` 识别为 `ELF 64-bit ... FreeBSD`，说明是裸内核启动，下一步查 `sysctl kern.osreldate` 与 `kldstat -v`。
看到 `dmesg` 输出里有 `FreeBSD/SMP`、`uma_zalloc`、`WITNESS` 字样，说明是 FreeBSD 且可能开了调试选项，下一步确认是否带 `INVARIANTS`/`KASAN`。
看到崩溃信息是 `Fatal trap 12: page fault while in kernel mode` 且 `fault virtual address` 落在 `0xffffffff8xxxxxxx`，说明踩到了内核代码段附近的错误指针，下一步查 `sysent`/`cdevsw` 是否被改。
看到 `ioctl` 返回 `EFAULT`，说明 `copyin` 地址非法而不是权限不足，下一步反编译 `d_ioctl` 找缺失的 `copyin`。
看到 `sysctl` 写失败且 `errno` 是 `EPERM`，说明 `CTLFLAG_ANYBODY` 没给或 `pr_allow` 没放位，下一步看 `oid_flags` 与 `prison_allow` 判定。
看到 `ls -l /dev/vuln` 是 `0600 root:wheel`，说明需要先拿到 root 组或用 `allow.mount`/`devfs.rules` 打开可见性，下一步查 `jail` 配置与 `devfs` 规则。
看到 `vmstat -z | grep -i vuln` 有独立 zone，说明题目自建了 UMA zone、对象大小可精确控制，下一步算 size class 并规划重占位。
看到 `sysctl security.jail.jailed` 为 1 且自定义节点可写，说明越狱与提权两条路都开着，优先走数据面改 `pr_allow`，成本最低。
看到 `kern.securelevel` 大于 0，说明 `/dev/mem` 与 `kldload` 被封，只能靠内存写改 cred，别再浪费时间找 `/dev/kmem`。
看到 `cap_enter` 之后 `errno` 是 `ECAPMODE`，说明限制已生效，下一步枚举继承下来的 fd 与它们的 `cap_rights`，缺口通常在白名单太宽。
看到 `dmesg` 里 `pid X (exp), uid 0: exited on signal 11`，说明崩在用户态收尾而不是内核原语，先确认提权是否其实已经成功。

**三分钟侦察**

```bash
uname -a; freebsd-version -kru          # 版本与补丁级
kldstat -v | head -40                   # 已加载模块与装载基址
sysctl -a | grep -iE "vuln|ctf|debug"   # 自定义节点
kenv | grep -iE "module_path|smep|pti"  # 缓解措施与模块搜索路径
ls -l /dev | grep "^c"                  # 字符设备的权限
dmesg | tail -40                        # 泄漏与 panic 现场
```

## 核心知识点

### 1. 内存管理：UMA 与 malloc(9)

- FreeBSD 内核堆由 UMA（Universal Memory Allocator）承担，`uma(9)` 里的 `uma_zone_t` 是一类定长对象的 slab 池；`malloc(9)` 只是"按大小 + 类型"映射到对应 zone 的薄壳。
- `MALLOC_DEFINE(M_VULN, "vuln", "CTF vuln buffer")` 生成 `struct malloc_type`，`MALLOC_DECLARE(M_VULN)` 供其他文件引用；`malloc(size, M_VULN, M_WAITOK | M_ZERO)` 的第三参是 flag 而不是类型。
- `M_WAITOK` 允许睡眠等待、`M_NOWAIT` 不允许；`M_ZERO` 清零。在 `d_ioctl`、中断上下文或持自旋锁的路径上误用 `M_WAITOK` 会直接 `sleeping in interrupt` panic。
- malloc 的分桶按 2 的幂近似：16、32、64、128、256、512、1024、2048、4096，超过 `KMALLOC_MAX` 的大块走独立 zone；知道请求长度就能推算对象落在哪个 zone。
- `uma_zcreate(name, size, ctor, dtor, init, fini, align, flags)` 建自有 zone，`uma_zalloc`/`uma_zfree` 取放；要把参数传给 ctor 必须用 `uma_zalloc_arg`。
- 释放的对象进 per-CPU magazine（LIFO），同 CPU 上 `free` 后紧跟一次同尺寸 `alloc` 几乎必然拿回同一地址，这是 UAF 转重占位最稳的一步。
- 跨 CPU 或批量释放会打散 LIFO 顺序；需要堆喷时用大桶 zone（`UMA_ZONE_MAXBUCKET` 一类）或喷多个对象再挑可观测的那个。
- `UMA_ZONE_ZINIT` 每次 alloc 清零、`UMA_ZONE_NOFREE` 不归还、`UMA_ZONE_OFFPAGE` 把 slab 元数据放到页外；审计目标模块先看它用了哪些 flag。
- 用户态侧，`vmspace->vm_map` 是 `struct vm_map`，其中挂 `vm_map_entry` 双向链表（`start`/`end`/`object`/`prot`），entry 背后的物理页由 `vm_page` 数组描述。
- 内核虚拟地址连续不代表物理连续：只有 `kmem_map` 与 UMA 大对象保证，`DMAP` 区才是"物理地址线性映射"。
- amd64 上 `KERNBASE` 是内核镜像装载基址（常见 `0xffffffff80000000`，开 KASLR 后在约 1 GiB 窗口内 2 MiB 对齐随机），`DMAP_BASE` 在 `0xfffffe0000000000` 一带。
- `PHYS_TO_DMAP`/`DMAP_TO_PHYS` 是固定加减，泄漏任意 DMAP 指针等于泄漏物理地址，反之亦然，这是指针换算的核心。
- 判据：回溯里出现 `uma_zalloc`/`uma_zfree`/`malloc`/`free` 帧说明对象归 UMA 管；出现 `pmap_*`/`vm_fault` 说明是页表问题而不是堆。
- 释放后的对象一般不清零（只有 `UMA_ZONE_ZINIT` 才每次归零），所以 UAF 读到的往往是上一任 owner 的残留结构，这是最省力的 info leak 来源。
- 只有同一 size class 才会互相重占位：想用别的结构体压住目标对象，必须把大小凑到同一个桶，差 8 字节就落到隔壁 zone。
- `vmstat -z` 能列出所有 zone 的对象大小、当前 alloc/free 计数与失败次数，用它反推漏洞对象归属哪个 zone 比猜快得多。

### 2. 系统调用面：sysent 与 copyin/copyout

- `syscalls.master` 是唯一事实来源，`make sysent` 生成 `SYS_*` 编号、`struct xxx_args` 与 `init_sysent.c` 里的 `sysent[]` 三件套。
- `struct sysent` 的 `sy_call` 指向实现函数、`sy_narg` 是参数个数、`sy_auevent` 供 audit 使用；未实现的号指向 `nosys`。
- 进入内核后 `struct syscall_args` 记录 `code`/`callp`/`narg`/`args[]`，`syscall()` 先按 `sy_narg` 把用户栈上的参数拷进 `args[]`，再调 `sy_call`。
- 参数里的指针仍然是用户地址，模块开发最典型的第一类错误就是把 `args->buf` 当内核指针直接解引用。
- `copyin`/`copyout`/`copyinstr` 只做地址合法性检查：地址必须落在 `td->td_proc->p_vmspace` 的用户区且可映射，失败返回 `EFAULT`。
- 它们本身不查 `td->td_ucred`；真正的权限判断在 syscall 入口前后的 `priv_check`、`p_candebug` 与 MAC 钩子里，别把 `EFAULT` 当权限拒绝。
- `copyin` 内部走 `vm_fault_quick_hold_pages`，在 amd64 上配 SMAP 的 `stac`/`clac`；绕过它直接解引用用户指针会立刻 #PF（supervisor read from user address）。
- `priv_check(struct thread *td, int priv)` 查当前线程 cred 是否有某项特权，`priv_check_cred(struct ucred *cred, int priv)` 可对别的 cred 做检查（如 `p_candebug`）。
- `cap_check(struct ucred *cred, int cap)` 走 Capsicum 的 `CAP_*` 位，与 `PRIV_*` 是两套编号；capability 模式下 `priv_check` 恒失败是很多越权题的成因。
- `SYS___sysctl` 是统一入口，数字 `oid` 数组由 `sysctl_sysctl_name2oid` 解析成 `struct sysctl_oid *`，再调 `oidp->oid_handler` 或 `sysctl_handle_*`。
- `oid_flags` 里的 `CTLFLAG_RW`/`CTLFLAG_ANYBODY`/`CTLFLAG_MPSAFE`/`CTLFLAG_CAPRD` 决定读写权限与并发；`CTLFLAG_ANYBODY` 加写操作等于任意用户可写的内核入口。
- 自定义节点常写成 `SYSCTL_PROC(_kern, OID_AUTO, vuln, CTLTYPE_STRING | CTLFLAG_RW, 0, 0, vuln_handler, "S", "desc")`，handler 拿到的用户缓冲区长度由 `oid_arg2` 或 `namelen` 决定，算错就是内核栈溢出。
- `oid_arg2` 是 `int` 而不是 `size_t`，负数传进去会被调用方当成超大无符号长度，这是长度校验里最常见的坑。
- `copyinstr` 保证 `\0` 终止但会截断到 `len`，返回 `ENAMETOOLONG` 时内核缓冲区里可能没有终止符，调用方接着 `strlen` 就是越界读。
- 模块还能用 `SYSCALL_MODULE` 在运行时注册新系统调用，看到非标准调用号与 `kern.syscall` 相关节点时，`sysent` 尾部就是新增槽位。

### 3. 设备与驱动：cdevsw 与 /dev 节点

- 注册模板：`static struct cdevsw vuln_cdevsw = { .d_version = D_VERSION, .d_open = vuln_open, .d_close = vuln_close, .d_ioctl = vuln_ioctl, .d_name = "vuln" };` 再 `make_dev`。
- `make_dev(devsw, minor, uid, gid, perms, fmt, ...)` 的第 3–5 个参数就是"谁能打开"；给 `0666` 是明确让你打，给 `0600` 说明要先拿到某个组或 `pr_allow` 放行。
- `make_dev_s` 能带回 `struct cdev *`，`destroy_dev` 释放节点，但已打开的 fd 仍持有引用，这中间就是竞争窗口。
- `fo_ioctl` 链：`sys_ioctl` → `fget` 取 `struct file` → `fo_ioctl(fp, com, data, cred, td)` → `devfs_ioctl` → `d_ioctl(dev, com, data, fflag, td)`。
- 关键点：`d_ioctl` 的 `data` 是用户态指针，内核不会代拷；驱动必须先 `copyin(data, &local, sizeof(local))`，漏了就是任意地址写原语。
- `si_drv1`/`si_drv2` 是 `struct cdev` 上的两个 `void *` 私有槽，`d_open` 里 `dev->si_drv1 = softc`、`d_close` 里置 NULL 并 `free`，是最常见的生命周期写法。
- 一旦 `d_close` 释放了 `si_drv1` 而 `d_ioctl` 不判空，或 `dup`/`fork` 让另一个 fd 继续走同一 `cdev`，内核就会拿悬垂指针解引用。
- 更隐蔽的是 open 失败路径不回收：`d_open` 中途 `return ENOMEM` 时已经 `malloc` 的 softc 不会自动释放，重复 open 就堆积并可被重占。
- 正确姿势是 `devfs_set_cdevpriv(priv, dtor)` 把私有数据挂到"这一次 open"上，`devfs_get_cdevpriv(&priv)` 取回，`dtor` 在最后一次 close 时自动跑；不用它的题目基本就是故意留 UAF。
- `d_mmap`/`d_kqfilter`/`d_poll` 同样会拿 `dev`，悬垂的 `si_drv1` 在这些路径也能触发；审计时把 `cdevsw` 每个函数指针过一遍。
- 判据：`ls -l /dev/vuln` 看 mode，`devctl`/`sysctl kern.devstat` 看设备与驱动绑定，`procstat -f <pid>` 看 fd 对应的 softc 状态。
- 崩溃落点在 `d_ioctl+0x??` 且寄存器是奇怪值，八成是 softc 已释放仍被使用；此时要确定释放后谁第一个重占该地址（同尺寸 `malloc` 或 `uma_zalloc`）。
- `si_drv1` 是**每设备**一个槽而不是每次 open 一个：同时 open 两次时第二次会覆盖或泄漏第一次的 softc，close 其中一个再 ioctl 另一个就命中已释放对象。
- `cdevsw` 的 `d_version` 必须等于 `D_VERSION`，否则 `devfs` 直接 `EINVAL` 不给你打；`d_flags` 里的 `D_TRACKCLOSE` 决定 `d_close` 是每次 close 都调还是只在最后一次调。
- 判据：`devfs` 的 `si_drv1` 悬垂几乎都能用"开两个 fd + 关掉其中一个 + 对另一个 ioctl"稳定复现，先写这个最小验证再谈提权。

### 4. Jail 与 capability 模式

- `struct prison` 描述一个 jail：`pr_id`（jid）、`pr_ref`、`pr_root`、`pr_host`、`pr_allow`、`pr_securelevel`、`pr_mtx`，每个进程的 `ucred->cr_prison` 指向它。
- `pr_allow` 是 `PR_ALLOW_*` 位图，`allow.set_hostname`、`allow.sysvipc`、`allow.mount`、`allow.raw_sockets`、`allow.reserved_ports`、`allow.mlock`、`allow.quotas`、`allow.jail_attach` 逐个映射到某一位。
- `prison_allow(td->td_ucred->cr_prison, PR_ALLOW_MOUNT)` 是常见判定，漏判或判错位就形成越狱：例如只检查 `PR_ALLOW_MOUNT` 而不检查具体文件系统类型。
- `kldload` 在 jail 内默认不可用（需要 `PRIV_MODULE` 且多数版本按 `jailed()` 直接拒绝），`mount`、`jail_attach`、`reboot` 同理，越狱第一梯队就是这几个的检查缺口。
- `kenv` 自 FreeBSD 12 起是 per-jail 的（挂在 `struct prison` 上），jail 内看到的是自己的环境；但漏判仍可能读到宿主机的 `kern.module_path` 一类值。
- `sysctl` 在 jail 内默认按 `pr_allow` 与 `oid_flags` 过滤，写节点通常还要 `PRIV_SYSCTL_WRITE`；题目若把 `allow.*` 放得很开，优先找可写 sysctl。
- `vnet`：`VNET_DEFINE`/`VNET_SYSINIT` 把网络栈全局变量变成 per-vnet，`curvnet` 随线程切换；带 `vnet` 参数的 jail 有独立协议栈与 `ifconfig` 视图。
- `vnet` 越狱常见于某条 netisr/协议栈路径用了全局而非 `curvnet` 的指针，或 `VNET` 数组越界；崩溃落在 `in_pcb*`/`ip_input` 且宿主 panic 时要考虑这条。
- `cap_enter()` 进入 Capsicum capability 模式且不可逆；此后按名字访问的 `open`/`bind` 全部 `ECAPMODE`，只能靠已继承的 fd 与 `cap_rights_limit` 收窄后的权限。
- capability 模式下 `priv_check` 恒失败、`cap_check` 改用 `CAP_*` 位；`CTLFLAG_CAPRD`/`CTLFLAG_CAPWR` 决定哪些 sysctl 还能读。
- 判据：`sysctl security.jail.jailed` 非 0 即在 jail 内，`jls` 看宿主侧 jail 列表，`cap_getmode` 返回 1 说明已进 capability 模式。
- 崩溃落在 `prison_*`/`cap_check` 帧，说明题目要你证明"某个操作在 jail/cap 下没被拦住"，通常不需要完整堆利用。
- `pr_securelevel` 与宿主 `kern.securelevel` 叠加生效，`securelevel > 0` 时 `/dev/mem`、`kldload`、直接改内核变量都被禁，越狱前先看这个值。
- `security.jail.param.*` 系列节点暴露每个 jail 参数的类型与取值，题目若给自定义参数就说明 `jail_set` 里新增了校验分支。
- `devfs.rules` 的 `add path` 只改节点可见性，不改 `make_dev` 时的 `uid`/`gid`/`mode`，jail 里看得到设备不等于能写它。

### 5. 提权原语：ucred、sysent、cdevsw、pr_allow

- 最干净的改法：`struct ucred *cr = td->td_ucred; cr->cr_uid = cr->cr_ruid = cr->cr_svuid = 0;`，再把 `cr_rgid` 与 `cr_groups[0]` 置 0，`priv_check` 见到 uid 0 直接放行。
- `p->p_ucred` 与 `td->td_ucred` 是两份引用、指向同一对象；只改其一时 `p_candebug`、`kern_proc` 等路径会露馅，稳妥做法是两处一起改。
- `ucred` 是引用计数对象（`cr_ref`），不要随手改计数，否则引发重复释放；能只改字段就别动 `cr_ref`。
- 覆盖 `sysent[SYS_xxx].sy_call` 指向内核函数（`sys_setuid` 一类）再触发该号，是绕过 `W^X` 最省事的控制流劫持；`sysent[]` 在新版本可能只读，需先改页表。
- 覆盖 `cdevsw.d_ioctl`/`d_read`：`dev->si_devsw` 指向 `cdevsw`，改一个槽位再 `ioctl` 即跳转，比找 gadget 稳，但要求知道 `cdevsw` 地址。
- 改 `prison->pr_allow |= PR_ALLOW_MOUNT` 或 `PR_ALLOW_JAIL_ATTACH` 属于数据面越狱，不改控制流，成功后用 `mount -t devfs`/`jail_attach` 完成升级。
- `kldload` 路线：`kern.module_path` 可写时把恶意 `.ko` 放进搜索路径再 `kldload(2)`；FreeBSD 基础系统不做强制模块签名，这是"合法接口、致命效果"。
- `p_flag & P_SUGID` 只在 `exec` 系列调用时决定是否重置 cred，不改它也能提权，但会影响 `setuid` 进程的 core dump 与 ptrace 语义。
- 数据面判据：改完 `id` 输出 `uid=0(root) gid=0(wheel)` 且可写 `security.bsd.*`，说明 cred 真生效；只改 `cr_uid` 会让 `getuid()` 与 `geteuid()` 不一致。
- 只有 8 字节任意写时的优先级：可控字符串（`kern.module_path`、`devfs.rules`）> `sysent` > `cdevsw` > `ucred`，越靠前越不依赖精确布局。
- 提权后先别读 flag：`kenv`、`sysctl -a`、`kldstat -v` 各 dump 一份，确认 `kern.base` 与模块基址，方便复现与写 wp。
- 反向判据：能写内核内存但 `id` 不变，说明改的是数据副本或页表只读保护生效（写被静默丢弃或触发 COW）。
- 除 `cr_uid` 之外还有 `cr_uidinfo`/`cr_ruidinfo` 的引用计数，直接 memset 整个 `ucred` 会把它们清零，之后任何 `chgproccnt` 都会崩，只改标量字段最稳。
- 覆盖 `sysent` 要挑一个"本来没人用"的号，否则正常程序在触发前就踩到被改的槽；`nosys` 位置或 `SYS_MAXSYSCALL` 尾部最安全。
- 有些题把模块直接编进内核，`kldload` 路线不成立，此时改 `cdevsw` 或 `sysctl` 树的 handler 指针更现实。

### 6. 利用与验证：泄漏、调试与缓解

- 免费情报：`kldstat` 给出内核与模块装载基址，`dmesg` 若未限制（`security.bsd.unprivileged_read_msgbuf`）常带启动期地址，先看这两处再考虑造泄漏。
- `/dev/kmem` 默认不建、`/dev/mem` 只在低 securelevel 可用；题目若给了能读的 `/dev/mem` 或 `hw.memmap`，直接 `dd` 出内核镜像做符号定位。
- 有任意读时先读 `sysent[0]`（`nosys`）反推 `KERNBASE`，再读 `kern.module_path` 与 `cdevsw` 表定位模块；`sysent` 是固定偏移，比猜模块基址稳。
- DMAP 指针可换算物理地址，配合任意读能覆盖整物理内存；反过来要改某个物理页，用 `PHYS_TO_DMAP` 构造内核虚拟地址再写更快。
- 调试：`qemu-system-x86_64 -s -S ...` 起 stub，宿主 `kgdb /boot/kernel/kernel` 后 `target remote :1234`，可以 `p *sysent@SYS_MAXSYSCALL`、`p td->td_ucred`。
- 没有 kgdb 时用 ddb：`sysctl debug.kdb.enter=1` 进内核调试器，`show pc`、`show registers`、`trace` 能定位返回地址与调用链。
- 缓解措施逐条确认：`sysctl -a | grep -iE "smep|smap|pti"`，amd64 自 12 起默认开 SMAP/SMEP 与 KPTI（`vm.pmap.pti`），用户页在内核态既不可执行也不可直接读写。
- 返回用户态走 `doreti` 路径：`swapgs` 后 `%gs` 指 per-CPU，`iretq` 前必须切回用户 `%gs`，否则立刻 #GP。
- 手搓 iret 帧的常见错误是 `CS`/`SS` 选择子错、`RFLAGS` 没带 `IF`、`RSP` 指到未映射页；`swapgs` 与 `iretq` 必须成对出现在同一 gadget 里。
- 验证链：`id` 是 0、能读 flag、`kldstat` 输出稳定、exp 重跑 3 次不 panic，四条全过才算收工。
- 稳定性：`-smp 1` 与 `-smp 4` 下 UMA per-CPU 缓存行为差异巨大，提交前用题目原始启动参数复跑。
- `vm.kvm_size`、`vm.kvm_free` 一类节点能给出内核虚拟区大小，顺带确认 KASLR 后 `KERNBASE` 是否仍在默认窗口，先扫再动手。
- 开了 `WITNESS`/`INVARIANTS` 的内核在锁顺序错误时直接 panic，此时把 panic 消息里的函数名当定位点，别当成漏洞被触发。
- `kgdb` 连不上先确认 QEMU 没被 `-S` 停在 loader 阶段，等 `Booting [/boot/kernel/kernel]` 之后再 `target remote :1234`。
- panic 后的 `KDB: stack backtrace` 是最值钱的证据，先把完整 `dmesg` 存下来再重启，别在崩溃现场改代码重跑。

## 攻击链与解题流程

以下五步假设已拿到附件（内核或模块 + 启动脚本）并能在本机复现 QEMU 环境。

### Step 1：定性内核与缓解措施

**目的**：确认是 FreeBSD、拿到版本与缓解开关，决定后续打堆还是打越权。
**命令**：`uname -a; freebsd-version -kru; sysctl kern.osreldate; sysctl -a | grep -iE "smep|smap|pti"`
**失败分支**：`uname` 报 Linux 说明题目是伪装或 bhyve guest，回头查 `dmesg` 的 `FreeBSD/SMP` 字样与 `/boot/kernel` 是否存在。

- 关键判据：`kern.osreldate` 是六位数字（如 `1400097`），`freebsd-version -kru` 三段一致说明没打补丁；`vm.pmap.pti` 为 1 时返回用户态必须走 `doreti`。

### Step 2：枚举攻击面

**目的**：找出可写的 `/dev` 节点与自定义 `sysctl`，确认漏洞入口而不是盲猜。
**命令**：`ls -l /dev; sysctl -a | grep -iE "vuln|ctf"; kldstat -v; dmesg | tail -50`
**失败分支**：`/dev` 里没有自定义节点且 `sysctl` 无异常，说明攻击面在系统调用本身（`sysent`/`cap_check`），转去反编译内核镜像找非标准 `sys_*`。

- 关键判据：`kldstat -v` 里出现不在基础系统清单内的模块名，基本就是题目模块；`kern.module_path` 的值决定能否用 `kldload` 路线。

### Step 3：定位原语

**目的**：把入口对应到具体原语（UAF、越界写、任意读、类型混淆），并确定对象大小与重占位方式。
**命令**：`objdump -d kernel | grep -A40 "<vuln_ioctl>"; strings vuln.ko | grep -E "copyin|malloc|uma_"`
**失败分支**：反编译显示每次 `ioctl` 都完整 `copyin` 且长度有校验，说明漏洞不在拷贝而在状态机——查 open/close 计数与并发路径。

- 关键判据：`objdump` 里 `d_ioctl` 出现 `copyin` 但没检查返回值，或 `copyout` 长度来自用户结构体字段，这两类几乎必是原语入口。

### Step 4：构造泄漏与写原语

**目的**：先拿一条内核指针解 KASLR，再把原语升级成可控的任意读写或函数指针覆盖。
**命令**：`kgdb /boot/kernel/kernel -ex "target remote :1234" -ex "p/x &sysent" -ex "p/x &nosys"`
**失败分支**：`sysent` 符号缺失或地址为 0，说明内核裁剪过符号，改用 `kldstat -v` 的模块基址加节区偏移推算。

- 关键判据：泄漏值低 21 位为 0（2 MiB 对齐）说明是内核镜像基址；低 32 位与 `DMAP_BASE` 吻合说明拿到的是线性映射指针。

### Step 5：提权并验证稳定性

**目的**：把原语落到 `ucred`/`pr_allow`/`sysent` 上，拿到 root 并读 flag，同时确保可复现。
**命令**：`id; cat /root/flag; sysctl kern.osreldate; ./exp && ./exp && ./exp`
**失败分支**：`id` 不变但没 panic，说明写的是只读页或数据副本；若 panic，说明 `swapgs`/`iretq` 或 `cr_ref` 被破坏，回退到数据面改法。

- 关键判据：`getuid()` 与 `geteuid()` 同时为 0 才算真提权；只有一个为 0 说明只改了 `cr_uid`，`cr_svuid`/`cr_ruid` 还是旧的，`setuid` 语义会把它打回去。

## 常见变体与绕过

- **纯 sysctl 题**：只给自定义节点没有设备节点，漏洞在 handler 的长度处理与 `SYSCTL_IN`/`SYSCTL_OUT` 配比；判据是 `sysctl -a` 能看到 `kern.vuln.*` 且可写。
- **设备 UAF 题**：`d_open` 分配 `si_drv1`、`d_close` 释放而 `d_ioctl` 不判空；判据是 `ioctl` 后 `close` 再 `dup` 出来的 fd 还能走到 `d_ioctl`。
- **Jail 越狱题**：目标是跳出 jail 读宿主 flag，漏洞在 `mount`/`kldload`/`pr_allow` 检查漏判；判据是 `security.jail.jailed` 非 0。
- **Capsicum 逃逸题**：进程已 `cap_enter`，只能靠继承 fd 与 `cap_rights_limit` 的缺口；判据是 `cap_getmode` 返回 1 且 `open("/")` 报 `ECAPMODE`。
- **bhyve 越界题**：打的是 `vmm` 的 `VM_*` ioctl 或 guest 内存映射，宿主热点在 `vmspace`/`vm_run`；判据是附件含 vmm 设备与 bhyve 配置。
- **整型溢出题**：`copyin`/`copyout` 的 `len` 来自用户且做了 `size * count`，溢出后变成超大拷贝；判据是反编译里 `imul` 之后直接 `memcpy`/`copyout`。
- **KASLR 绕过题**：开 KASLR 且 dmesg 受限，必须先泄漏一条内核指针；判据是 `kldstat` 输出地址被打码或为 0。
- **只读内核题**：`W^X` 让代码段只读，只能改数据面（`ucred`、`pr_allow`、`sysent` 数据槽）；判据是 `vm.pmap.pti` 为 1 且 SMEP 生效。

## 工具与脚本模板

    - `freebsd-version -kru`：打印内核与用户态版本及补丁级，判断 KASLR/PTI 是否默认开启。
    - `kldstat -v`：列已加载模块与装载基址，是拿 KERNBASE 与模块偏移最快的一步。
    - `sysctl -a`：枚举全部节点，配 `grep -iE "vuln|ctf|debug"` 找题目自定义 handler。
    - `kenv`：读引导环境，重点看 `kern.module_path`、`smep`、`smap`、`pti` 的开关。
    - `devctl` 与 `sysctl kern.devstat`：看设备节点与驱动绑定，确认 `/dev/vuln` 属于哪个 `cdevsw`。
    - `procstat -f <pid>`：看进程 fd 与 softc 状态，定位 `si_drv1` 的生命周期错位。
    - `kgdb`：`kgdb /boot/kernel/kernel` 后 `target remote :1234`，配合 `qemu -s -S` 断内核。
    - `ddb`：`sysctl debug.kdb.enter=1` 进调试器，`show pc`、`trace`、`show reg` 定位崩溃现场。
    - `objdump -d kernel`：取 `sysent`、`cdevsw`、`sys_*` 的固定偏移，作为任意读写的落点。
    - `nm -n /boot/kernel/kernel`：确认 `sysent`/`nosys`/`kernbase` 符号，带调试符号的题目几乎必给。
    - `qemu-system-x86_64 -s -S -m 512 ...`：固定单核与内存，保证 UMA per-CPU 行为可复现。
    - `find / -name "*.ko"`：在题目 rootfs 里找自定义模块，再用 `strings` 找 `make_dev`/`SYSCTL_PROC`。

```c
struct vuln_arg { unsigned long idx, val; };
int main(void) {
    int fd = open("/dev/vuln", O_RDWR);
    if (fd < 0) { perror("open"); return 1; }
    struct vuln_arg a = { .idx = 0, .val = 0x4141414141414141 };
    ioctl(fd, VULN_WRITE, &a);   /* 先确认无 copyin 的路径 */
    ioctl(fd, VULN_LEAK, &a);    /* 再取一条内核指针 */
    return 0;
}
```

## 易错点与验证

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `ioctl` 后立刻 `SIGSEGV (code=1)` | `d_ioctl` 直接解引用用户指针，SMAP 触发 #PF | 驱动侧补 `copyin`，先确认 `data` 是否被当成内核地址 |
| 返回 `EFAULT` 而不是 `EPERM` | `copyin` 只校验地址，不校验权限 | 权限问题去查 `priv_check`/`pr_allow`，不要在 `copyin` 上找 |
| `free` 后 `alloc` 拿不到同一地址 | 释放与重占落在不同 CPU 的 UMA magazine | 用 `-smp 1`，或先喷满同尺寸对象再释放 |
| 改完 `cr_uid` 仍 `Permission denied` | 只改了 `td->td_ucred`，`p->p_ucred` 或 `pr_allow` 还是旧值 | 两处 cred 一起改，必要时直接 `prison_allow` 放位 |
| `iretq` 立刻 #GP | `swapgs` 与 `iretq` 顺序错，或 `CS`/`SS`/`RFLAGS` 不合法 | 用 `doreti` 风格 gadget，`RFLAGS` 带 `IF` |
| 本机成功、题目环境 panic | 多核或多内存导致堆布局变化，或 securelevel 不同 | 按题目脚本的 `-smp`、`-m`、`kenv` 重跑并对比 `kldstat` |

- 验证：`id` 输出 `uid=0(root) gid=0(wheel)` 且能写 `security.bsd.*`，说明 cred 真生效而不只是打印被改。
- 验证：能读到 `/root/flag` 或题目指定路径，注意 FreeBSD 的 `schg`/`uchg` 不可变标志会挡住写入但不挡读。
- 验证：连跑 3 次不 panic、不出现 `Fatal trap 12`，且 `dmesg` 末尾没有 UMA 相关断言。
- 验证：`kldstat -v` 的模块基址与泄漏值一致，说明 KASLR 未在两次运行间漂移；有漂移就改成运行时读取。
- 验证：exp 的 `close()` 与正常退出路径也覆盖到，避免提权成功后退出时触发 UAF 二次崩溃。

## 进阶方向

- UMA 的 slab 与 magazine 实现：读 `uma_core.c` 里 `uma_zalloc_arg` 的 per-CPU 缓存与 bucket 溢出逻辑，回答"多层释放后对象究竟落到哪个 bucket"。
- FreeBSD 13+ 的 `ucred` 变更：`cr_groups` 的存储方式与 `cr_ngroups` 上限变化，弄清改 cred 时哪些字段越界会踩到相邻 slab。
- Capsicum 的 `cap_rights` v2：`CAP_IOCTL`/`CAP_MMAP` 的位布局与 `cap_ioctls_limit` 实现，找"限制之后仍能 ioctl"的缺口。
- `vnet` 与 `curvnet` 切换：netisr 线程里 `curvnet` 与调用线程不一致时，哪些全局指针会被错用，能否据此跨 vnet 读写。
- bhyve 的 `vmm` ioctl 面：`VM_CREATE`、`VM_MMAP`、`VM_SET_REGISTER` 的参数校验与 `vmmdev` 的 `vmspace` 生命周期。
- `devfs` 规则解析：`hide`/`show`/`add path` 的实现，jail 内可见性能否被规则或 `devfs_set_cdevpriv` 绕过。
- SMAP/SMEP/PTI 在 FreeBSD 的落地：`pmap_pti_*` 与 `stac`/`clac` 的调用点，回答"为什么 `copyin` 能访问用户页而直接解引用不行"。
- 内核 KASAN 与 memguard：`options KASAN`、`DEBUG_MEMGUARD` 打开后如何用 `vm.uma.*` 与 memguard zone 锁定越界对象。

## 参考来源

- FreeBSD Architecture Handbook（内核对象、内存管理与设备驱动章节）
- FreeBSD 手册：jail 管理、devfs 规则、内核调试（kgdb 与 ddb）章节
- FreeBSD 手册页：uma(9)、malloc(9)、copyin(9)、make_dev(9)、priv_check(9)、jail(2)、cap_enter(2)
- Capsicum: practical capabilities for UNIX（Watson 等，USENIX Security）
- FreeBSD 源码树阅读材料：uma_core.c、kern_jail.c、syscalls.master、vmm 子系统
- bhyve 与 vmm(4) 设计文档（FreeBSD 虚拟化章节）
