---
title: "CTF Forensics - eBPF/LKM rootkit 的隐藏与反查"
categories: ["forensics"]
topics:
  - "task/socket/file 三个过滤面与各自的摘链原语"
  - "modules 链、sysfs kobject、kallsyms 的四路交叉"
  - "bpf_prog IDR 与 pinned map 的存活判据"
  - "pid_hash 补位探测与 ns_last_pid 上界"
  - "内核版本窗口与在线/离线采集的分层"
signals:
  - "`/proc` 里 pid 号段有跳号，而被跳过的号 `stat /proc/<pid>` 仍成功"
  - "`/proc/modules` 为空或缺少某模块，但 `/sys/module/<name>/sections/.text` 仍可读"
  - "`/proc/sys/kernel/tainted` 的 0x1000 或 0x2000 位置起"
  - "`bpftool prog show` 的 id 有空洞，或 id 数与 `/proc/kallsyms` 的 `bpf_prog_` 符号数不符"
  - "`ss -tanp` 大量 socket 无进程标注，而 `/proc/net/tcp` 的 inode 齐全"
  - "`/proc/kallsyms` 出现 `bpf_prog_`/`bpf_trampoline_` 符号但 `/sys/fs/bpf` 无 pin"
  - "`dmesg` 有 `tracing program writing to user memory` 一类 helper 告警而 journal 无对应条目"
  - "`insmod` 无回执但 `tainted` 置位，且 `/proc/modules` 行数少于 `/sys/module` 目录数"
load_when: "镜像或主机上进程列表、模块列表、监听端口任一路径出现缺席而旁路路径仍能命中时，用本文判定是摘链隐藏、视图过滤还是采集不全，并补齐交叉证据"
---

# CTF Forensics - eBPF/LKM rootkit 的隐藏与反查
> **适用版本**：Linux 5.4–6.12 主线；发行版参照 RHEL 9、Ubuntu 22.04/24.04、Debian 12；BPF 能力边界自 5.7（`fmod_ret`）与 5.8（`CAP_BPF`）起分层
> **最后更新**：2026-12-14
> **覆盖**：LKM 摘链、纯 eBPF 视图改写、模块/kallsyms/sysfs 交叉、bpf_prog 与 map 的存活判据、在线与离线采集的补位顺序
> **参考**：kernel.org 的 BPF 文档、man7 的 bpf(2) 与 proc(5)、bpftool 与 volatility3 的插件文档
> **边界**：`misc-linux-ebpf-evasion` 写的是 eBPF 攻击原语与载荷构造，`forensics-linux-memory` 写 Linux 内存镜像的通用获取与符号解析；本文只讨论「隐藏留下了哪些缺口、缺口如何被旁路证据补上」，不复述两文的手把手步骤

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
| `/proc` 数字目录跳号，但 `stat /proc/37` 成功 | 摘链只动了 `task_struct->tasks`，pid 哈希表仍是完整入口 | `grep -c '^' /proc/<pid>/status` |
| `ns_last_pid` 明显大于可见 pid 数 | 上界泄漏了「至少分配过多少 pid」，缺口可量化 | `cat /proc/sys/kernel/ns_last_pid` |
| `/proc/modules` 行数 < `/sys/module` 非内建目录数 | `modules` 链表被摘，但 sysfs kobject 独立存在 | `ls /sys/module/*/sections/.text` |
| `tainted` 含 0x1000 / 0x2000 | 有外部构建或未签名模块进过内核，加载成功过 | `cat /proc/sys/kernel/tainted` |
| `rmmod <name>` 报 `not currently loaded` 而 `lsmod` 里也没有 | 摘链的典型副作用：卸载路径与枚举路径同源，一起失效 | `modinfo <name>` |
| `bpftool prog show` 的 id 不连续 | prog 释放后 IDR 不复用，空洞是正常；连续缺一整段才可疑 | `bpftool prog show --json` |
| `bpf_prog_` 符号存在但 bpffs 为空 | prog 靠进程 FD 保活，pin 与非 pin 是两条独立存活路径 | `ls -l /sys/fs/bpf` |
| `/proc/net/tcp` 有条目而 `ss` 不显示 | `seq_file` 与 sock_diag netlink 是两套实现，只改一路必然矛盾 | `ss -e -tan` |
| `dmesg` 与 `journalctl -k` 内容不一致 | `dmesg_restrict` 或 ring buffer 被覆盖，也可能有人改 `syslog` 的 `show` | `sysctl kernel.dmesg_restrict` |
| `/proc/version` 与 `uname -r` 对不上 | `utsname` 与 seq_file 两条读路径被分别改写 | `cat /proc/sys/kernel/osrelease` |

判据的用法是**两两对账**：任一路径缺席时，先用一条实现完全不同的路径验证「对象是否还在」，再判断是隐藏还是采集缺失。单看 `ls /proc` 或单看 `lsmod` 都不构成结论。

## 核心知识点

### 三个过滤面与各自的摘链点

内核里能表达「某对象存在」的入口至少有三套，rootkit 一次只改一套就会留下矛盾：

- **task 面**：`for_each_process()` 走 `init_task.tasks` 双向链表；`/proc` 的 `proc_pid_readdir` 按 `next_tgid()` 轮询 pid 命名空间里的 pid，而 `find_task_by_vpid()` 走 `pid_hash[]`。摘 `list_del_init(&p->tasks)` 只影响前者，`kill -0 <pid>`、`stat("/proc/<pid>")`、`/proc/<pid>/status` 全都还能命中。
- **object 面**：`/proc/modules` 走 `modules` 链表；`/sys/module/<name>` 走 `struct module` 内嵌的 `mkobj.kobj`，属于 sysfs 的 kobject 树；`rmmod` 又走回 `modules` 链表查 `find_module()`。摘链后「枚举看不到、卸载说没加载、sysfs 还在」三件事同时成立。
- **socket 面**：`/proc/net/tcp` 由 `tcp4_seq_show` 一类 seq_ops 逐行打印；`ss` 走 `NETLINK_SOCK_DIAG` 的 `sock_diag_rcv_msg`，从 `sock_hash`/`sock_hashtab` 里 dump 出 `struct inet_diag_msg`。过滤器只能挂一边，另一边必然暴露 inode。

`task_struct` 里 `tasks`/`pid`/`comm` 的偏移随编译配置变化，**不要硬编码偏移**：`/sys/kernel/btf/vmlinux`（`CONFIG_DEBUG_INFO_BTF`）是唯一稳的取法，没有 BTF 时只能靠 `vmlinux` 符号加特征串回退。

### 隐藏原语：从 list_del 到 fmod_ret

- **LKM 直接摘链**：`list_del(&mod->list)`、`list_del_init(&p->tasks)`。前置条件是能加载模块，即 Secure Boot 关闭或签名可用、`modules_disabled=0`、`CAP_SYS_MODULE` 在手。副作用是 `tainted` 置位与 `dmesg` 的 `loading out-of-tree module taints kernel`。
- **改函数指针**：改 `seq_operations->show`、`file_operations->iterate_shared`、`proc_dir_entry` 的 `proc_ops`。写内核 text/data 需要先 `set_memory_rw` 或走 CR0 关写保护；KPTI 之后跨页表写 text 的写法在 5.8 附近大面积失效（以版本窗口为准），主流做法改成写 data 段的函数指针。
- **纯 eBPF（无模块）**：`bpf()` 加载 `BPF_PROG_TYPE_KPROBE`，挂到 `filldir64`/`iterate_dir`/`sock_diag` 相关函数上，用 `bpf_probe_write_user()` 改写返回给用户态的 `struct linux_dirent64` 缓冲区。该 helper 只对 tracing 类 prog 开放，需要 `CAP_SYS_ADMIN`（5.8 后拆成 `CAP_BPF` + `CAP_PERFMON`），并且写用户内存时会在内核日志留一行 helper 告警——这正是检测侧的锚。
- **`bpf_override_return()`**：只对带 `ALLOW_ERROR_INJECTION()` 标记的函数有效（`CONFIG_BPF_KPROBE_OVERRIDE`）。`iterate_dir`、`sys_bpf` 都不在 allowlist 里，想靠它「让 enumerate 返回 0 条」在 5.4 之后基本行不通（以版本窗口为准），这也是为什么现实样本改用「缓冲区改写」而不是「返回值改写」。

`struct linux_dirent64` 的头是 24 字节：`u64 d_ino; s64 d_off; u16 d_reclen; u8 d_type; char d_name[]`。改写 `d_reclen` 让两个条目粘连，就能一次吞掉整段后续条目——比逐条过滤更隐蔽，也更难用「条目数」判据发现。

### 四路交叉：`/proc/modules`、sysfs、kallsyms、BTF

四个来源的实现互不共享，交叉即证据：

1. `/proc/modules`：`m_show()` 遍历 `modules` 链表，输出 `name size refcount deps state address`。摘链即空。
2. `/sys/module/<name>/`：kobject 在 `module_add_modinfo_attrs` 时创建，与 `modules` 链无关。模块卸载走 `free_module()` 才删，所以「链没了、sysfs 还在」只可能是篡改或半个卸载。
3. `/proc/kallsyms`：独立排序的符号表，模块符号是否出现取决于 `CONFIG_KALLSYMS_ALL`。`kptr_restrict=2` 时地址全 0，但**符号名仍在**——这足够证明模块装载过。
4. `/sys/kernel/btf/<name>`：模块 BTF 段，`CONFIG_DEBUG_INFO_BTF_MODULES` 打开时对每个模块导出。它由模块自己的 `.BTF` 节生成，摘链删不掉。

`/sys/module/<name>/sections/.text` 直接给出模块代码段地址（root 可读，`kptr_restrict` 不影响 `/sys` 的 section 文件）。拿到地址后可以在内存镜像里按地址反查 `struct module` 的 `name[56]` 与 `state`（`MODULE_STATE_LIVE=0`），这是离线补位的入口。

### `bpf_prog`、`link` 与 map 的存活判据

- prog id 由 `prog_idr` 分配，`BPF_PROG_GET_NEXT_ID` 逐 id 遍历。纯 eBPF 载荷没有任意写能力，改不了 IDR；想隐藏就得挂 `sys_bpf` 并改返回值，而 `sys_bpf` 不在错误注入白名单里——**`bpftool prog show` 是纯 eBPF rootkit 最难掩盖的一路**。
- 存活靠引用计数：`bpf_link`（raw_tracepoint/perf_event/tracing）持 prog 引用；用户态 FD 被全部关闭且未 pin 时，prog 随 RCU 释放。所以「`bpftool` 看不到但 `kallsyms` 有 `bpf_prog_`」往往意味着 prog 正在被释放，或符号是旧调用留下的。
- `bpftool link show` 比 `prog show` 更接近真相：link 是挂载动作本身，隐藏 prog 不隐藏 link 就白做。
- pin 在 `/sys/fs/bpf`（bpffs）的对象是 map/prog 的持久句柄，inode 与内容都落在同一文件系统；rootkit 的「白名单」通常就是一个 `BPF_MAP_TYPE_HASH`，`bpftool map dump id <n>` 能直接读出被隐藏的 pid/路径串。
- `/proc/<pid>/fdinfo/<fd>` 的 `prog_id:`、`map_id:` 字段把进程与 BPF 对象绑起来，是「哪个人加载的」的最后一跳。

### 采集器可用性：在线与离线的能力差

| 采集方式 | 依赖 | 会漏什么 | 前置 |
| --- | --- | --- | --- |
| `/proc` 遍历 | 无 | 被摘链或过滤的 task | 只需可读 |
| `/proc/kcore` | `CONFIG_PROC_KCORE`、root | 无（全物理内存视图） | 常被 `kptr_restrict` 与内核加固挡住（以版本窗口为准） |
| LiME / AVML | 加载模块或 `/dev/mem` | 加载动作本身会置 taint、改可见状态 | 需 `CAP_SYS_MODULE`，会破坏「未污染」前提 |
| volatility3 在线插件 | 符号/BTF | 走 `tasks` 链的插件对摘链无感 | 需要 ISF 或 BTF |
| 离线镜像 `linux.pslist` | `tasks` 链 | 被摘链的 task 直接消失 | 有镜像与符号 |
| 离线镜像 `linux.pidhash` | `pid_hash` 结构 | 无（与枚举路径不同源） | 同上，需能定位 `pid_hash` |

结论顺序：**先拿不改动系统的旁路（`/proc`、`/sys`、`/sys/fs/bpf`、`bpftool`），再决定是否为了完整性去污染系统（加载采集模块）**。反过来做会让后续所有「有没有模块加载」的判断失去基线。

### 时效性：当前版本窗口与失效分层

| 版本/机制 | 影响 | 2026 年现状 |
| --- | --- | --- |
| 未特权 BPF（`kernel.unprivileged_bpf_disabled`） | 0 允许、1 已禁用、2 永久禁用；5.16 起 `CONFIG_BPF_UNPRIV_DEFAULT_OFF` 默认关 | 主流发行版出厂即为 2，未特权加载这条路已关闭 |
| `CAP_BPF` / `CAP_PERFMON`（5.8 拆分） | 加载 tracing prog 不再必须全权 root | rootkit 仍靠 root，但容器内提权到 `CAP_BPF` 的路径变窄 |
| `kallsyms_lookup_name` 不再导出（5.7） | LKM 里直接取符号地址编译期就失败 | 现成套路是 `kprobe` 自己的 `pre_handler` 拿 `regs->ip` 反推，或读 `/proc/kallsyms` |
| `BPF_MODIFY_RETURN`（5.7+） | 只能改 allowlist 函数返回值 | `iterate_dir`/`sys_bpf` 不在白名单，返回值路线基本不可用 |
| `bpf_probe_write_user()` | tracing prog 可写用户内存，但留 helper 告警 | 仍是纯 eBPF 隐藏目录项的主力，检测看 dmesg 与 prog 类型 |
| `CONFIG_MODULE_SIG_FORCE` + Secure Boot | 未签名模块加载失败并置 taint 0x2000 | RHEL/Ubuntu 默认开，LKM 面被压缩到「有签名或关 Secure Boot」 |
| `lockdown=integrity/confidentiality`（5.4+） | 限制 `/dev/mem`、`kexec_load`、`ioperm` 等 | 加固发行版默认 integrity；不直接禁 kprobe，别把它当万能挡板（以版本窗口为准） |
| GNU/Linux `rmmod` 与 sysfs 的分离 | 摘链后 sysfs 仍有 kobject | 6.x 未变，仍是稳定的交叉判据 |

## 攻击链与解题流程

### Step 1：冻结旁路证据，先不碰系统

**目的**：在可能已被 hook 的机器上，先取实现互不相同的几路输出，作为后续一切判断的基线。

**命令**：

```bash
uname -a; cat /proc/version; cat /proc/sys/kernel/osrelease
cat /proc/sys/kernel/tainted; cat /sys/kernel/security/lockdown 2>/dev/null
cat /proc/sys/kernel/ns_last_pid; cat /proc/sys/kernel/kptr_restrict
bpftool version; bpftool prog show; bpftool link show; ls -l /sys/fs/bpf
lsmod > /tmp/baseline.lsmod; ls /sys/module > /tmp/baseline.sysfs
```

**失败分支**：`/sys/kernel/security` 未挂 `securityfs` 时 `lockdown` 读不到，改看 `dmesg | grep -i lockdown` 与 `/proc/cmdline` 的 `lockdown=`；`bpftool` 不存在时不要卡住，先 `grep bpf_prog /proc/kallsyms` 与 `ls /sys/fs/bpf`，再用 Step 4 的 syscall 直取。

### Step 2：pid 号段暴力补位

**目的**：用 `pid_hash` 这条独立路径找被摘链的 task，把「条目数」变成可核对的数字。

**命令**：

```bash
visible=$(ls /proc | grep -E '^[0-9]+$' | sort -n | tr '\n' ' ')
upper=$(cat /proc/sys/kernel/ns_last_pid)
for i in $(seq 1 "$upper"); do [ -e "/proc/$i" ] && echo "$i"; done > /tmp/statable.txt
comm -13 <(ls /proc | grep -E '^[0-9]+$' | sort) <(sort /tmp/statable.txt)
```

**失败分支**：`hidepid=2` 或容器 pid namespace 也会造成「列不全」，此时 `stat` 同样失败，差别在于 `visible` 与 `statable` **同步变少**；若 `stat` 成功而 `ls` 缺项，才是过滤。`ns_last_pid` 在部分内核被限制为只读 0 或不可读，退化为 `seq 1 4194304` 全扫，注意耗时。

### Step 3：模块四路交叉

**目的**：判断「链没了但对象还在」，并拿到代码段地址供离线反查。

**命令**：

```bash
grep -c '^' /proc/modules; ls /sys/module | grep -v '^kernel$' | wc -l
for m in $(ls /sys/module); do [ -e /sys/module/$m/sections/.text ] && echo "$m $(cat /sys/module/$m/sections/.text)"; done
grep -E ' (bpf_prog_|bpf_trampoline_|bpf_dispatcher_)' /proc/kallsyms | head
```

**失败分支**：`/proc/modules` 为空不等于没有模块——内建（`=y`）的驱动本就不在链表里，此时用 `/sys/module/*/sections` 的有无做区分；`kptr_restrict=2` 下 `kallsyms` 地址全 0，但符号名还在，用「符号名清单」而不是地址做对账。

### Step 4：BPF 对象三路对账

**目的**：把「谁加载了 prog、挂在哪个 link、pin 到哪」串成一条可验证的引用链。

**命令**：

```bash
bpftool prog show; bpftool map show; bpftool link show
for p in /proc/[0-9]*; do ls -l "$p/fd" 2>/dev/null | grep -q 'bpf' && echo "$p"; done | sort -u
grep -l 'prog_id' /proc/*/fdinfo/* 2>/dev/null | head
perl -e 'syscall(321, 11, 0, 0, 0)' 2>/dev/null; echo "bpf(BPF_PROG_GET_NEXT_ID) rc=$?"
```

**失败分支**：`bpftool` 与内核版本错配时报 `libbpf: failed to find BTF`，改用 `bpftool -j` 或降级 `-d`；`BPF_PROG_GET_NEXT_ID` 在无 `CAP_BPF` 时返回 `EPERM`（`rc=-1`），不代表没有 prog；`grep fdinfo` 无输出时注意 prog 可能只被 link 持有，转而看 `link show` 的 `prog_id`。

### Step 5：离线镜像补位与结论

**目的**：把在线观察落到镜像上，用与钩子无关的路径（`pid_hash`、`struct module` 扫描）确认数量级。

**命令**：

```bash
python3 -m volatility3 -f mem.raw linux.banners
python3 -m volatility3 -f mem.raw linux.pslist > /tmp/pslist.txt
python3 -m volatility3 -f mem.raw linux.pidhash > /tmp/pidhash.txt
python3 -m volatility3 -f mem.raw linux.check_modules
diff <(grep -oE '^[0-9]+' /tmp/pslist.txt | sort) <(grep -oE '^[0-9]+' /tmp/pidhash.txt | sort)
```

**失败分支**：没有 ISF 时 `banners` 先定版本再取符号；镜像被分片（>4G）时先合并并记 `sha256`，否则跨片指针解引用全错；`linux.pidhash` 解析失败常见于 BTF/符号缺 `pid_hash` 数组，退化为在镜像里按 `task_struct` 特征串扫描。

## 常见变体与绕过

1. **只摘 `tasks` 链，不碰 `pid_hash`**：最省事也最容易被 Step 2 打穿；对抗方式是连 `next_tgid` 的游标也一起改，但那会连带影响 `/proc/sys/kernel/ns_last_pid` 之外的分配逻辑，风险大。
2. **只过滤 `/proc` 下的数字目录项**：`filldir64` 里按 `d_name` 首字符是否为数字判断，改文件名不动即可绕过列举；对 `find /proc -name status` 有效，对 `stat` 无效。
3. **摘模块链但保留 sysfs kobject**：`rmmod` 报错是最大破绽；更彻底的做法是连 `kobject_del()` 一起调，但那次卸载不完整，`/sys/module/<name>` 消失而 `/proc/modules` 引用计数不减，`refcount` 会一直挂在 `0`。
4. **用 `bpf_probe_write_user` 改 dirent 缓冲**：不碰内核结构，规避「内存完整性」类检测；代价是 helper 告警与 prog 可见性，且必须对每次 `read` 的缓冲区大小做边界判断，写越界会直接崩用户态。
5. **只 hook `sock_diag`，不动 `/proc/net/tcp`**：`ss` 失效而 `cat /proc/net/tcp` 正常，方向与原语相反；检测时优先读 `/proc/net/tcp` 的 inode 再回查 `/proc/*/fd`。
6. **改写 `tainted` 的 `seq_show`**：把 `0x1000|0x2000` 掩掉，但 `/sys/module/<name>/taint` 与 `dmesg` 的 taint 行仍在，且 `tainted` 是全局位，改显示不改值。
7. **`utsname` 与 `/proc/version` 分别处理**：让 `uname` 与 `proc` 一致，但 `/sys/kernel/notes`、`/sys/module/*/version`、`vmlinux` 的 `linux_banner` 三处仍对不上。
8. **只做网络面 prog（tc/XDP）**：不碰文件与进程，取证侧在 `/proc` 里看不到任何异常，缺口只出现在「流量与 conntrack 不一致」；这类样本要靠 `bpftool` 与网卡 XDP attach 列表定位。
9. **用户态 `LD_PRELOAD` 伪造采集工具输出**：把 `lsmod`、`ps`、`ss` 一起换掉，内核侧证据完好；破法是静态编译或用 `busybox` 直接 syscall。
10. **把 rootkit 做成 `initramfs` 里的模块**：`/lib/modules/<ver>` 被清后 `lsmod` 仍显示，但 `modinfo` 找不到文件，形成「有链无文件」的反向矛盾。

## 工具与脚本模板

| 工具/命令 | 用途 | 只读性 | 备注 |
| --- | --- | --- | --- |
| `bpftool prog/link/map show` | 枚举 BPF 对象与挂载点 | 只读 | 最独立的一路 |
| `bpftrace -l 'kprobe:*'` | 列可挂点，判断谁被挂过 | 只读 | 需 `CAP_BPF` |
| `perf list` / `perf trace` | 交叉验证 tracepoint 是否被替换 | 基本只读 | `perf_event_paranoid` 影响 |
| `ss -e -tanp` | sock_diag 路径 | 只读 | 与 `/proc/net/tcp` 对账 |
| `lsmod` / `modinfo` | modules 链与文件两侧 | 只读 | 二者会互相矛盾 |
| `cat /proc/kallsyms` | 符号表，含模块符号 | 只读 | 地址可能被 mask |
| `ls /sys/module/*/sections` | 代码段地址 | 只读 | 常被忽略 |
| `volatility3 linux.pslist` | 镜像 task 链 | 只读 | 对被摘链无感 |
| `volatility3 linux.pidhash` | 镜像 pid_hash | 只读 | 补位主力 |
| `volatility3 linux.check_modules` | 模块链与内存扫描对比 | 只读 | 需 `struct module` 符号 |
| `avml` / `LiME` | 在线内存采集 | 会污染 | 加载模块即置 taint |
| `debugfs`（ext4） | 找回被删 unit/日志文件残留 | 需 `-w` 才写 | 只读模式可看 `stat` |

下面这段脚本只读 `/proc`，用于把 Step 2 的对账固化成可重复执行的一次判断：

```python
#!/usr/bin/env python3
# 只读核对：/proc 目录项 vs stat 可达性 vs ns_last_pid 上界
# 不写任何文件、不改系统状态，可直接在取证副本上跑
import os
import sys


def listed_pids():
    """readdir 路径能看到的 pid"""
    return {int(n) for n in os.listdir("/proc") if n.isdigit()}


def statable_pids(upper):
    """按名打开路径能命中的 pid；PermissionError 也算命中（存在但不可读）"""
    out = set()
    for pid in range(1, upper + 1):
        try:
            os.stat(f"/proc/{pid}")
            out.add(pid)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            out.add(pid)
    return out


def main():
    try:
        with open("/proc/sys/kernel/ns_last_pid", encoding="ascii") as fh:
            upper = int(fh.read().strip())
    except (OSError, ValueError) as exc:
        print(f"[!] 读 ns_last_pid 失败：{exc}", file=sys.stderr)
        return 2
    listed = listed_pids()
    statable = statable_pids(upper)
    only_stat = sorted(statable - listed)
    print(f"[*] ns_last_pid 上界 = {upper}")
    print(f"[*] readdir 可见 = {len(listed)}，按名可达 = {len(statable)}")
    print(f"[*] 仅按名可达（疑似被过滤）= {len(only_stat)} 个")
    for pid in only_stat[:20]:
        try:
            with open(f"/proc/{pid}/comm", encoding="utf-8") as fh:
                print(f"    {pid}: {fh.read().strip()}")
        except OSError:
            print(f"    {pid}: <comm 不可读>")
    # 反向差集：列得到但按名打不开，说明命名空间/hidepid 类干扰
    only_list = sorted(listed - statable)
    if only_list:
        print(f"[!] 列得到但打不开（hidepid/ns 迹象）= {only_list[:10]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

## 易错点与验证

| 易错点 | 现象 | 验证方法 |
| --- | --- | --- |
| 把 `hidepid=` 当 rootkit | `ls /proc` 数量少，但 `stat` 同样失败 | `findmnt -no OPTIONS /proc`，看到 `hidepid=2` 即为挂载选项 |
| 把容器 pid namespace 当隐藏 | 容器内 `ls /proc` 只有几条，宿主侧完整 | `cat /proc/1/status \| grep NSpid`，两层即为 ns 视图 |
| 把 `kptr_restrict=2` 当符号缺失 | `kallsyms` 全是 0 | 看符号名是否还在；`sysctl kernel.kptr_restrict` |
| 把 `bpftool` id 空洞当隐藏 | id 复用机制导致的正常断号 | `bpftool prog show` 的 `id` 与 `created_by_uid` 是否成对合理 |
| 把 `tainted` 当恶意 | NVIDIA/VMware/VirtualBox 模块同样置位 | 对照 `/sys/module/*/taint` 逐模块看，再看 `dmesg` 的 taint 行 |
| 把 `/proc/modules` 为空当无模块 | 内建驱动本就不在链表 | `ls /sys/module/*/sections`，有 `sections` 才算可卸载模块 |
| 把 `dmesg` 空当 ring buffer 被清 | `dmesg_restrict=1` 对非 root 返回空 | `journalctl -k` 仍能读；再看 `sysctl kernel.dmesg_restrict` |
| 把 `ss` 无进程名当 socket 隐藏 | 非 root 缺 `CAP_NET_ADMIN` 时 `-p` 不出进程 | 用 root 重跑，或用 `/proc/net/tcp` 的 inode 反查 `/proc/*/fd` |

验证的通用原则：**同一事实至少两条实现路径同时确认**。只有一条路径时，先问它的实现是否可能被 Hook（`seq_file`、`proc`、`sysfs`、netlink 各有独立实现），再问采集者的权限是否足够（`CAP_SYS_ADMIN`、`CAP_BPF`、`CAP_NET_ADMIN` 缺一都会造成「看不见」的假象）。

## 进阶方向

1. **eBPF token（6.9+）对容器内加载的权限下放**：token 让非特权容器在受限范围内加载 prog，是否会把「隐藏面」下移到容器内，需实测（未验证）。
2. **缺 BTF 时的偏移恢复**：`CONFIG_DEBUG_INFO_BTF` 关掉的发行版内核，如何用 `vmlinux` + `pahole` 备份或特征串回推 `task_struct` 偏移（未验证：跨 6.x 的稳定性）。
3. **`/proc/kcore` 在加固内核上的可用性**：`CONFIG_STRICT_DEVMEM`、`lockdown` 与 `kptr_restrict` 三者组合出的可用矩阵，值得做成表。
4. **`open_by_handle_at` 绕过列举**：用文件句柄直接打开被过滤的路径，把「列举缺口」与「访问缺口」区分开；需 `CAP_DAC_READ_SEARCH`。
5. **page cache 与镜像的时序差**：在线采集时被 hook 的进程可能正处于 `bpf_probe_write_user` 的半写状态，镜像里会出现「半条 dirent」，可作为原语指纹（未验证）。
6. **`kexec` 到可信内核做在线取证**：绕开被污染的内核，但需要预留 crashkernel 且会丢失运行态，适合高价值主机。

## 参考来源

- [BPF Documentation — kernel.org](https://docs.kernel.org/bpf/) （访问于 2026-12-14）
- [bpf(2) — Linux manual page](https://man7.org/linux/man-pages/man2/bpf.2.html) （访问于 2026-12-14）
- [bpf(7) — Linux manual page](https://man7.org/linux/man-pages/man7/bpf.7.html) （访问于 2026-12-14）
- [proc(5) — Linux manual page](https://man7.org/linux/man-pages/man5/proc.5.html) （访问于 2026-12-14）
- [bpftool — libbpf/bpftool](https://github.com/libbpf/bpftool) （访问于 2026-12-14）
- [volatility3 — Volatility Foundation](https://github.com/volatilityfoundation/volatility3) （访问于 2026-12-14）
- [LiME — Linux Memory Extractor](https://github.com/504ensicsLabs/LiME) （访问于 2026-12-14）
- [kernel/bpf — elixir.bootlin.com](https://elixir.bootlin.com/linux/latest/source/kernel/bpf) （访问于 2026-12-14）
- [iovisor/bcc](https://github.com/iovisor/bcc) （访问于 2026-12-14）
