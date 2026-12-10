---
title: "CTF Pwn - kprobe 与 ftrace：内核可观测点作为攻击面"
categories: ["pwn"]
topics:
  - "kprobe 动态插桩（register_kprobe / kprobe_events）"
  - "ftrace 与 function_graph tracer；tracefs 文件系统与权限模型"
  - "uprobe 与 perf_event_open"
  - "eBPF kprobe 程序的关系与差异"
  - "可观测点被滥用做信息泄露/写原语的路径"
signals:
  - "/sys/kernel/tracing/kprobe_events 存在且属主为 root，或 /sys/kernel/debug/tracing 可挂载"
  - "dmesg 出现 kprobe: 前缀行，或 trace 中出现 function_graph 的 a) 5.2 us | 输出"
  - "内核开启 CONFIG_KPROBES=y、CONFIG_KPROBE_EVENTS=y，且 available_filter_functions 非空"
  - "perf_event_paranoid 为 -1/0/1，且 tracefs 下存在 events/kprobes 目录"
  - "/proc/kallsyms 全为 0，但 set_ftrace_filter 仍能匹配到 commit_creds 等符号名"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Pwn - kprobe 与 ftrace：内核可观测点作为攻击面

> **适用版本**：Linux 4.14–6.12（tracefs 自 4.1 起独立于 debugfs；5.8 起采样内核态需 CAP_PERFMON；6.2 起 tracefs 目录权限收紧）
> **最后更新**：2026-12-10
> **覆盖**：kprobe/kretprobe/uprobe 的注册链与 tracefs 字符串接口、ftrace tracer 与过滤器、perf_event_open 采集、eBPF kprobe 程序，以及把可观测点做成读/写/控制流原语的完整路径
> **参考**：内核文档 kprobetrace 与 ftrace、内核源码 kernel/trace 与 kernel/events、bpftrace 与 libbpf 文档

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

**信号：tracefs 可写。** `ls -l /sys/kernel/tracing/kprobe_events` 返回 `-rw-r--r--` 且属主 root；非 root 写入报 `Permission denied`，说明入口存在但需要先有提权原语，别把它当成免费入口。

**判读：内核配置。** 从 `/proc/config.gz` 或 `/boot/config-$(uname -r)` 里查 `CONFIG_KPROBES=y`、`CONFIG_KPROBE_EVENTS=y`、`CONFIG_FUNCTION_GRAPH_TRACER=y`、`CONFIG_UPROBE_EVENTS=y`；缺 `KPROBE_EVENTS` 时只剩模块 ioctl 一条路。

**判读：题目自带插桩点。** `lsmod` 出现非标准模块，`/sys/module/<m>/sections/.text` 可读，`dmesg` 里已有 `kprobe: ...` 字样，通常意味着出题人自己注册了探针，漏洞在 handler 的参数校验而不是通用接口。

**判读：perf/BPF 可用性。** `cat /proc/sys/kernel/perf_event_paranoid` 为 -1/0/1 且 `unprivileged_bpf_disabled` 为 0 时，可以不经内核模块直接采集寄存器；两者任一被收紧就只能回到 tracefs。

**信号：泄露面错位。** `/proc/kallsyms` 全为 0 而 `available_filter_functions` 有内容，说明地址被 `kptr_restrict` 屏蔽、符号名仍可见，KASLR 复原要另找 `%px` 或 trace 输出。

**判读：设备节点。** `/dev` 下出现非常规字符设备、`cat /proc/devices` 能看到对应名字时，真正入口是模块的 `file_operations`，tracefs 只是旁路，优先逆 ioctl。

## 核心知识点

六个小节按「注册链 → 字符串接口 → 文件系统 → 采集通道 → 另一套语义 → 滥用方式」排列，最后两节是贯穿题目的主线。

### 1. kprobe 的注册链：struct kprobe 字段与 x86 的 0xCC

`register_kprobe(struct kprobe *p)` 先按 `p->symbol_name` 或 `p->addr` 解析目标，再用 `within_kprobe_blacklist()` 与 `can_probe()` 过滤，最后交给 `arch_prepare_kprobe()` 落地。

x86-64 上 `arch_prepare_kprobe` 把目标地址的首字节存进 `p->opcode`，原地替换成 `0xCC`（`int3`）；命中时 `do_int3` → `kprobe_int3_handler` → `p->pre_handler(p, regs)`。

`pre_handler` 的原型是 `int (*)(struct kprobe *, struct pt_regs *)`，返回 0 表示继续执行被探测指令，返回非 0 表示跳过；`post_handler` 在单步完成后才调用。

`p->ainsn` 保存单步恢复所需的信息，`p->fault_handler` 用来吸收探针地址上的页错误——没有它，打到非法地址会把内核直接打崩而不是返回 `-EFAULT`。

开启 `CONFIG_KPROBES_ON_FTRACE=y` 后，能被 ftrace 化的函数改走 `kprobe_ftrace_handler` 直调，不再插 `int3`，`p->opcode` 字段也就不参与这条路径。

`unregister_kprobe()` 之后必须等 `synchronize_rcu()`，否则正在执行的 handler 会踩到已释放的 `struct kprobe`，表现为随机 oops。

`p->symbol_name` 与 `p->addr` 是二选一的关系：前者依赖 kallsyms，后者直接吃裸地址；5.7 起 `kallsyms_lookup_name` 不再 `EXPORT_SYMBOL`，不少题改成「先拿 `/proc/kallsyms` 或 `available_filter_functions` 定位，再把裸地址填进 `p->addr`」。

批量注册用 `register_kprobes(struct kprobe **kps, int num)`，中途失败会回滚已成功的项；`/sys/kernel/debug/kprobes/list` 能直接列出所有探针的地址、符号与状态，排查「注册成功但没命中」时比 `dmesg` 可靠。

### 2. kprobe_events：字符串语法本身就是攻击面

写入格式为 `p[:[GRP/]EVENT] SYMBOL[+offs] [FETCHARGS]`，返回探针用 `r[:[GRP/]EVENT] SYMBOL[+offs] FETCHARGS`，删除用 `-:GRP/EVENT`，组名省略时默认落在 `kprobes` 组。

FETCHARGS 支持 `%REG`（如 `%di`、`%ax`）、`$stackN`（栈上第 N 个字）、`$stack`（栈回溯）、`$argN`（第 N 个参数，N 从 1 起）、`$retval`、`@ADDR`（绝对地址或符号），以及 `+|-offs(FETCHARG)` 的内存解引用。

尾缀 `:u8/:u16/:u32/:u64/:x64/:string` 决定读取宽度与呈现方式；参数上限为 `MAX_TRACE_ARGS`（128），解析在 `traceprobe_parse_probe_arg_body()` 与 `parse_probe_arg()` 中完成，非法尾缀直接 `-EINVAL`。

每个探针事件在 `events/kprobes/<grp>/<ev>/` 下有 `id`、`enable`、`format`、`filter`，其中 `id` 正是 `perf_event_open` 要填进 `attr.config` 的数字。

危险点在解引用：`+0(%di):x64` 会把内核内存按 8 字节搬进 per-CPU trace buffer，只要 `trace` 可读，这条链就是稳定的任意读；`SYMBOL` 位置也可以直接写 `0xffffffff81xxxxxx` 形式的裸地址，省掉符号解析，地址写错且没有 `fault_handler` 时第一次命中就会 oops。

```bash
cd /sys/kernel/tracing
echo 'p:leak ksys_read buf=+0(%si):x64 cnt=%dx' > kprobe_events
echo 1 > events/kprobes/leak/enable
cat trace | tail -n 5
echo '-:leak' > kprobe_events
```

### 3. ftrace 与 tracefs：符号表与调用序的免费泄露

`current_tracer` 决定 tracer：`nop`、`function`、`function_graph`；写入后 ftrace 通过 `ftrace_ops` 把回调挂到 `mcount` 或 `fentry` 位置，不需要改动指令字节。

`set_ftrace_filter` 支持 `func`、`*pat*`、`:mod:module`、`!func`（排除）；写 `*` 等于对所有可追踪函数开火，开销大到会让题目超时，实战要限定到几个符号。

`available_filter_functions` 是完整符号清单：即使 `/proc/kallsyms` 被 `kptr_restrict=2` 清零，这里仍能读出 `commit_creds`、`prepare_kernel_cred`、`modprobe_path` 这类名字，配合 `/sys/module/*/sections/.text` 就能复原 KASLR 偏移。

`set_graph_function` 与 `max_graph_depth` 限定 function_graph 的入口与深度；输出行形如 ` 1)   2.131 us    |  }`，第一列是 CPU，第二列是耗时，花括号表示调用层级。

tracefs 自 4.1 起从 debugfs 独立，标准挂载点是 `/sys/kernel/tracing`；老内核只有 `/sys/kernel/debug/tracing`，两者可同时存在且内容一致。权限模型：文件属主 root，`trace`/`trace_pipe` 可读，`current_tracer`、`set_ftrace_filter`、`kprobe_events` 仅 root 可写；未挂载时表现为 `ENOENT` 而不是 `EACCES`，别把「没挂」误判成「没权限」。

```bash
mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null
echo function_graph > current_tracer
echo 'ksys_read' > set_graph_function
echo 1 > tracing_on; head -n 20 trace; echo 0 > tracing_on
```

### 4. uprobe 与 perf_event_open：用户态插桩的越权通道

`uprobe_events` 的格式是 `p:GRP/EVENT /abs/path/bin:0xOFFSET [FETCHARGS]`，写入时内核用 `kern_path()` 解析路径并锁住 inode，再 `register_uprobe()` 把探针挂到该 inode 的映射上。

路径必须是目标进程实际映射的那个文件：容器里注意 overlayfs 的合并视图，`memfd` 与匿名映射没有可解析路径，只能用 ptrace 或 BPF 的 uprobe link。

用户态寄存器沿用 `%ax/%di/%si` 命名，`+0(%di):string` 会按用户指针解引用并按 `copy_from_user` 语义处理失败，读到的是 0 而不是崩溃。

`perf_event_open(&attr, pid, cpu, group_fd, flags)` 的关键字段：`type=PERF_TYPE_TRACEPOINT`、`config=<events/.../id>`、`sample_period=1`、`sample_type=PERF_SAMPLE_RAW|PERF_SAMPLE_REGS_INTR`、`wakeup_events=1`。

`sample_regs_intr` 是位图，`PERF_REG_X86_DI`(5)、`PERF_REG_X86_SI`(4)、`PERF_REG_X86_IP`(8) 等位决定 ring buffer 的 `PERF_SAMPLE_REGS_INTR` 段里带哪些寄存器。

环形缓冲区来自 `mmap` 出的 `perf_event_mmap_page`，靠 `data_head` 与 `data_tail` 推进，`data_offset` 之后才是记录本体；读写两侧的顺序与内存屏障写错会丢样本。

`perf_event_paranoid` 与 5.8 引入的 `CAP_PERFMON` 共同决定能否采样内核态：paranoid ≥ 2 时非 root 只能采本进程用户态，`EACCES` 就出在这里。

`attr.size` 必须等于当前内核的 `sizeof(struct perf_event_attr)`，用旧头文件编译的采集器会得到 `E2BIG`；跨版本刷题时先 `cat /proc/version` 对齐结构体。

系统 tracepoint 与 kprobe 事件共用同一套接口：`events/<subsys>/<ev>/id` 与 `events/kprobes/<ev>/id` 填进 `attr.config` 的方式完全一致，所以一条采集器可以同时吃两类事件。

### 5. eBPF kprobe 程序：同一挂点的另一套语义

`BPF_PROG_TYPE_KPROBE` 程序通过 `bpf(BPF_PROG_LOAD)` 加载，除 verifier 外还要过上下文检查；5.8 之后需要 `CAP_BPF` + `CAP_PERFMON`，或 `unprivileged_bpf_disabled=0`。

挂载有两条路：先 `perf_event_open` 拿到事件再用 `ioctl(fd, PERF_EVENT_IOC_SET_BPF, prog_fd)`，或用 `bpf_link_create(prog_fd, perf_fd, BPF_PERF_EVENT, ...)` 建立可查询的 link。

上下文是 `struct pt_regs *`，可用的读接口是 `bpf_probe_read_kernel()`、`bpf_probe_read_user()`、`bpf_get_current_task()`；map 是唯一能跨调用的持久存储。

verifier 的信任边界全部落在指针来源上：`bpf_map_lookup_elem` 的返回值必须做空检查与边界检查，历史上大量提权链就是把 map value 指针算成任意地址。

与 kprobe 的关系是「同一挂点、两套执行体」：裸 kprobe 走 `int3` 或 ftrace 回调，eBPF kprobe 程序挂在同名 perf 事件上；`fentry`/`fexit` 则直接挂在 BTF 函数上（trampoline，无 `int3`），开销更低，也不受 `kprobe_blacklist` 约束。

从攻防两侧看，eBPF 路径被 verifier 与 `unprivileged_bpf_disabled` 双重限制，而裸 kprobe 只需要对 tracefs 或模块接口的写权限，这也是 CTF 里更常见的入口。

另一类观测点是不走 kprobe 的 `BPF_PROG_TYPE_TRACING` 配 `BPF_TRACE_FENTRY`：用 `BPF_LINK_CREATE` 挂到 BTF id 上，verifier 会按函数原型检查参数类型，拿到的 `ctx` 是参数数组而不是 `pt_regs`。

判断走哪条路的经验法则：能写 `kprobe_events` 就直接写字符串，写不了再看 perf fd 能否拿到 `id`，两者都不行才考虑加载 BPF 程序——加载链最长，可观测的失败点也最多。

### 6. 三类滥用：读、写、控制流

**读**：FETCHARGS 的 `+off(%reg):u64`、`@sym+off:u64`、`$stackN` 把内核内存搬进 trace buffer；`trace` 可读即等于任意读，`%pK` 哈希只作用于格式化输出，不影响 `:x64` 的原始字节。

**读（旁路）**：`available_filter_functions` 泄露符号名，`/sys/module/<m>/sections/.text` 泄露模块基址，两者结合足以复原 KASLR，不需要任何内存读原语。

**写**：`pre_handler` 里改 `regs->di/si/dx` 就是改系统调用参数，改 `regs->ip` 可以跳过或重定向指令，改 `regs->flags` 的 DF/TF 位会影响后续字符串操作。

**写（落盘）**：`p->opcode` 保存着被替换前的首字节，恢复时机由内核控制；若模块自己缓存并回写这段字节，就得到一个稳定的单字节改写原语。

**控制流**：把探针打在 `commit_creds`/`prepare_kernel_cred` 上，在 `pre_handler` 中直接调用或篡改返回值；ftrace 侧则用 `ftrace_ops` 注册回调并置 `FTRACE_OPS_FL_SAVE_REGS` 取完整 `pt_regs`。

**边界**：`kprobe_blacklist` 与 `__kprobes` 标记的函数不可探测，`nokprobe_inline` 会阻止内联点被插桩，打不中时先查这张表再怀疑地址。

**时序**：`pre_handler` 在关抢占的上下文里执行，不能睡眠、不能 `copy_from_user`；要读用户内存只能走 `copy_from_user_nofault` 这类无故障接口，否则会触发 `scheduling while atomic`。

**可检测性**：`int3` 会把函数首字节改成 `0xCC`，题目若给了任意读，dump 目标函数首字节即可判断有没有被插桩；ftrace 路径改的是 `mcount` 调用点，特征完全不同。

## 攻击链与解题流程

前提是题目给了自定义内核模块，且 tracefs 或模块 ioctl 至少有一条可写路径；五步按「能不能观测 → 观测到什么 → 怎么变成原语」推进。若题目只给了一个字符设备，Step 1 的 `lsmod` 与 `dmesg` 比 tracefs 检查更重要，漏洞大概率就在那个模块里。

### Step 1：确认可观测点与权限面

**目的**：动手前把「能读什么、能写什么」列成清单，避免把 root-only 的 tracefs 误判为可用入口。
**命令**：`uname -r; zcat /proc/config.gz | grep -E 'KPROBE|FTRACE|UPROBE|PERF_EVENTS|BPF'; ls -l /sys/kernel/tracing | head`
**失败分支**：`/proc/config.gz` 不存在且 `/boot` 无 config 时改看 `available_tracers` 与 `kprobe_blacklist`；tracefs 未挂载且无 mount 权限，直接转 Step 2 的模块接口。

### Step 2：定位题目自带的插桩点

**目的**：判断漏洞是「探针 handler 参数没校验」还是「通用接口被放开」，两者利用姿势完全不同。
**命令**：`lsmod; dmesg | tail -n 40; ls /sys/kernel/tracing/events/kprobes/`
**失败分支**：`dmesg` 被 `dmesg_restrict=1` 挡住时读 `/dev/kmsg` 或 `trace`；无 `events/kprobes` 目录说明 `CONFIG_KPROBE_EVENTS=n`，只能逆模块找 ioctl。

### Step 3：做出第一个读原语

**目的**：拿到内核基址、`cred` 地址或 flag 缓冲区地址中的任意一个。
**命令**：`cd /sys/kernel/tracing && echo 'p:leak ksys_read b=+0(%si):x64 n=%dx' > kprobe_events && echo 1 > events/kprobes/leak/enable && cat trace`
**失败分支**：`trace` 里全是 `<...>` 说明 `tracing_on=0` 或事件未 enable；读到 0 说明取的是空指针，换 `$arg2` 或先 leak 一层指针再二次解引用。

### Step 4：把读升级为写或控制流

**目的**：用 `regs` 改写、模块写接口或 fp 覆盖 `modprobe_path`、`core_pattern` 或 `cred`。
**命令**：`printf 'p:wr commit_creds cred=+0(%%di):x64\n' > kprobe_events`，再配合模块 ioctl 或 `/proc/sys/kernel/modprobe` 落值。
**失败分支**：开启 `CONFIG_STATIC_USERMODEHELPER` 时 `modprobe_path` 无效；容器内 `core_pattern` 常被只读挂载；两条都不通就回到 `cred` 结构体逐字段覆盖。

### Step 5：稳定化并取 flag

**目的**：让探针在正确上下文触发，避免 `panic_on_warn` 把机器重启掉，确认提权真实生效。
**命令**：`id; cat /proc/self/status | grep -i cap; cat /flag; echo 0 > tracing_on; echo '-:wr' > kprobe_events`
**失败分支**：`panic_on_warn=1` 时任何 WARNING 都会重启，先用 `sysctl -w kernel.panic_on_warn=0` 或 `set_ftrace_pid` 把探针限制到单进程。

如果只拿到读、没有写路径，优先考虑「信息 + 单字节改写」：`p->opcode` 里保存的原字节、`modprobe_path` 的当前值、`cred->uid` 字段，都是改一个字节能生效的目标。

五步走完还失败时回 Step 1 重列权限面，多数卡点是 tracefs 只读、KASLR 未破或探针地址算错，而不是原语本身不够。

## 常见变体与绕过

每条按「变体特征 → 应对」给出，顺序对应从最浅的挂载问题到最难的内核配置问题。

1. 只有 `/sys/kernel/debug/tracing` 而没有 `/sys/kernel/tracing`：老内核布局，执行 `mount -t debugfs none /sys/kernel/debug` 后再写 `kprobe_events`。
2. 探针挂在 `__x64_sys_read` 上却取不到 buffer：该符号是 syscall wrapper，参数在 `regs->di` 已是用户指针，改挂 `ksys_read` 或 `vfs_read` 更稳。
3. 写入 `kprobe_events` 返回 `-EINVAL`：多为 FETCHARGS 尾缀不合法或参数超过 128 个，先只写 `p:ev func` 验证符号能否解析。
4. `perf_event_open` 返回 `EACCES`：`perf_event_paranoid ≥ 2` 或缺少 `CAP_PERFMON`，降级到 `trace` 读取，或改用 `PERF_TYPE_BREAKPOINT` 打本进程地址。
5. `unprivileged_bpf_disabled` 为 1 或 2：`BPF_PROG_TYPE_KPROBE` 加载被拒，1 可被 root 改回 0，2 是永久关闭，只能转 ftrace/perf。
6. 探针落在 ftrace 化函数上偏移对不上：`CONFIG_KPROBES_ON_FTRACE=y` 时首字节不是 `0xCC`，偏移必须用 `/proc/kallsyms` 的实时地址重算。
7. `%p` 输出被哈希（4.15+）：`kptr_restrict` 之外还有指针哈希，找模块里用 `%px` 的格式化，或从启动参数 `no_hash_pointers` 判断题目是否故意留了裸地址。
8. 看到事件却没数据：`trace` 是快照、`trace_pipe` 是消费流，反复调试用前者、交互式 tail 用后者，混用就会误判成探针没命中。

## 工具与脚本模板

优先用现成文件接口，少写代码；下面每条都能在只读根文件系统的 CTF 环境里直接跑。

    - 工具：`kprobe_events` / `uprobe_events` 写入器 —— `p:`、`r:`、`-:` 三条语法覆盖绝大多数动态插桩需求
    - 工具：`trace` 与 `trace_pipe` —— 前者读快照，后者阻塞流式读，交互调试优先用后者
    - 工具：`set_ftrace_filter` + `current_tracer` —— 符号级追踪，`function_graph` 看调用树
    - 工具：`available_filter_functions` / `available_tracers` —— 不落盘即确认能力边界与符号名
    - 工具：`perf_event_open` + `PERF_TYPE_TRACEPOINT` —— 把 kprobe 事件接进 ring buffer 取寄存器
    - 工具：`bpftrace` —— 一行 `kprobe:ksys_read { printf("%lx", arg1) }` 完成等价操作
    - 工具：`bpftool prog/map/link` —— 检查 BPF 程序与挂载点，确认 `bpf_link` 是否残留
    - 工具：`/proc/kallsyms` + `/sys/module/*/sections/` —— 符号与模块基址，KASLR 复原第一步
    - 工具：`pahole` —— 从 vmlinux/BTF 取 `struct cred`、`task_struct` 的字段偏移
    - 工具：`qemu-system-x86_64 -s` + gdb —— `target remote :1234` 在崩溃前打断点验证探针地址
    - 工具：`vmlinux-to-elf` —— 从 `bzImage` 恢复带符号的 ELF，补上缺失的 kallsyms
    - 工具：`/sys/kernel/debug/kprobes/list` —— 列出已注册探针的地址、符号与状态，排查「注册了但没命中」

## 易错点与验证

表格按「现象 → 原因 → 对策」排列，最后一列是对策而不是结论；后几行多为环境问题，不是代码问题。

| 现象 | 原因 | 对策 |
| --- | --- | --- |
| `kprobe_events` 写入 `Permission denied` | tracefs 属主 root，当前 uid 非 0 | 先找提权原语；或改走模块暴露的 ioctl |
| `cat trace` 全空 | `tracing_on=0` 或事件未 enable | `echo 1 > tracing_on`，再查 `events/kprobes/<ev>/enable` |
| 插入探针后立刻 oops | 探针地址非法且无 `fault_handler` | qemu 内先验证地址，注册前查 `kprobe_blacklist` |
| 读到的值全是 0 | FETCHARGS 取到了空指针寄存器 | 用 `$argN` 对准参数序号，或先 leak 一层指针再二次解引用 |
| `perf_event_open` 返回 `EACCES` | `perf_event_paranoid` 限制或缺 `CAP_PERFMON` | 降级到 tracefs，或只采本进程用户态 |
| BPF 加载返回 `EPERM` | `unprivileged_bpf_disabled` 或 verifier 拒绝 | `bpftool prog load` 看 verifier 日志，改挂 ftrace/perf |

- 写入后必须回读 `kprobe_events`，确认事件真的生成，而不是被静默忽略。
- 每次改 tracer 后同时检查 `available_tracers` 与 `tracing_on`，避免在 `nop` 下空跑。
- 用 `trace` 行数增量或 `hits` 计数确认探针命中，而不是只看没有报错。
- 提权后立刻 `id` 加 `/proc/self/status` 的 Cap 行双验，排除 `uid=0` 的假象。
- 收尾用 `-:GRP/EVENT` 删探针，防止第二次触发时重复打印或踩到已释放对象。

## 进阶方向

- 读 `trace_kprobe.c` 的 `trace_kprobe_create()`，从参数解析里找 `@ADDR` 与 `+offs()` 的校验缺口。
- 对比 `kprobe_ftrace_handler` 与 `kprobe_int3_handler` 的时序，研究探针落在 `preempt_disable` 区间时的可重入问题。
- 用 `PERF_SAMPLE_REGS_INTR` 搭配 `PERF_SAMPLE_STACK_USER` 做无模块的寄存器与栈快照。
- 研究 `fentry`/`fexit` 的 trampoline 机制，对比 kprobe 的稳定性与 verifier 攻击面。
- 用 `function_graph` 的 `max_graph_depth` 与 `funcgraph-proc` 还原内核对象生命周期。
- 硬件断点 `PERF_TYPE_BREAKPOINT` 在内核地址上的限制，以及它与 kprobe 的互补关系。
- 从 `bpf_probe_read_kernel` 的实现看 `copy_from_kernel_nofault` 的边界处理。
- 研究 `optprobe`（`CONFIG_OPTPROBES`）：用相对跳转替换 `int3`，`detour_buffer` 的分配与偏移校验是另一类攻击面。

## 参考来源

- Linux 内核文档：kprobetrace（kprobe 事件语法与 FETCHARGS 说明）
- Linux 内核文档：ftrace - Function Tracer（tracer、filter 与 tracefs 布局）
- Linux 内核源码：kernel/trace/trace_kprobe.c 与 kernel/trace/trace_uprobe.c
- Linux 内核源码：arch/x86/kernel/kprobes/core.c（int3 与单步恢复）
- Linux 内核源码：kernel/events/core.c（perf_event_open 与 perf_event_attr）
- 书籍：BPF 性能之巅（bpftrace 与 eBPF 观测实战）