---
title: CTF Pwn - eBPF 校验器与内核扩展攻击
categories: ["pwn"]
topics:
  - ebpf
  - bpf verifier
  - bpf map
  - bpf syscall
  - ringbuf
  - btf
  - jit
  - kernel exploit
signals:
  - bpf
  - ebpf
  - BPF_PROG_LOAD
  - verifier
  - bpf map
  - ringbuf
  - bpftool
  - CAP_BPF
  - unprivileged_bpf_disabled
  - bpf_attr
  - vmlinux BTF
load_when: 题目让你加载 eBPF 程序、给的是自定义内核或放宽的 verifier，需要通过校验器缺陷拿到 map 越界读写并提权读 flag。
---

# CTF Pwn - eBPF 校验器与内核扩展攻击

> **适用版本**: Linux 5.10–6.12（CTF 常见 5.15/6.1/6.6 自定义内核）、libbpf 1.x、bpftool 7.x、clang 14–18
> **最后更新**: 2026-11-29
> **覆盖**: eBPF 指令与 map、bpf() 加载流程、verifier 类型与范围追踪、历史漏洞模式、越界原语到 cred 覆写、JIT 与常量盲化、调试日志
> **参考**: kernel.org BPF verifier 文档、UofTCTF 2026 extended-eBPF 题解、CVE-2020-8835/2021-3490 公告

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [指令模型与 map 类型](#指令模型与-map-类型)
  - [加载流程与 bpf 系统调用](#加载流程与-bpf-系统调用)
  - [verifier 的寄存器类型与范围追踪](#verifier-的寄存器类型与范围追踪)
  - [历史 verifier 漏洞模式](#历史-verifier-漏洞模式)
  - [从绕过到任意读写](#从绕过到任意读写)
  - [JIT 与常量盲化](#jit-与常量盲化)
  - [权限环境与版本差异](#权限环境与版本差异)
  - [调试与验证器日志](#调试与验证器日志)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

eBPF 题的信号很明确：附件里出现 `bpf()` 调用、`BPF_PROG_LOAD`、`struct bpf_insn`、`libbpf`、`bpftool`；或者题目给你一个 Linux 内核源码树，`git log`/patch 里改动了 `kernel/bpf/verifier.c`。常见叙述是「我们给内核加了一点小功能，让它更好用」，实际是把某个边界检查删了。

1. 读题面与启动脚本：`unprivileged_bpf_disabled` 是多少？进程有没有 `CAP_BPF`/`CAP_SYS_ADMIN`？是否直接以 root 跑你的程序（那就不用提权，只需读内核内存）。
2. 找 patch：有源码就 `git diff v6.x..HEAD -- kernel/bpf/`，只看 `verifier.c`、`syscall.c`、`ringbuf.c`。
3. 没源码就 `uname -r` + `strings /boot/vmlinuz` 判断版本，去对应 tag 找已知 CVE 的 POC 试。
4. 确认加载接口：`BPF_PROG_LOAD` 直接 syscall，还是题目给 `.o` 让你 `bpftool prog load`。
5. 确认触发点：socket filter 挂 socket、kprobe 挂事件、`BPF_PROG_TEST_RUN` 主动跑一次（CTF 最常见，无需真实挂载）。

| 现象 | 含义 | 路线 |
|---|---|---|
| patch 删掉 bounds 检查 | verifier 放宽 | 构造越界指针算术 |
| 允许非常量 shift 或偏移 | 偏移可累加 | 拼出任意 64 位 offset |
| 自定义 map 类型/helper | 新增攻击面 | 审计 helper 里的拷贝与索引 |
| `bpf_prog_test_run` 可用 | 无需 attach | 直接多次触发 |
| 进程已是 root | 不用提权 | 目标变成读内核内存里的 flag |
| `unprivileged_bpf_disabled=2` | 必须 root | 先找提权或看题目特权 |

## 核心知识点

### 指令模型与 map 类型

eBPF 是 11 个寄存器的 RISC 虚拟机：`r0` 返回值，`r1–r5` 调用参数，`r6–r9` 被调用者保存，`r10` 只读栈帧指针（512 字节栈）。单条指令 8 字节：

```c
struct bpf_insn {
    __u8  code;      /* opcode */
    __u8  dst_reg:4; /* 目的寄存器 */
    __u8  src_reg:4; /* 源寄存器 */
    __s16 off;       /* 跳转/栈偏移 */
    __s32 imm;       /* 立即数 */
};
```

常用 map 类型：

| 类型 | 值 | 特点 | CTF 相关性 |
|---|---|---|---|
| `BPF_MAP_TYPE_HASH` | 1 | 任意 key/value | 通用 |
| `BPF_MAP_TYPE_ARRAY` | 2 | 固定大小、value 连续 | 越界读写首选 |
| `BPF_MAP_TYPE_PROG_ARRAY` | 3 | 存程序 fd | tail call |
| `BPF_MAP_TYPE_PERCPU_ARRAY` | 6 | 每 CPU 副本 | 堆布局特殊 |
| `BPF_MAP_TYPE_RINGBUF` | 27 | 单生产者环形缓冲 | 历史漏洞多 |

程序类型决定 helper 与上下文，helper 通过 `BPF_FUNC_*` 编号由 `call` 指令调用（如 `bpf_map_lookup_elem`=1、`bpf_probe_read_kernel`=113、`bpf_ringbuf_reserve`=131）：

| 类型 | 值 | 上下文 | 常见用途 |
|---|---|---|---|
| `BPF_PROG_TYPE_SOCKET_FILTER` | 1 | `struct __sk_buff` | 无需特权即可挂 socket |
| `BPF_PROG_TYPE_KPROBE` | 2 | `pt_regs` | 读内核内存 |
| `BPF_PROG_TYPE_TRACEPOINT` | 5 | tracepoint 参数 | 稳定 |
| `BPF_PROG_TYPE_XDP` | 6 | `xdp_md` | 网络包处理 |

### 加载流程与 bpf 系统调用

最小加载器（免 libbpf）：

```c
union bpf_attr attr = {0};
struct bpf_insn prog[] = { BPF_MOV64_IMM(BPF_REG_0, 0), BPF_EXIT_INSN() };
char log[1 << 16] = {0};
attr.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
attr.insn_cnt  = sizeof(prog) / sizeof(prog[0]);
attr.insns     = (__u64)(unsigned long)prog;
attr.license   = (__u64)(unsigned long)"GPL";
attr.log_buf   = (__u64)(unsigned long)log;
attr.log_size  = sizeof(log);
attr.log_level = 2;               /* 1=基础 2=逐指令 */
int fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
```

命令号：`BPF_MAP_CREATE=0`、`MAP_LOOKUP_ELEM=1`、`MAP_UPDATE_ELEM=2`、`BPF_PROG_LOAD=5`、`BPF_PROG_TEST_RUN=10`、`BPF_BTF_LOAD=18`。`license` 必须是 `"GPL"` 才能用 GPL-only helper。

`BPF_PROG_TEST_RUN` 让程序在无 attach 时跑一次：填 `test.prog_fd`、`test.data_in`、`test.data_size_in`、`test.repeat`，`syscall(__NR_bpf, BPF_PROG_TEST_RUN, &run, sizeof(run))`。

BTF 是类型信息载体：内核自带 `/sys/kernel/btf/vmlinux`，`bpftool btf dump file /sys/kernel/btf/vmlinux format c` 能直接生成结构体定义——查 `task_struct`/`cred` 偏移比翻源码快。

### verifier 的寄存器类型与范围追踪

校验分两步：先 `check_cfg` 做控制流合法性（不可达指令、非法跳转、循环），再对每条路径做符号执行。寄存器状态 `bpf_reg_state`：

| 类型 | 含义 | 能否解引用 |
|---|---|---|
| `NOT_INIT` | 未初始化 | 否 |
| `SCALAR_VALUE` | 纯数值 | 否 |
| `PTR_TO_CTX` | 程序上下文 | 受限 |
| `CONST_PTR_TO_MAP` | map 对象指针 | 否（只能给 helper） |
| `PTR_TO_MAP_VALUE` | map value 指针 | 是，需在 `value_size` 内 |
| `PTR_TO_MAP_VALUE_OR_NULL` | lookup 可能失败 | 必须先判空 |
| `PTR_TO_STACK` | 栈指针 | 是，范围 [-512, 0) |
| `PTR_TO_PACKET` / `_END` | 包数据 | 是，需 bounds 检查 |

数值用 `umin/umax`（无符号界）、`smin/smax`（有符号界）、`tnum`（`{value, mask}`，mask 为 1 表示未知位）共同刻画。分支会**收紧**范围：`if (r1 > 8) return;` 之后 `r1.umax = 8`。范围不一致时分叉探索，汇合点用 `regsafe()`/`states_equal()` 剪枝，并跟踪寄存器 liveness 决定哪些需要精确比较。

典型报错直接决定构造哪里错：

```text
R0 invalid mem access 'map_value_or_null'
misaligned access off 4 size 8
invalid stack off=8 size=8
Unreleased reference id=1
```

### 历史 verifier 漏洞模式

| 模式 | 代表 CVE | 机理 | 利用 |
|---|---|---|---|
| 32 位截断/ALU32 边界 | CVE-2020-8835 | 64 位与 32 位范围跟踪不一致 | verifier 认为偏移小、实际大 |
| 有符号比较误判 | CVE-2021-3490 | ALU32 的 `smin/smax` 跟踪错误 | 负偏移绕过下界 |
| 指针算术校验缺失 | CVE-2022-23222 | `BPF_ADD` 到指针未拦截 | 指针可越界 |
| 寄存器类型混淆 | CVE-2020-27194 | 标量被当指针 | 任意地址读写 |
| speculative 越界 | Spectre 缓解补丁 | 推测路径上的越界访问未掩码 | 配合缓存侧信道 |
| ringbuf 引用 | 多个 ringbuf 修复 | `reserve` 后未 `discard/submit` | 引用泄露/重复释放 |
| map push/pop 状态 | stack/queue map | 元素生命周期与类型状态跟踪漏洞 | 类型混淆 |

CVE 编号与机理以 NVD 与上游 commit 为准，不同 stable 分支修复形态不同；照抄 POC 前先确认版本区间。

CTF 更常见的是**自定义放宽**。例如 UofTCTF 2026 extended-eBPF 允许用非常量 shift 构造偏移并累加到 map value 指针，等价于「相对 map value 的任意 64 位偏移」：

```c
/* 自定义 verifier 允许，标准内核会拒绝 */
u64 off = 0;
for (int i = 0; i < 64; i++)
    if (slots[i].enable) off += 1ULL << (slots[i].shift & 63);
u8 *p = (u8 *)map_value + off;    /* 无 bounds 检查 */
```

### 从绕过到任意读写

1. **验证原语**：先读 `off = value_size` 处的 8 字节，确认读到相邻对象而不是崩溃。
2. **找目标**：`cred` 最常见。判据：`usage` 很小、`uid/gid` 等于当前进程、`securebits == 0`、`cap_*` 与 `capget`/`PR_CAPBSET_READ` 一致。
3. **扫描**：map value 通常在 `kmalloc`/`vmalloc` 区，按 8 字节步进；一次程序循环 4096 次以内可完成。
4. **写 cred**：`uid/gid/euid/...` 置 0，`cap_permitted/effective/...` 置 `0x1ffffffffff`（示例，按内核能力集上限）。
5. **验证**：回用户态 `getuid()`；没变说明命中别的进程 cred，加 PID 过滤或改 `task_struct->cred` 指针。
6. **读 flag**：root 后直接 `open("/flag")`；flag 只在内存里就继续用读原语扫。

`modprobe_path` 是另一条路：改成可控脚本路径，再触发未知二进制执行，内核以 root 跑脚本；前提是能写固定地址（需泄露内核基址）且 `CONFIG_STATIC_USERMODEHELPER` 未开。

### JIT 与常量盲化

- `bpf_jit_enable`：0 解释执行，1 JIT，2 JIT + 调试输出（`/proc/sys/net/core/bpf_jit_enable`）。
- `bpf_jit_harden`：0 关闭（可 JIT spray），1 只对非特权程序盲化，2 全盲化；CTF 常设 0。
- 常量盲化把立即数拆成「随机 key + 异或」，使 `mov rax, imm64` 无法落成可控机器码；绕过是改用 map 读常量（盲化只在加载期做）。
- JIT 代码在模块地址空间（6.x 起 `bpf_prog_pack` 统一分配），用 `bpftool prog dump jited` 看反汇编。
- 现在多数提权路线不需要 JIT 代码页：改 cred 即可。

### 权限环境与版本差异

| 内核版本 | 关键变化 | 对 CTF 的影响 |
|---|---|---|
| < 5.8 | 非特权可加载部分程序 | `unprivileged_bpf_disabled=0` 直接打 |
| 5.8+ | 引入 `CAP_BPF`，拆 `CAP_SYS_ADMIN` | 需 root 或 `CAP_BPF`+`CAP_PERFMON` |
| 5.10+ | verifier 强化、`BPF_F_SLEEPABLE` | 老 POC 失效 |
| 5.15 | ringbuf 稳定、`bpf_prog_pack` 雏形 | 堆布局变化 |
| 6.x | `struct_ops`、sleepable 扩展、盲化更严 | 优先找题目 patch |

```bash
cat /proc/sys/kernel/unprivileged_bpf_disabled   # 0/1/2
capsh --print | grep -i bpf
cat /proc/sys/net/core/bpf_jit_enable
```

### 调试与验证器日志

```bash
bpftool prog load ./p.o /sys/fs/bpf/p
bpftool prog dump xlated name p
bpftool prog dump jited  name p
bpftool map dump id <id>
bpftool prog load ./p.o /sys/fs/bpf/p 2>&1 | head -100   # 看 verifier 日志
```

自己写 loader 时把 `log_level` 设为 2，日志逐条打印寄存器类型与范围：

```text
0: (b7) r1 = 0
1: (bf) r2 = r10
from 4 to 6: R1=map_value(ks=8,vs=16,id=0) R2=inv
```

`bpftrace` 可在允许的环境里直接观察内核函数调用与返回值，适合确认触发点是否命中。

## 攻击链与解题流程

1. **确认权限与接口**：能否非特权加载；是否必须 `BPF_PROG_LOAD`；`BPF_PROG_TEST_RUN` 是否可用。
2. **diff patch**：有源码就 `git diff`；没有按版本查已知 CVE，先跑公开 POC 验证环境。
3. **写合法程序**：先最小程序加载成功，确认 license/helper/map 无误，再逐步加压。
4. **单步放宽**：每加一条可疑指令就重编译加载，看日志是「通过」还是「拒绝」，把边界精确到一条指令。
5. **建立越界写**：先读后写；写前确认目标可写，避免直接 panic 拿不到 flag。
6. **泄露与提权**：map value 相邻对象或 `bpf_map` 自身 ops 可泄露基址；优先相对写 cred，必要时写 `modprobe_path`。
7. **收 flag**：`getuid()==0` 后读文件；若被 seccomp 限制，见 [pwn-shellcode-seccomp.md](pwn-shellcode-seccomp.md)。

## 常见变体与绕过

- **只允许 socket filter**：上下文是 `__sk_buff`，用 `bpf_skb_load_bytes` 做越界读，写靠 map value 原语。
- **强制判空**：先 `if (!p) return 0;` 再访问，否则 `map_value_or_null` 直接拒绝。
- **栈上越界**：把 `PTR_TO_STACK` 与标量相加，verifier 只查 `off` 不查运行期值，即得任意偏移。
- **ringbuf 引用泄露**：`reserve` 后不 `submit/discard` 报 `Unreleased reference`；某些 bug 允许二次 `submit` 形成 double free。
- **`bpf_probe_read_kernel` 受限**：helper 内部检查地址，不能当任意读；能用的是自己构造的指针算术。
- **seccomp 拦 `bpf`**：只能 `open/read/write` 时，利用必须全在 BPF 程序内完成。
- **KASLR 开启**：优先相对写（cred 在堆上，不需基址）；写 `modprobe_path` 必须先泄露。

## 工具与脚本模板

```bash
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 -c exploit.bpf.c -o exploit.bpf.o
llvm-objdump -S exploit.bpf.o | head -50
```

最小 map + 程序（C，raw syscall）：

```c
static int map_create(int type, int ks, int vs, int max) {
    union bpf_attr a = {0};
    a.map_type = type; a.key_size = ks; a.value_size = vs; a.max_entries = max;
    return syscall(__NR_bpf, BPF_MAP_CREATE, &a, sizeof(a));
}
static int map_update(int fd, void *k, void *v) {
    union bpf_attr a = {0};
    a.map_fd = fd; a.key = (__u64)(unsigned long)k;
    a.value = (__u64)(unsigned long)v; a.flags = BPF_ANY;
    return syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &a, sizeof(a));
}
```

Python 跑 loader 并解析日志：

```python
import subprocess
p = subprocess.run(["./loader"], capture_output=True, text=True)
print(p.stdout[-4000:])
for line in p.stderr.splitlines():
    if "invalid" in line or "R1=" in line: print(line)
```

## 易错点与验证

| 坑 | 现象 | 处理 |
|---|---|---|
| license 不是 GPL | `unknown func bpf_probe_read_kernel` | 改成 `"GPL"` |
| 未判空就解引用 | `invalid mem access 'map_value_or_null'` | 加 `if (!ptr) return 0;` |
| value_size 太小 | 越界写踩别的对象 | 用 ARRAY map，`value_size` 对齐 8 |
| 越界读崩内核 | 读到 unmapped 页 | 小步长扫连续区，只读 `kmalloc` 附近 |
| 指令数超限 | `BPF program is too large` | 拆段或用循环 + 状态机 |
| JIT 与源码对不上 | 常量被盲化 | 用 map 传常量，不写立即数 |
| 改 cred 无效 | 命中错误 cred | 校验 `usage`/`pid`，或改 `task_struct->cred` 指针 |

验证里程碑：加载成功 → 读到 map value 之外数据 → cred 判据全命中 → `getuid()==0` → flag 正确。

## 进阶方向

- 通读 `kernel/bpf/verifier.c` 的 `adjust_scalar_min_max_vals`、`check_mem_access`、`check_ptr_off_reg`，理解边界如何更新。
- 用 `bpftool prog dump xlated` 对照日志，训练「看一条指令猜到校验结论」的直觉。
- 与 [kernel-pwn.md](kernel-pwn.md) 的通用内核利用结合：eBPF 提供原语，cred/`modprobe_path` 提权通用；堆布局参考 [pwn-heap-glibc.md](pwn-heap-glibc.md) 的 slab 思路。
- 关注 `bpf_prog_pack`、`bpf_arena` 等新机制对可执行内存布局的影响。

## 参考来源

- [BPF verifier (kernel.org docs)](https://docs.kernel.org/bpf/verifier.html) — 访问于 2026-11-29
- [UofTCTF 2026 - extended-eBPF writeup](https://anormalstick.github.io/CTF-Writeups/UofTCTF%202026/extended-eBPF/) — 访问于 2026-11-29
- [CVE-2020-8835 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2020-8835) — 访问于 2026-11-29
- [CVE-2021-3490 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2021-3490) — 访问于 2026-11-29
- [CVE-2021-31440 (NVD)](https://nvd.nist.gov/vuln/detail/CVE-2021-31440) — 访问于 2026-11-29
- [BPF instruction set specification](https://docs.kernel.org/bpf/standardization/instruction-set.html) — 访问于 2026-11-29
- [bpftool (libbpf)](https://github.com/libbpf/bpftool) — 访问于 2026-11-29
