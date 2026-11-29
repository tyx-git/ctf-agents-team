---
title: CTF Pwn - 调试工具链与本地复现环境
categories:
  - pwn
topics:
  - pwntools
  - pwndbg
  - gef
  - checksec
  - libc identification
  - patchelf
  - qemu-user
  - one_gadget
signals:
  - 远程 libc 与本地不同
  - 需要精确复现 glibc 版本
  - PIE/ASLR 调试
  - 交叉架构 aarch64
  - seccomp 限制
load_when: 题目本地跑不通、远程打不通，或需要搭 glibc 版本匹配、交叉架构、seccomp 调试环境时使用。
---

# CTF Pwn - 调试工具链与本地复现环境

> **适用版本**: 通用（Ubuntu 20.04 – 24.04 / glibc 2.31 – 2.42 / x86-64 与 aarch64）
> **最后更新**: 2026-11-29
> **覆盖**: checksec、pwntools、gdb 插件、libc 匹配、patchelf/pwninit、qemu-user、seccomp-tools、one_gadget、远程调试
> **参考**: pwntools/pwndbg/gef 官方文档、libc.rip、how2heap

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

## 识别与 Triage

### 第一信号

- 本地 exp 成功、远程失败，怀疑 libc 或加载器不一致。
- 题目给了 `libc.so.6` 但没给 `ld-linux`。
- 附件是 aarch64/mips，本机跑不起来。
- `checksec` 显示 Canary/PIE/RELRO/NX 组合特殊，或存在 seccomp。
- 需要 attach 到 fork 出来的子进程。

### 5 分钟检查清单

```bash
file ./chall
checksec --file=./chall
ldd ./chall
readelf -h ./chall | grep -E "Class|Machine|Type"
readelf -lW ./chall | grep GNU_RELRO
strings ./chall | grep -i seccomp
```

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `ldd` 显示系统 libc，但题目附了 libc | 需要 patchelf 或 pwninit 匹配 |
| 运行报 `version 'GLIBC_2.34' not found` | 加载器与 libc 不匹配 |
| 远程地址每次不同、本地固定 | 远程 ASLR 开启，exp 必须泄露基址 |
| `SIGSYS` | seccomp 拦截了系统调用 |
| `fork()` 后子进程崩溃 | 需要 `set follow-fork-mode` |

## 核心知识点

### 1. checksec 与保护矩阵

```bash
checksec --file=./chall
# 输出示例
# Arch: amd64-64-little
# RELRO: Full RELRO
# Stack: Canary found
# NX: NX enabled
# PIE: PIE enabled
```

保护组合决定路线：

| 保护 | 缺失时 | 开启时 |
| --- | --- | --- |
| NX | shellcode | ROP/ret2libc |
| Canary | 栈溢出直接覆盖返回地址 | 先泄露 canary |
| PIE | 固定地址 | 泄露代码基址 |
| Full RELRO | 改 GOT | 改 hook/FSOP/返回地址 |
| FORTIFY | 少一层检查 | 注意 `__printf_chk` 等 |

### 2. libc 版本匹配

三种方式：

```bash
# 1) 题目给了 libc，用 pwninit 自动处理
pwninit --bin ./chall --libc ./libc.so.6

# 2) 手动 patchelf
patchelf --set-interpreter ./ld-linux-x86-64.so.2 ./chall
patchelf --set-rpath . ./chall

# 3) 直接用加载器启动
./ld-linux-x86-64.so.2 --library-path . ./chall
```

匹配 libc 时还要注意：

- `ld-linux` 版本必须与 libc 同版本，不能只换 libc。
- 远程 libc 未知时，用泄露的符号低 12 位查 [libc.rip](https://libc.rip/) 或 libc-database。
- Ubuntu 的 `libc6` 包可从 `apt-get download libc6=版本` 获取对应 `libc.so.6` 与 `ld-linux`。

### 3. pwntools 模板

```python
from pwn import *
context.binary = elf = ELF("./chall", checksec=False)
context.log_level = "debug"

def start():
    if args.REMOTE:
        return remote("1.2.3.4", 1337)
    if args.GDB:
        return gdb.debug(["./chall"], gdbscript="""
            set pagination off
            b *main
            continue
        """)
    return process("./chall")

io = start()

# 常用
# io.sendlineafter(b"> ", b"1")
# io.recvuntil(b"leak: ")
# leak = int(io.recvline().strip(), 16)
# io.interactive()
```

### 4. gdb 插件

pwndbg 与 gef 二选一（同时装会冲突）。常用命令：

```gdb
checksec
vmmap
info proc mappings
b *$base+0x1234
vis_heap_chunks 20
bins
tcachebins
heap
p/x &main_arena
x/20gx $rsp
telescope $rsp 20
```

- PIE 下先 `start` 或 `b *main`，再 `p/x $pc - 0x...` 算基址。
- `set follow-fork-mode child` + `set detach-on-fork off` 调子进程。
- `gdbserver :1234 ./chall` 远程 attach。

### 5. seccomp 分析

```bash
seccomp-tools dump ./chall
# 例：只允许 read/write/open/mprotect，禁止 execve
```

看到 seccomp 后：

- 禁 `execve` → 改 ORW（open/read/write）ROP。
- 禁 `open` → 用 `openat`、`openat2` 或已打开的 fd。
- 禁 `mprotect` → 用 `mmap` 或现有可执行段。

### 6. one_gadget 与 libc 偏移

```bash
one_gadget ./libc.so.6
# 输出约束，例如：
# 0xebcf1 execve("/bin/sh", r10, [rbp-0x70])
# constraints:
#   address rbp-0x78 is writable
#   [r10] == NULL || r10 == NULL
```

选 gadget 时按约束逐条核对寄存器，不要只看第一个。

### 7. 交叉架构与 qemu

```bash
# aarch64
qemu-aarch64 -L /usr/aarch64-linux-gnu ./chall
qemu-aarch64 -g 1234 -L /usr/aarch64-linux-gnu ./chall
gdb-multiarch ./chall
(gdb) set architecture aarch64
(gdb) target remote :1234
```

交叉编译时用 `aarch64-linux-gnu-gcc -static`，避免库依赖。

### 8. 动态分析辅助

```bash
strace -f -o trace.txt ./chall
ltrace -f -o ltrace.txt ./chall
LD_DEBUG=libs ./chall 2>&1 | head
rr record ./chall && rr replay
```

`rr` 适合不可复现的 heap 题，可反向执行。

## 攻击链与解题流程

### Step 1：确认本地环境

1. `file` + `checksec` + `readelf -d`。
2. 用题目 libc 启动，确认 `ldd` 显示正确。
3. 跑一次正常输入，确认程序行为。

### Step 2：搭 exp 骨架

- 先写 `start()` + 交互函数。
- 用 `gdb.debug` 或 `gdbserver` attach。
- 在关键函数下断点，确认偏移。

### Step 3：调试原语

- 栈溢出：`pattern create` 找偏移，`cyclic` 验证。
- 堆：`vis_heap_chunks` 看布局，`bins` 看链表。
- 泄露：在 `puts`/`printf` 前断点，看参数与返回值。

### Step 4：处理远程差异

- 远程 ASLR：exp 必须动态泄露，不能写死。
- 远程 libc：用泄露地址比对低 12 位。
- 远程超时：减少交互轮次，用 `recvuntil` 精确同步。
- 远程无回显：盲打时用 `time.sleep` 或构造可观察副作用。

### Step 5：验证与收尾

```bash
python3 exp.py REMOTE
# 或
python3 exp.py GDB
```

本地开 ASLR（默认）跑 10 次，确认稳定后再打远程。

## 常见变体与绕过

- **只有 libc 没有 ld**：从同版本 Ubuntu 包提取 `ld-linux`，或 `apt-get download libc6`。
- **静态链接**：`grep -i "statically linked"`；此时没有 libc 泄露，改用 syscall ROP。
- **musl**：`ldd` 显示 `/lib/ld-musl-*`，偏移与 glibc 完全不同，用 musl 工具链。
- **aarch64 远程**：本地 qemu 只能近似，注意 PAC/BTI（`-mbranch-protection`）。
- **seccomp 禁 execve**：ORW，或 `openat` + `sendfile`。
- **远程打不通但本地通**：先怀疑 libc/ld 不匹配，再怀疑输入同步。

## 工具与脚本模板

### 一键环境

```bash
pip install pwntools
git clone https://github.com/pwndbg/pwndbg && cd pwndbg && ./setup.sh
sudo apt install gdb-multiarch qemu-user patchelf
cargo install pwninit   # 或下载 release
```

### gdb 脚本

```gdb
set pagination off
set confirm off
b *main
run < input.txt
# 命中后
vmmap
telescope $rsp 30
```

### 远程调试

```bash
# 远程起 gdbserver
gdbserver :1234 ./chall

# 本地
gdb-multiarch ./chall -ex "target remote 1.2.3.4:1234"
```

### seccomp ORW 模板（x86-64）

```python
rop = ROP(libc)
rop.open(b"/flag\x00", 0)
rop.read(3, elf.bss()+0x100, 0x100)
rop.write(1, elf.bss()+0x100, 0x100)
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 只换 libc 不换 ld | `version not found` / 崩溃 | 同时匹配 ld |
| 用 `system` 但栈未对齐 | `movaps` 崩溃 | 加一个 `ret` 对齐 |
| PIE 下写死地址 | 本地随机崩溃 | 泄露基址 |
| 调试时关 ASLR，远程没关 | 本地通远程崩 | 调试也开 ASLR 验证 |
| 忘记 `io.interactive()` | 拿不到 shell | 最后交互 |
| `recvline` 与程序输出不同步 | 读到旧数据 | 用 `recvuntil` 精确匹配 |
| gdb 插件冲突 | 启动报错 | 只保留 pwndbg 或 gef |

## 进阶方向

- `rr` 时间旅行调试复杂堆题。
- 用 `unicorn` 模拟解密/校验函数，批量求输入。
- `angr` 做符号执行（见 reverse 篇）。
- 自建 libc 数据库，按 build-id 匹配远程。
- 容器化复现环境（Docker + 指定 Ubuntu 版本）。

## 参考来源

- [pwntools 文档](https://docs.pwntools.com/) — 访问于 2026-11-29
- [pwndbg](https://github.com/pwndbg/pwndbg) — 访问于 2026-11-29
- [gef](https://github.com/bata24/gef) — 访问于 2026-11-29
- [one_gadget](https://github.com/david942j/one_gadget) — 访问于 2026-11-29
- [seccomp-tools](https://github.com/david942j/seccomp-tools) — 访问于 2026-11-29
- [libc.rip](https://libc.rip/) — 访问于 2026-11-29
- [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) — 访问于 2026-11-29
- [pwninit](https://github.com/io12/pwninit) — 访问于 2026-11-29
- [patchelf](https://github.com/NixOS/patchelf) — 访问于 2026-11-29
