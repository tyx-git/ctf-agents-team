---
title: CTF Pwn - 多架构与异构平台（AArch64 / MIPS / RISC-V / PE / Go / Rust）
categories:
  - pwn
topics:
  - aarch64
  - mips
  - riscv64
  - qemu-user
  - musl
  - windows-pe
  - go-binary
  - rust-binary
  - cross-arch-offset
signals:
  - ELF ARM aarch64
  - ELF MIPS
  - ELF RISC-V
  - qemu-user
  - statically linked musl
  - PE32+ executable
  - go build ID
  - rustc panic string
load_when: 二进制不是 x86-64 Linux ELF，或为静态 musl、Windows PE、Go/Rust 产物，需要跨架构运行、调试与偏移换算时。
---

# CTF Pwn - 多架构与异构平台（AArch64 / MIPS / RISC-V / PE / Go / Rust）

> **适用版本**: qemu-user 8.x–11.x, pwntools 4.x, gdb-multiarch 13+, pwndbg；AAPCS64、MIPS O32/N64、RISC-V RV64GC
> **最后更新**: 2026-11-28
> **覆盖**: AArch64/MIPS/RISC-V 调用约定与 gadget、qemu-user 与自定义 ld、musl 静态目标、PE 的 GS/CFG/SEH、Go/Rust 差异、跨架构偏移换算
> **参考**: Arm ABI 文档、QEMU user 文档、pwndbg、pwntools、Microsoft Learn、Go 内部 ABI 文档

---

## Table of Contents

- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：识别架构与运行环境](#step-1识别架构与运行环境)
  - [Step 2：搭起 qemu 与 gdb](#step-2搭起-qemu-与-gdb)
  - [Step 3：定位溢出偏移](#step-3定位溢出偏移)
  - [Step 4：按架构构造原语](#step-4按架构构造原语)
  - [Step 5：换算偏移与远程对齐](#step-5换算偏移与远程对齐)
  - [Step 6：验证与复盘](#step-6验证与复盘)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

多架构题的第一个动作不是找偏移，而是确认代码跑在什么上。同一段 C 源码在 AArch64 与 x86-64 上的栈帧、返回地址位置、可用 gadget 完全不同，`pop rdi; ret` 的思路往往第一条就断。

## 识别与 Triage

```bash
file ./chall
readelf -h ./chall | grep -E "Class|Data|Machine|Type"
readelf -l ./chall | grep -E "interpreter|Requesting"
strings -a ./chall | grep -m5 -E "musl|go1\.|rustc|panic|/lib/ld-"
```

| 现象 | 结论 | 首选动作 |
| --- | --- | --- |
| `ELF 64-bit LSB, ARM aarch64` | AArch64 Linux | `qemu-aarch64 -L rootfs` |
| `ELF 32-bit LSB, MIPS` | MIPS O32 小端 | `qemu-mipsel`，注意延迟槽 |
| `ELF 64-bit LSB, RISC-V` | RV64 | `qemu-riscv64`，注意 RVC |
| `interpreter /lib/ld-musl-*.so.1` | musl 动态 | 备好 musl loader，用 `-L` |
| `statically linked` + `musl` 字符串 | musl 静态 | 直接 qemu，无 loader |
| `PE32+ executable (console) x86-64` | Windows PE | winchecksec，x64dbg/WinDbg |
| `go1.x` 或 `.gopclntab` | Go 产物 | `go version -m`，按无 libc 处理 |
| `rustc` / `panic` 字符串 | Rust 产物 | 确认 `panic=unwind` 还是 `abort` |

五分钟内定四件事：架构与位宽（决定寄存器模型与 gadget 形态）；能否本机直接跑（不能就 qemu）；libc 类型（glibc / musl / 无 libc / PE CRT）；符号是否保留（Go、Rust 常保留，C 可能被 strip）。

## 核心知识点

### AArch64 调用约定与 gadget

AAPCS64：`x0–x7` 传参（`x0` 兼返回值），`x8` 是 syscall 号（也传间接结果指针），`x9–x15` 临时，`x16/x17` 为 PLT 的 IP0/IP1，`x18` 平台保留，`x19–x28` 被调用者保存，`x29` 帧指针，`x30` 是 LR。

与 x86-64 最关键的区别：返回地址不压栈，而在 `x30`。函数序言把它存到栈上，所以溢出覆盖的是 saved x30：

```asm
stp x29, x30, [sp, #-0x20]!   ; 保存 FP/LR 并下移 SP
mov x29, sp
; ... buf 在 [sp, #0x10] ...
ldp x29, x30, [sp], #0x20
ret                            ; 等价于 br x30
```

偏移 = `buf` 到 saved x29 的距离 + 8（x29 槽）+ 8（x30 槽）。x29 通常填任意值即可，除非链上 gadget 会用它寻址。

AArch64 没有 `pop`，通用 gadget 是带 post-index 的 `ldp`/`ldr`：

```bash
ROPgadget --binary ./chall --only "ldp|ldr|ret" | grep -E "ldp x29, x30|ldp x0, x30|ldp x8, x30"
```

一个坑：`ldr x0, [sp], #0x10; ret` 不能单独串联——它前进 `sp` 但不重装 `x30`，`ret` 会跳回自己。能串联的 setter 必须同时装载 `x30`，如 `ldp x0, x30, [sp], #0x10; ret`；只有 `ldr` 型时，要与 `ldp x29, x30, ...` 交替或找复合片段。

系统调用用 `svc #0`，号在 `x8`，参数 `x0–x5`：`execve=221`、`openat=56`、`read=63`、`write=64`、`mprotect=226`。静态二进制里通常有裸 `svc #0`；有 libc 时也可直接调 `execve` 包装（`x0=path, x1=argv, x2=envp`）。PLT 桩形如 `adrp x16, page; ldr x17, [x16, #off]; br x17`，`br x17` 可当可控跳板。

### MIPS 与 RISC-V 的调用约定

MIPS O32：参数 `$a0–$a3`，多余放栈；返回值与 syscall 号在 `$v0`，返回地址在 `$ra`（序言存栈），溢出覆盖 saved `$ra`；间接调用常写 `jalr $t9`。分支延迟槽让 `jr $ra` 后一条指令先执行，扫 gadget 要算进去；syscall 号带 4000 基址（`execve=4011`、`read=4003`、`write=4004`、`open=4005`），N64 以 5000 为基址；大端 `qemu-mips`，小端 `qemu-mipsel`。

RISC-V：参数 `a0–a7`（`a0` 兼返回值），返回地址 `ra`，帧指针 `s0/fp`；`ecall` 的号在 `a7`（`execve=221`、`openat=56`、`read=63`、`write=64`）。没有延迟槽，ROP 更干净；但 RV64GC 的 16 位压缩指令（RVC）让 gadget 落在 2 字节边界，`ROPgadget` 可能漏 `c.ret`（`jalr x0, 0(ra)`），必要时用 Capstone 自扫。

### 四种架构的栈帧对照

| 维度 | x86-64 | AArch64 | MIPS O32 | RISC-V RV64 |
| --- | --- | --- | --- | --- |
| 返回地址位置 | `call` 压栈 | `x30`（序言存栈） | `$ra`（序言存栈） | `ra`（序言存栈） |
| 参数寄存器 | rdi, rsi, rdx, rcx, r8, r9 | x0–x7 | $a0–$a3 | a0–a7 |
| 帧指针 | rbp | x29 | $fp/$s8 | s0/fp |
| 栈对齐 | 16 | 16 | 8 | 16 |
| 返回指令 | `ret` | `ret`（`br x30`） | `jr $ra` | `ret`（`jalr x0, ra`） |
| syscall | `syscall` | `svc #0` | `syscall` | `ecall` |
| 号寄存器 | rax | x8 | $v0 | a7 |
| 延迟槽 | 无 | 无 | 1 条 | 无 |
| 覆盖粒度 | 8 字节 | 8 字节 | 4 字节（O32） | 8 字节 |

### qemu-user 与自定义 ld

qemu-user 把目标 ELF 的 loader 路径映射到 `-L` 前缀下，再翻译 syscall：

```bash
qemu-aarch64 -L ./rootfs ./chall
qemu-aarch64 -L ./rootfs -g 1234 ./chall        # 等 gdb 连 1234
QEMU_STRACE=1 qemu-aarch64 -L ./rootfs ./chall  # 打印 syscall
```

`-L` 不是 `LD_LIBRARY_PATH`，它替换的是 `PT_INTERP` 的前缀。先 `readelf -l ./chall | grep interpreter` 看真实路径，再把 `rootfs/lib/ld-linux-aarch64.so.1` 放对位置。静态二进制没有 INTERP，直接 `qemu-aarch64 ./chall`。

不想搭 rootfs 时，可直接用题目自带的 ld：

```bash
qemu-aarch64 ./ld-linux-aarch64.so.1 --library-path ./libs ./chall
patchelf --set-interpreter ./ld-linux-aarch64.so.1 --set-rpath ./libs ./chall
qemu-aarch64 ./chall
```

调试端用 `gdb-multiarch`；qemu 的 gdbstub 单步不可靠，必要时加 `-one-insn-per-tb`：

```bash
gdb-multiarch ./chall -ex "set architecture aarch64" \
  -ex "set sysroot ./rootfs" -ex "target remote :1234"
```

MIPS 把架构换成 `mips`，RISC-V 用 `riscv:rv64`；大小端用 `set endian little|big` 显式指定。qemu-user 默认不给 guest 做 ASLR，本地地址稳定，但会掩盖远程的随机化问题。

### musl 静态链接目标

识别：`file` 报 `statically linked`，`readelf -l` 无 `INTERP`，`strings` 有 `musl` 或 `ld-musl-*.so.1`，体积通常比同功能 glibc 动态程序小。

- 所有 libc 调用最终落到 `svc #0`，syscall gadget 更多，ROP 到 `execve` 是主路线。
- 没有 `__free_hook`/`__malloc_hook`，也没有 glibc 的 tcache、fastbin、safe-linking；musl 1.2 起用 mallocng，元数据带外，House 系列基本不适用。
- 有 `system` 也可能没有 `/bin/sh`（rootfs 精简），别默认 `system("/bin/sh")` 能成。
- 静态下 `environ`、`__stack_chk_guard` 等符号仍可能存在，可作泄露点；strip 后靠字符串与调用图定位。

### Windows PE 保护机制

PE 由 DOS 头、NT 头（`IMAGE_NT_HEADERS`）、节表组成，常见节 `.text`、`.rdata`、`.data`、`.pdata`、`.xdata`。`DllCharacteristics` 里 `DYNAMIC_BASE` 对应 ASLR、`NX_COMPAT` 对应 DEP、`GUARD_CF` 对应 CFG、`HIGH_ENTROPY_VA` 对应高位随机化。

| 机制 | 作用 | 对利用的影响 |
| --- | --- | --- |
| /GS | 栈上放 `__security_cookie` 副本，返回前由 `__security_check_cookie` 校验 | 覆盖返回地址必须连 cookie 一起覆盖；x64 上 cookie 与 `rsp` 异或后存放，不泄露就只能打别处 |
| CFG | 间接调用目标必须落在合法位图内，经 `_guard_check_icall` 检查 | `ret` 不受检查，ROP 仍可行；也可调到合法敏感函数入口（如导入的 `VirtualProtect`） |
| SEH（x86） | `FS:[0]` 指向栈上 `EXCEPTION_REGISTRATION_RECORD` 链；SafeSEH 用表校验 handler | 无 SafeSEH 时可覆盖 handler，配 `pop pop ret` 把执行流引到 SEH 记录后的 shellcode |
| SEH（x64） | 改用 `.pdata`/`.xdata` 表驱动展开，没有栈上链表 | 覆盖栈上 handler 无效，老实走返回地址 + ROP |

Windows x64 调用约定与 SysV 不同：前四参数是 `rcx, rdx, r8, r9`，调用前预留 32 字节 shadow space，`call` 时 16 字节对齐。照搬 Linux 的 `pop rdi` 链会全错。

### Go 二进制特征与利用差异

识别：`go version -m ./chall` 能读 buildinfo；`strings` 有 `go1.x`；`.gopclntab` 保留函数名与行号，`go tool nm ./chall | grep main.main` 常能直接拿符号；体积通常 1–3 MB。纯 Go 默认 `CGO_ENABLED=0`，完全静态、不含 libc；开 cgo 才动态链接。

- Go 1.17 起整数参数走寄存器 ABI：`RAX, RBX, RCX, RDI, RSI, R8–R11`，浮点走 `X0–X14`。二进制里仍有 `pop rdi; ret`，但 Go 函数按自己的 ABI 取值，按 SysV 摆参会传错。
- 每个函数序言有栈检查：`CMPQ SP, g_stackguard0` 失败进 `runtime.morestack`。把链迁到 `.bss` 再调普通函数，极易在栈检查处崩；要么留在原栈，要么只调不检查栈的叶函数/汇编桩。
- 没有 libc 可打，目标通常是 `syscall` 指令（runtime 里大量存在）或 `syscall.Syscall` 包装；程序若调用 `os/exec`、`syscall.Exec`，直接构造参数比 ROP 省事。
- panic 会打印 goroutine 栈回溯，既能定位崩溃，也可能泄露地址。

### Rust 二进制特征与利用差异

识别：`strings` 有 `rustc`、`rust_begin_unwind`、`panicked at`；符号是 `_ZN...17h<hash>E`（legacy）或 `_R...`（v0），前者用 `c++filt`，后者用 `rustfilt`；默认 `panic=unwind` 带 `.eh_frame` 与 `gcc_except_table`，`panic=abort` 则没有。

- `Vec<T>` 在内存里是 `(ptr, cap, len)` 三字段（顺序非语言保证），`String` 是它的封装；越界写常表现为改 `len` 或 `cap`。
- `&dyn Trait` 是胖指针 `(data, vtable)`，vtable 指向静态表，槽位含 drop/size/align/方法指针；能改 vtable 指针就能劫持间接调用，思路接近 C++ vtable。
- release 默认关闭整数溢出检查，长度计算回绕是常见入口；`unsafe`、FFI 边界、`from_raw_parts` 是逻辑漏洞高发区。
- Rust 程序通常仍动态链接 glibc（`x86_64-unknown-linux-gnu`），此时按普通 ELF 打；`musl` target 则静态。调用 Rust 函数仍用 SysV（x86-64 上对外 ABI 与 C 兼容），但泛型单态化后的符号要自己找。

### 多架构调试与偏移换算

偏移换算只有一个式子：`目标地址 = 基址 + 符号偏移`，差异在基址对齐与结构体布局：

- 页大小：x86-64、RISC-V 常见 4 KiB，AArch64 可为 4/16/64 KiB（内核配置决定），MIPS 常见 4 KiB。泄露的 libc 基址必须按实际页大小对齐，写死 `0x1000` 会在 16 KiB 页上错位。
- 结构体偏移：LP64 下指针都是 8 字节，但 `long` 在 MIPS O32 是 4 字节，`_IO_FILE`、`malloc_chunk` 的字段偏移会变；用 `pahole` 或 gdb 的 `ptype /o` 实测，别抄 x86 常量。
- libc 版本：同一版本号在不同架构上符号偏移不同，libc 数据库按 build-id 索引；先 `readelf -n` 取 build-id 再查，或直接用题目附带的 `libc.so.6`。

调试优先看三处：`info registers` 确认 PC/SP/LR，`x/16gx $sp` 看链布局，`vmmap` 确认基址与权限。pwndbg 命令在 `gdb-multiarch` 下同样可用。

## 攻击链与解题流程

### Step 1：识别架构与运行环境

跑 `file`、`readelf -h/-l`、`strings`，落实上表判断。`Machine` 为 `AArch64`/`MIPS`/`RISC-V` 时本机不能直接执行，后续命令统一套 qemu 前缀。记录：是否 PIE、是否静态、符号是否可用。

### Step 2：搭起 qemu 与 gdb

```bash
qemu-aarch64 -L ./rootfs ./chall          # 动态
qemu-aarch64 -L ./rootfs -g 1234 ./chall  # 等 gdb
gdb-multiarch ./chall -ex "set architecture aarch64" \
  -ex "set sysroot ./rootfs" -ex "target remote :1234"
```

先在 gdb 里 `b *main`（PIE 下先 `starti` 拿基址），确认能跑到输入点，再谈溢出。静态 musl 直接 `qemu-aarch64 ./chall`，不需要 `-L`。

### Step 3：定位溢出偏移

```bash
python3 -c "import sys; from pwn import *; sys.stdout.buffer.write(cyclic(0x200))" | qemu-aarch64 ./chall
# gdb：info registers x30（AArch64）/$ra（MIPS）/ra（RISC-V）
python3 -c "from pwn import *; print(cyclic_find(0x6161616161616161))"
```

AArch64 偏移含 saved x29 的 8 字节；MIPS O32 是 4 字节粒度，`cyclic_find` 传 4 字节值；RISC-V 与 AArch64 同为 8 字节。寄存器只被部分覆盖说明差几个字节，回 gdb 看 `$sp` 到缓冲区的实际距离。

### Step 4：按架构构造原语

AArch64 静态栈溢出最常见，链条是 `x0="/bin/sh"` → `x1=x2=0` → `x8=221` → `svc #0`。Linux 允许 `execve` 的 argv 为空，清零即可；优先找同时装载寄存器与 `x30` 的 gadget：

```python
context.arch = 'aarch64'
off = 0x40                      # buf → saved x29
payload = flat(
    b'A' * off,
    0,                          # saved x29
    ldp_x0_x30,                 # ldp x0, x30, [sp], #0x10 ; ret
    binsh,                      # x0
    ldp_x8_x30,                 # ldp x8, x30, [sp], #0x10 ; ret
    221,                        # x8 = execve
    svc_ret,                    # svc #0 ; ret
)
```

没有 `x8` 的 ldp gadget 就调用现成 `execve` 包装，或 `mprotect` 后跳到 shellcode；`x1/x2` 要先清零，别指望天然为 0。

MIPS 的链要处理延迟槽：gadget 结束于 `jr $ra` 时下一条指令先执行，可用片段常是 `lw $ra, 0x1c($sp); jr $ra; nop`；跳到下一 gadget 时别重复放延迟槽指令。shellcode 需 `cacheflush` 刷 i-cache。RISC-V 用 `ecall`，`a0=path`、`a7=221`，找 `ld ra, ...; ret` 时留意 2 字节对齐。静态/无 libc 一律走 syscall；PE 先泄露 GS cookie 与模块基址，再 ROP 到 `VirtualProtect` 等合法入口。

### Step 5：换算偏移与远程对齐

本地 qemu 与远程通常只差 libc/页大小。用题目给的 libc 重算偏移，并对基址做对齐断言：

```python
libc.address = leak - libc.sym['puts']
assert libc.address & 0xfff == 0, hex(libc.address)   # 16K 页改 0x3fff
```

远程跑真机时 ASLR 一定开启；qemu 本地不打乱地址，别把本地常量直接发远程。

### Step 6：验证与复盘

典型题流程固化为五步：`file` 定架构 → qemu 跑通定位输入点 → gdb 读返回地址寄存器定偏移 → 拼 `x0/x8/svc`（或 `$ra`/`ecall`）链 → 换远程地址重放。每步记录崩溃寄存器、泄露值与对齐断言。

## 常见变体与绕过

### AArch64 的 PAC 与 BTI

开 `-mbranch-protection=pac-ret` 的二进制，序言有 `paciasp`、尾声 `autiasp`：`x30` 用 SP 做密钥签名，覆盖返回地址后 `ret` 会在 `autiasp` 处失败。识别看反汇编与 `readelf -n` 的 `AARCH64_FEATURE_1_PAC/BTI`。绕过：改数据指针（GOT、函数指针、`_IO` 结构）而非返回地址；找没有 `autiasp` 的尾声（尾调用 `b`）。

BTI 要求 `br`/`blr` 落点为 `bti`，`ret` 不受约束，所以只开 BTI 时纯 ROP 仍可打。`eret` 是异常返回，PC 与状态取自 `ELR_EL1`/`SPSR_EL1`，用户态执行会陷入，不要当 `ret` 用。

### MIPS 延迟槽与指令缓存

延迟槽让 gadget 末尾多一条指令：`jr $ra` 的延迟槽若是 `move $a0, $s0`，这条赋值在跳转前生效，可当免费参数设置；若扫描器把延迟槽切掉，链就少执行一步。MIPS 的 i-cache 不自动同步，写入后要执行代码前需 `cacheflush`。

### 页面大小与基址对齐

AArch64 可能是 64 KiB 页，Apple Silicon 是 16 KiB；qemu-user 沿用宿主页大小，所以"本地 4K、远程 64K"完全可能，表现是泄露基址低位非零。处理：读 `getconf PAGESIZE`，按对应掩码断言，`mmap` 偏移按页向上取整。

### musl 与无 libc 目标

没有 GOT 可写、没有 hooks 可劫持，堆按 musl 分配器理解（1.2+ 为 mallocng，元数据带外）。落点是栈上返回地址、`__stack_chk_fail` 一类函数指针与程序自己的回调表；strip 且静态时先靠字符串与 syscall 桩定位。

### Windows PE 的利用面

x86 上 GS 只保护返回地址，SEH 记录在栈上，SafeSEH 关闭时可覆盖 handler；x64 无 SEH 链，覆盖栈上 handler 无效。CFG 不检查 `ret`，"泄露基址 + ROP"仍是主路径；DEP 开启时别指望栈上 shellcode，除非能 `VirtualProtect`。

### Go 与 Rust 的落点

Go 的落点是 `syscall` 指令与运行时包装；Rust 动态链 glibc 时与 C 相同。两者符号多、体积大，先搜 `execve`、`syscall`、`system` 的调用点，比盲扫 gadget 快。

## 工具与脚本模板

### 环境与调试命令

```bash
file ./chall; readelf -h ./chall | grep Machine
readelf -l ./chall | grep interpreter
qemu-aarch64 -L ./rootfs ./chall
QEMU_STRACE=1 qemu-aarch64 ./chall
qemu-aarch64 -g 1234 -L ./rootfs ./chall
gdb-multiarch ./chall -ex "set architecture aarch64" \
  -ex "set sysroot ./rootfs" -ex "target remote :1234"
ROPgadget --binary ./chall --only "ldp|ldr|ret" | grep "ldp x0, x30"
ropper --file ./chall --search "ldp x8"
winchecksec ./chall.exe; rabin2 -I ./chall.exe
go version -m ./chall; go tool nm ./chall | grep " main.main"
rustfilt < syms.txt
```

### pwntools 跨架构模板

```python
from pwn import *
context.binary = elf = ELF('./chall')
context.arch = 'aarch64'          # mips / riscv64 按目标改
context.endian = 'little'
io = process(['qemu-aarch64', '-L', './rootfs', './chall'])
# 需要 gdb：process(['qemu-aarch64', '-g', '1234', '-L', './rootfs', './chall'])
io.sendlineafter(b'> ', payload)
io.interactive()
```

`flat()` 按 `context.endian` 打包；MIPS 大端记得先 `context.endian = 'big'`，否则地址字节序全反。

### 偏移换算片段

```python
PAGE = 0x1000                     # 16K 用 0x4000，64K 用 0x10000
libc.address = leak - libc.sym['puts']
assert libc.address & (PAGE - 1) == 0, hex(libc.address)
binsh = next(libc.search(b'/bin/sh'))
```

### 非 ELF 目标的快速检查

```bash
objdump -p ./chall.exe | grep -E "DllCharacteristics|ImageBase|Subsystem"
go version -m ./chall; strings -a ./chall | grep -m3 "go1\."
strings -a ./chall | grep -m5 -E "rustc|panicked at|rust_begin_unwind"
```

## 易错点与验证

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| qemu 报找不到 `ld-linux-aarch64.so.1` | `-L` 前缀与 `PT_INTERP` 不匹配 | `readelf -l` 看真实路径，按前缀摆 loader |
| gdb 连上但寄存器全 0 | 架构/端序没设 | `set architecture`、`set endian` 显式指定 |
| 单步乱跳、断点不生效 | qemu gdbstub 单步不可靠 | 加 `-one-insn-per-tb`，用断点 + continue |
| AArch64 链只走一条就崩 | 用了 `ldr` 型 gadget，`x30` 未重装 | 换 `ldp xN, x30, ...` 型，或与 `ldp x29, x30` 交替 |
| MIPS 链少执行一条 | 延迟槽被漏算 | 把 `jr $ra` 后一条指令并入 gadget |
| RISC-V 找不到 `ret` | 只有 2 字节 `c.ret` | Capstone 自扫，或搜 `jalr x0, 0(ra)` |
| 静态 musl 上找 GOT | 静态无动态重定位 | 改打返回地址、函数指针或 syscall |
| 远程 libc 基址不对齐 | 页大小与本地不同 | 按目标页大小重算并断言 |
| PE x64 覆盖 SEH 无效 | x64 无 `FS:[0]` 链 | 改覆盖返回地址，先泄露 GS cookie |
| Go 程序迁移栈后崩溃 | `morestack` 栈检查 | 留在原栈，或只调不检查栈的叶函数 |
| Rust 调用参数全错 | 按 SysV 摆参，但目标是自定义 ABI | 看反汇编确认寄存器用法 |

## 进阶方向

- 用 buildroot 或交叉工具链（`aarch64-linux-gnu-gcc`）自建带漏洞的样本，练 qemu + gdb 全流程。
- AArch64 内核态：`eret` 与 `ELR_EL1`/`SPSR_EL1` 的恢复，见 `knowledge/kernel-pwn.md` 的返回用户态部分（x86 的 `iretq` 对应 `eret`）。
- Windows：LFH 堆、CFG/XFG、CET 与 `VirtualProtect` 链，配合 x64dbg 练习。
- Go/Rust 逆向：`go tool objdump`、`rustfilt`、`cargo bloat` 看单态化膨胀，理解 ABI 后再谈 ROP。
- Android/ARM64 的 bionic libc 与 PAC/BTI 默认开启，是 AArch64 利用的下一站。

## 参考来源

- [Procedure Call Standard for the Arm 64-bit Architecture (AAPCS64)](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst) — 访问于 2026-11-28
- [QEMU User space emulator](https://www.qemu.org/docs/master/user/main.html) — 访问于 2026-11-28
- [pwndbg documentation](https://pwndbg.re/) — 访问于 2026-11-28
- [pwntools documentation](https://docs.pwntools.com/en/stable/) — 访问于 2026-11-28
- [ctf-wiki 栈溢出基础](https://ctf-wiki.org/pwn/linux/user-mode/stackoverflow/x86/stackoverflow-basic/) — 访问于 2026-11-28
- [musl libc](https://musl.libc.org/) — 访问于 2026-11-28
- [Microsoft: Control Flow Guard for platform security](https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard) — 访问于 2026-11-28
- [Microsoft: /GS (Buffer Security Check)](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check) — 访问于 2026-11-28
- [Microsoft: Structured Exception Handling](https://learn.microsoft.com/en-us/windows/win32/debug/structured-exception-handling) — 访问于 2026-11-28
- [Go internal ABI specification](https://github.com/golang/go/blob/master/src/cmd/compile/abi-internal.md) — 访问于 2026-11-28
- [RISC-V ELF psABI specification](https://github.com/riscv-non-isa/riscv-elf-psabi-doc) — 访问于 2026-11-28
