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

> **适用版本**: Ubuntu 20.04–24.04 / glibc 2.31–2.42 / x86-64 与 aarch64 / pwndbg 2024–2025、gef 2024+
> **最后更新**: 2026-12-14
> **覆盖**: checksec 与 ELF 保护语义、libc 版本识别与复现、gdb 插件工作流、patchelf 与解释器替换、qemu-user 交叉调试、seccomp 分析、one_gadget 与远程调试
> **参考**: pwntools/pwndbg/gef 官方文档、libc.rip、how2heap、seccomp-tools
> **边界**: 本文只讲「工具链与环境搭建」；具体漏洞利用手法见 `knowledge/pwn-heap-glibc.md`、`knowledge/pwn-rop-srop.md`，内核 pwn 见 `knowledge/pwn-kernel-exploitation.md`。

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

- 本地 `ldd` 的 libc 版本与题目附件里的 `libc.so.6` 不一致，exp 本地通远程崩。
- `checksec` 显示 Full RELRO / PIE / Canary，但不知道具体意味着什么限制。
- 题目给的是 aarch64/arm/mips 的 ELF，本机是 x86-64。
- `seccomp-tools dump` 看到大量 `syscall` 被拒，不知道能调哪些。
- 远程打不通但本地正常，怀疑 libc 偏移或环境差异。

### 5 分钟检查清单

```bash
checksec --file=./pwn
readelf -hW ./pwn | grep -E 'Type|Machine'
readelf -lW ./pwn | grep -E 'GNU_RELRO|GNU_STACK|INTERP'
readelf -dW ./pwn | grep -E 'BIND_NOW|RPATH|RUNPATH'
ldd ./pwn
strings -a ./pwn | grep -E 'GNU C Library|GLIBC_2'
```

判读：`Type: DYN` 可能是 PIE 也可能是共享库（看有没有 `INTERP`）；`GNU_STACK` 无 `E` 表示 NX 开；`BIND_NOW` 存在表示 Full RELRO；`GLIBC_2.xx` 的最高版本是题目构建环境的 glibc 下限。

### 现象与推断

| 现象 | 推断 |
| --- | --- |
| `GLIBC_2.31` 但远程是 2.35 | 需按远程 libc 重算偏移 |
| 只有 `putchar`/`read` 无 `puts` | 泄漏点受限，考虑 `write` |
| `seccomp` 只允许 `open/read/write` | 走 ORW，别想 `system` |
| `checksec` 显示 Canary found | 需要泄漏或覆盖 `__stack_chk_fail` |
| aarch64 的 ELF | 用 qemu-user + sysroot |
| `ldd` 报 `not found` | 解释器路径与本地不符，patchelf |

## 核心知识点

### 1. checksec 与 ELF 保护的真实语义

`checksec` 是包装器，把 `readelf` 的若干字段翻译成「开了/没开」。要真正理解限制，得看底层字段：

| checksec 项 | 底层依据 | 实际含义 |
| --- | --- | --- |
| RELRO | `PT_GNU_RELRO` + `DF_BIND_NOW`/`DF_1_NOW` | Partial 只读 `.got.plt` 之前的段；Full 让整个 GOT 只读 |
| Canary | `__stack_chk_fail` 符号/`fs:0x28` | 栈溢出会检查 cookie |
| NX | `PT_GNU_STACK` 的 `E` 标志 | 栈不可执行（注意：堆仍可能可执行，取决于 `mmap` 权限） |
| PIE | `ET_DYN` + `PT_INTERP` | 代码段随机基址；`ET_DYN` 的共享库不算 PIE |
| Fortify | `_chk` 系列符号 | 编译期插入长度检查 |
| RPATH/RUNPATH | `DT_RPATH`/`DT_RUNPATH` | 影响 `dlopen` 搜索路径（可利用） |

常见误判：把「共享库」当 PIE。判断方法是看有没有 `PT_INTERP`（`readelf -l | grep INTERP`）——有才是可执行文件；`ET_DYN` 只是「可重定位」，共享库天然如此。

另一个误判是「NX 开 = 堆不可执行」：`PT_GNU_STACK` 只管栈。堆是否可执行取决于 `malloc` 的 `mmap` 标志（现代 glibc 默认 `PROT_READ|PROT_WRITE`，不可执行），但 `mprotect` 之后仍可能变可执行——CTF 里「堆执行」题通常靠 `mprotect` gadget。

Canary 的位置也要确认：x86-64 默认 `fs:0x28`，但 `-fstack-protector-all` 与 `-fstack-protector-strong` 的保护范围不同（前者所有函数，后者只保护有数组/地址引用的函数）。`checksec` 只报「有/无」，不报「保护了哪些函数」，遇到「溢出但不触发 canary」时先看编译选项。

还有两个容易被忽略的保护位：`DF_1_PIE`（`readelf -d` 里能看到，标明这是可执行 PIE 而不是共享库）与 `GNU_PROPERTY` 里的 `IBT`/`SHSTK`（CET），后者在 glibc 2.35+ 的 Ubuntu 上默认可能开启，影响间接跳转——ROP 链里跳进非 `endbr64` 的函数会直接崩。

### 2. libc 版本识别与精确复现

远程 libc 与本地不同是 pwn 最常见的坑。识别顺序：

1. **看附件**：题目常给 `libc.so.6`，`strings libc.so.6 | grep 'GNU C Library'` 直接出版本。
2. **看泄漏**：拿到 `puts`/`read` 的真实地址后，用 libc.rip 或 libc-database 反查版本（提供符号偏移即可）。
3. **看 `__libc_start_main` 返回地址**：`main` 的返回地址落在 libc 内，`x/1i` 能看到 `__libc_start_call_main+...`，偏移可反查版本。
4. **看 `ldd --version`**：仅本地环境，远程无效。

复现要三件套：`libc.so.6` + `ld-linux-x86-64.so.2` + 匹配的 `libpthread`（glibc < 2.34 才需要）。glibc 2.34 起 `libpthread`/`libdl`/`libutil` 合并进 libc，只拷 `libc.so.6` 也能跑；2.31 及以前缺 `libpthread.so.0` 会报「version `GLIBC_2.xx' not found」。

`patchelf --set-interpreter ./ld-2.31.so --set-rpath ./libs ./pwn` 是最小复现；`pwninit` 会自动做「拷贝 libc、patch 解释器、生成 solve.py 骨架」。验证是否真的用上了目标 libc：`LD_TRACE_LOADED_OBJECTS=1 ./pwn` 或 gdb 里 `p libc_version`。

还有一层「ld 与 libc 必须配套」：`ld-2.31.so` 配 `libc-2.35.so` 会在启动时崩（`undefined symbol`），因为 ld 与 libc 的 `GLIBC_PRIVATE` 符号是版本锁定的。拿不准时直接用对应发行版的镜像（ubuntu:20.04 容器）跑。

libc 反查的实用技巧：`puts` 的偏移在 2.27–2.42 之间跨度很大（从 `0x809c0` 到 `0x80e50`），但「`puts` 与 `system` 的差值」几乎没有变化，所以用两个符号联合查询命中率最高。libc-database 的 `./find` 接受多个 `symbol offset` 对，`./find puts 0x... system 0x...` 一次就能锁定；只有一个泄漏时，先把候选缩到十几个，再用 `ldd` 或 `__libc_start_main` 的返回地址确认。

自己造 libc 集合的办法：从 `https://libc.rip/` 或 `https://mirrors.tuna.tsinghua.edu.cn/ubuntu/pool/main/g/glibc/` 批量下载 `.deb`，`dpkg-deb -x` 解出 `lib/x86_64-linux-gnu/libc-2.*.so`，按版本号命名，再用脚本建指纹库（每个文件的 `puts`/`system`/`str_bin_sh` 偏移）。有了本地库，比赛现场不必依赖网络查询。

### 3. gdb 插件与调试工作流

pwndbg 与 gef 都是 gdb 的 Python 插件，二选一即可（同时装会冲突）。pwndbg 的优势是堆视图与 `context` 面板，gef 的优势是 `gef-remote` 与更细的寄存器/内存命令。

核心命令对照：

| 目的 | pwndbg | gef |
| --- | --- | --- |
| 内存布局 | `vmmap` | `vmmap` |
| 栈回溯 | `bt` + `telescope $rsp 40` | `dereference $rsp 40` |
| 堆块 | `heap`/`bins`/`vis_heap_chunks` | `heap chunks`/`heap bins` |
| 搜索 | `search -t string "/bin/sh"` | `grep`/`pattern search` |
| 断点脚本 | `break *0x...` | 同 |
| 远程 | `target remote` | `gef-remote` |

调试 PIE 的要点：断点必须下在「基址 + 偏移」，`b *main` 在 PIE 下会在加载前失败；用 `starti` 先停在解释器，再 `b *$base+0x1234`。pwntools 的 `gdb.attach(p, gdbscript=...)` 更方便：`gdbscript="b *$rebase(0x1234)"`，`$rebase` 由插件提供。

fork 类题目（`fork` 后子进程处理输入）要 `set follow-fork-mode child` 与 `set detach-on-fork off`，否则断点落在父进程。多线程用 `set scheduler-locking on` 固定线程。

堆题必看的三件事：`bins`（fastbin/tcache/unsorted 链表）、`vis_heap_chunks`（chunk 头与用户区）、`heap`（arena 与 top chunk）。tcache 在 glibc 2.26 引入，`bins` 输出里 `tcachebins` 与 `fastbins` 是分开的，别混。

插件之外的调试基础设施也值得提前搭好：`.gdbinit` 里设 `set disassembly-flavor intel`、`set pagination off`、`set print pretty on`，以及 `define hook-stop` 在每次停下时打印 `context`。pwndbg 默认已带 context；gef 需要 `gef config context.enable True`。符号加载方面，`set sysroot ./sysroot` 能在交叉调试时找到库符号，`sharedlibrary` 缺符号时用它。

远程调试的隐藏成本是「时序」：`remote` 的缓冲与本地 `process` 不同，`recvuntil` 可能一次收到多行；写 exp 时用 `recvuntil(b"prompt")` 而不是 `recvline()`，能避免「本地过、远程错位」。gdb 里 `set remote interrupt-on-connect` 也会影响断点时机。

### 4. patchelf 与动态链接器替换

`patchelf` 改三样东西：`PT_INTERP`（解释器路径）、`DT_RPATH/DT_RUNPATH`（库搜索路径）、`DT_NEEDED`（依赖库名）。常见操作：

```bash
patchelf --set-interpreter "$(pwd)/ld-2.31.so" ./pwn
patchelf --set-rpath "$(pwd)/libs" ./pwn
patchelf --replace-needed libc.so.6 ./libs/libc.so.6 ./pwn
patchelf --print-interpreter ./pwn
```

注意 `--set-rpath` 与 `--set-soname` 的区别：前者影响搜索路径，后者改库自身的 `SONAME`（一般不用动）。RPATH 与 RUNPATH 的优先级不同：`DT_RPATH` 在 `LD_LIBRARY_PATH` 之前，`DT_RUNPATH` 在其之后——CTF 里利用「可控 RPATH」加载恶意库时，这个顺序决定你能不能抢到。

现代 glibc 还有一个坑：2.34+ 的解释器会忽略 `DT_RPATH`（如果同时有 RUNPATH），而 patchelf 默认写 RUNPATH。想让 `LD_LIBRARY_PATH` 生效，用 `--set-rpath` 后确认 `readelf -d` 里是 `RUNPATH`，再配合环境变量。

`pwninit` 是这一整套的自动化：`pwninit --bin ./pwn --libc ./libc.so.6 --ld ./ld.so`，它会拷贝文件、patch 解释器、生成 `solve.py`（含 `elf = ELF(...)`、`libc = ELF(...)`、`io = process(...)` 骨架）。注意 pwninit 会覆盖同名 `solve.py`，先备份。

patchelf 的副作用要心里有数：它直接改 ELF 头与 `PT_INTERP`，破坏原文件签名、可能让 `readelf` 显示异常，也可能让某些加固检测（`ldd` 的 setuid 语义）失效。调试完如果还要给远程提交，务必保留一份原始附件，别在改过的文件上做最终验证。

另一个替代方案是「容器里跑原版环境」：`docker run -it -v $(pwd):/w ubuntu:20.04 bash`，把附件拷进去直接跑，完全不碰 patchelf。缺点是每次要装 pwntools，可以预建镜像（`FROM ubuntu:20.04; RUN apt install python3-pip; RUN pip3 install pwntools`）。环境越接近靶机，越少「本地过远程崩」。

### 5. qemu-user 与交叉架构

非 x86-64 的题目（aarch64、arm、mips、riscv64）靠 qemu-user 跑：

```bash
qemu-aarch64 -L ./sysroot ./pwn
qemu-aarch64 -g 1234 -L ./sysroot ./pwn
```

`-L` 指 sysroot（根文件系统），里面至少有 `lib/ld-linux-aarch64.so.1` 与 `libc.so.6`。没有现成 sysroot 时从 `apt download libc6:arm64` 解包拼一个，或用 `qemu-debootstrap` 建最小 rootfs。

`-g` 让 qemu 在指定端口等 gdb，本地用 `gdb-multiarch -ex 'target remote :1234'` 连接。pwntools 侧要设 `context.arch = 'aarch64'`、`context.bits = 64`、`context.endian = 'little'`，否则 `p64` 生成的字节序/宽度全错。

交叉架构的常见坑：`syscall` 号不同（aarch64 的 `openat` 是 56，x86-64 是 257）；`/bin/sh` 字符串在 libc 里的位置不同；`SROP` 的 `sigreturn` 触发方式不同（aarch64 用 `svc 0` + `x8=139`）。写 shellcode 时先用 `pwn asm` 验证。

qemu-user 的性能与稳定性：它不支持所有 ioctl/`/proc` 语义，遇到「本地 qemu 跑不通但靶机跑得通」时，改用 Docker 的 `multiarch/qemu-user-static` 或换用真实架构容器。

sysroot 的最小集合可以手工拼：`ld-linux-aarch64.so.1`、`libc.so.6`、`libm.so.6`、`libgcc_s.so.1`，放在 `lib/` 与 `lib/aarch64-linux-gnu/` 两处（不同发行版路径不同，qemu 会按 ld 的默认搜索路径找）。缺库时 `qemu-aarch64 -L ./sysroot ./pwn` 会打印「Could not open '/lib/ld-linux-aarch64.so.1'」，照报错补文件即可，不必一次装全。

还有一个跨架构细节：`ptrace` 在 qemu-user 下不可用，`gdb` 连 `-g` 端口看到的是 qemu 的「模拟 CPU」，单步与断点都能用，但 `call` 函数会失败——想调函数得用 `qemu-aarch64 -strace` 或自己写 loader 脚本。性能上 qemu-user 大约慢 5–20 倍，爆破类题要提前估算时间。

### 6. seccomp 与 sandbox 分析

`seccomp-tools dump ./pwn` 把 BPF 程序反汇编成「允许/拒绝哪些 syscall」。输出解读：

- `A = arch` 那行决定是否校验架构（有些题只允许 `AUDIT_ARCH_X86_64`）。
- `if (A != 0x40000003) goto ...` 之类是 syscall 号比较。
- 末尾 `return ALLOW`/`KILL` 决定默认策略。

常见沙箱形态：只允许 `open/read/write/exit`（ORW）、允许 `mmap/mprotect`（可执行 shellcode）、允许 `execve` 但限制参数（`SIGSYS` 在 `execve("/bin/sh")` 时触发）。

绕过思路按沙箱收紧程度排：能 `open` 就 ORW 读 flag；能 `openat` 不能 `open` 就换号；能 `mmap` 就 `mprotect` + shellcode；能 `write` 不能 `open` 就用已经打开的文件描述符（见 `/proc/self/fd`）；只允许 `read/write` 就靠栈上已有的数据。

`seccomp-tools` 的 `dump` 需要程序运行到 `prctl` 之后，配合 `LD_PRELOAD` hook `prctl` 或直接在 gdb 里断 `prctl` 后调用。静态分析时 `objdump -d | grep -A20 prctl` 也能看到 BPF 数组的构造。

沙箱题的第一步不是绕过，而是「列清单」：把所有 `ALLOW` 的 syscall 号抄成表，再对照 Linux syscall 表翻译成名字。x86-64 上 `open=2`、`openat=257`、`read=0`、`write=1`、`mmap=9`、`mprotect=10`、`execve=59`、`exit=60`、`exit_group=231`；aarch64 上 `openat=56`、`execve=221`。判定「能不能拿 shell」= 有没有 `execve`；判定「能不能读 flag」= 有没有 `open`/`openat` + `read` + `write`。

`seccomp-tools` 的 `emu` 子命令还能在本地模拟某条 syscall 是否被允许，写 exp 前先跑一遍，比上线被 `SIGSYS` 杀掉再调快得多。若 BPF 里有 `X` 寄存器参与比较（`A = syscall_arg0`），说明限制的是参数而不是 syscall 本身，这时绕过思路变成「换一个参数合法的调用路径」。

### 7. one_gadget、libc-database 与远程调试

`one_gadget libc.so.6` 输出的每个 gadget 都带约束（`rsp+0x40 == NULL`、`[rsp+0x70] == NULL` 等），满足才能用。CTF 里常用「先 `rsp` 对齐 + 清空寄存器」的 padding 满足约束；约束太苛刻时改走 `system("/bin/sh")` 或 `execve` 链。

`one_gadget --raw -o 0x...` 直接给偏移；`-l 2` 列出全部并标版本差异。glibc 2.35+ 的 one_gadget 经常需要 `[rsp+0x...]` 全 NULL，实践中不如「`system` + 可控参数」稳。

libc-database 的用法：`./find puts 0x7f...` 用「符号 + 低 12 位」反查；`./find printf 0x... 0x...` 用两个偏移缩小范围。libc.rip 是网页版，支持多符号联合查询。命中后要核对「版本 + 符号偏移 + 字符串偏移」三项，只对上一项就开工是常见错误。

远程调试：题目给 `nc host port` 时用 `remote('host', port)`；给 `gdbserver` 时 `target remote host:port`；`socat` 包装的本地服务用 `process(['socat', 'TCP-LISTEN:1234,reuseaddr,fork', 'EXEC:./pwn'])` 模拟 fork 行为。

```python
from pwn import *

context.binary = elf = ELF("./pwn")
libc = ELF("./libc.so.6")
io = process("./pwn")
# io = remote("host", 1337)
```

`context.log_level = "debug"` 打印所有收发；`io.interactive()` 进交互。远程崩了先看「是否泄漏了未对齐的地址」（PIE 基址低 12 位应为 0），再看「libc 版本是否匹配」。

远程排查还该确认三件事：协议换行符（`\r\n` 还是 `\n`）、是否需要 `flush`、以及 `socat` 的 `fork` 是否让每次连接从全新状态开始。前两个问题用 `io.recvuntil(b"\n")` 就能暴露，第三个问题通过「连续两次连接行为是否一致」验证——不一致说明服务端有全局状态或持久化，exp 必须考虑重连。

## 攻击链与解题流程

### Step 1：判保护与架构

**前置条件**：拿到 ELF；本机有 binutils。

**命令**：

```bash
checksec --file=./pwn
readelf -hW ./pwn | grep -E 'Class|Machine|Type'
readelf -lW ./pwn | grep -E 'GNU_STACK|GNU_RELRO|INTERP'
strings -a ./pwn | grep -m1 'GNU C Library'
```

**预期输出**：保护组合、架构、glibc 版本线索。

**失败分支**：

- `checksec` 不存在 → 用 `readelf` 逐项看，或装 `pwntools` 用 `ELF().checksec()`。
- 架构是 aarch64 → 转 Step 5 准备 sysroot。

判完保护要立刻写进 exp 注释：`# PIE=on RELRO=full NX=on Canary=off`。后面每次调 gadget 都要回头看这行，能省掉「用了 GOT 覆写但 RELRO 全开」这类低级的整轮返工。

### Step 2：确定远程 libc

**前置条件**：已有泄漏点或题目给了 libc。

**命令**：

```bash
# 题目给了 libc
strings -a ./libc.so.6 | grep 'GNU C Library'
# 只有泄漏：用 libc.rip / libc-database 反查
./find puts 0x7f1234567890
```

**预期输出**：具体版本号（如 `2.31-0ubuntu9.9`）与符号偏移表。

**失败分支**：

- 泄漏只有低 12 位 → 先用已知偏移猜，再验证。
- 版本反查多个候选 → 用第二个符号（`system`/`__libc_start_main`）缩小。

确定版本后立刻核对「`system` 与 `/bin/sh` 的偏移差」：不同发行版打包的 libc 即使版本号相同，`/bin/sh` 字符串位置也可能不同（尤其 Debian 与 Ubuntu 的 patch 版本），只看版本号不看偏移是远程崩的常见原因。

### Step 3：搭本地复现环境

**前置条件**：拿到 `libc.so.6` 与 `ld.so`；有 patchelf/pwninit。

**命令**：

```bash
pwninit --bin ./pwn --libc ./libc.so.6 --ld ./ld-2.31.so
./pwn   # 确认能起
ldd ./pwn
```

**预期输出**：`ldd` 指向本地 libc；程序正常运行。

**失败分支**：

- `GLIBC_2.xx not found` → 解释器与 libc 不配套，换同版本 `ld.so`。
- 段错误在 `_dl_start` → `--set-interpreter` 路径写错或权限不足。

验证环境「真的用上了目标 libc」不要只看 `ldd`：`ldd` 对 setuid 程序不生效，且可能显示缓存。用 `LD_DEBUG=libs ./pwn 2>&1 | grep libc` 看实际加载路径，或在 gdb 里 `info sharedlibrary`。

### Step 4：本地调试并写 exp

**前置条件**：环境可跑；有 gdb + 插件。

**命令**：

```bash
gdb -q ./pwn -ex 'set follow-fork-mode child' -ex 'b *main' -ex run
python3 solve.py
```

**预期输出**：本地拿到 shell 或 flag；断点命中关键函数。

**失败分支**：

- 断点不命中 → PIE 下用 `b *$rebase(0x...)`。
- 堆布局与预期不同 → 先 `bins` 看 tcache，再调 `malloc` 次数。

写 exp 时把「偏移计算」与「交互」分开：先在一处算好 `base`、`system`、`binsh` 并 `log.info` 打印，再写 `send` 流程。远程崩溃时只看日志就能判断是泄漏算错还是交互错位，不用反复重放。

### Step 5：远程对齐与收尾

**前置条件**：本地 exp 成功。

**命令**：

```bash
python3 solve.py REMOTE
# 或改脚本里的 remote(host, port)
```

**预期输出**：远程同样拿到 shell。

**失败分支**：

- 本地通远程崩 → 先比 libc 版本，再比「输入长度/时序」。
- 远程连上就断 → 可能被 `socat` 的 `fork` 影响，检查 `process`/`remote` 切换与 `recvuntil`。

上线前跑一遍「冷启动」：清掉本地 `libc.so.6` 的符号缓存、重开终端，用与比赛相同的命令跑 exp。环境残留（`LD_PRELOAD`、旧 `libc`、`ulimit`）会制造「只有你机器上能跑」的假象。

## 常见变体与绕过

- **远程 libc 未知**：用 `puts`/`read` 泄漏 + libc.rip 反查。
- **glibc 2.34+**：无 `libpthread`，偏移表要换。
- **Full RELRO**：GOT 不可写，改打 `__free_hook`/`__malloc_hook`（2.34 前）或 FSOP。
- **PIE + ASLR**：先泄漏基址，再算 gadget 偏移。
- **静态链接**：无 libc 可泄漏，用 `syscall` gadget + ROP。
- **aarch64**：qemu-user + `-g` + `gdb-multiarch`。
- **musl**：偏移表不同，`one_gadget` 不适用。
- **seccomp ORW**：只能 `open/read/write`。
- **`fork` 服务**：每次连接是新进程，堆状态不跨连接。
- **`socat` 包装**：注意 `EXEC:` 与 `TCP-LISTEN,fork` 的组合。

## 工具与脚本模板

- **pwntools**：exp 框架。
- **pwndbg / gef**：gdb 插件。
- **checksec**：保护速查。
- **patchelf**：解释器与依赖替换。
- **pwninit**：环境一键搭建。
- **libc-database / libc.rip**：版本反查。
- **one_gadget**：单 gadget 利用。
- **seccomp-tools**：沙箱分析。
- **qemu-user**：交叉架构运行。
- **gdb-multiarch**：远程调试。
- **ROPgadget / ropper**：gadget 搜索。
- **how2heap**：堆利用样例。
- **`ldd` / `readelf` / `objdump`**：ELF 分析。
- **自写 Python**：见下，libc 版本指纹比对。

```python
#!/usr/bin/env python3
"""只读：按 strings 中的 GLIBC_ 版本与常见符号偏移粗判 libc 版本。"""
import re
import sys

data = open(sys.argv[1], "rb").read()
vers = sorted({m.decode() for m in re.findall(rb"GLIBC_2\.\d+(?:\.\d+)?", data)})
print("versions:", vers[-5:] if vers else "none")

for sym in (b"puts", b"system", b"__libc_start_main", b"execve"):
    off = data.find(sym + b"\x00")
    print(f"{sym.decode():20} file-offset={off:#x}")
```

## 易错点与验证

| 易错点 | 现象 | 修正 |
| --- | --- | --- |
| 用本地 libc 算远程偏移 | 本地通远程崩 | 先确认远程版本 |
| 只拷 libc 不拷 ld | 启动即崩 | 两者配套 |
| `ET_DYN` 当 PIE | 断点/基址算错 | 看 `PT_INTERP` |
| 解释器路径相对 | gdb 下找不到 | 用绝对路径 |
| `--set-rpath` 与 RUNPATH 混 | 库加载顺序错 | `readelf -d` 确认 |
| qemu 忘 `-L` | 找不到 ld.so | 加 sysroot |
| `context.arch` 没设 | `p64` 宽度错 | 按架构设 |
| one_gadget 约束不满足 | 崩溃在 gadget 内 | 补 padding/清寄存器 |
| `fork` 题断点落父进程 | 调试不到 | `follow-fork-mode child` |
| seccomp 只 dump 不模拟 | 上线才发现 SIGSYS | 本地断 `prctl` 验证 |

## 进阶方向

- 用 Docker 按发行版精确复现（`ubuntu:20.04` + 原版 libc）。
- 用 `rr` 录制回放调试非确定性漏洞。
- `qemu-user` 与 `gdb-multiarch` 的符号自动加载。
- 静态链接与 musl 的利用差异。
- 自建 libc 数据库做批量指纹匹配。

## 参考来源

- [pwntools 文档](https://docs.pwntools.com/en/stable/) — 访问于 2026-12-14
- [pwndbg](https://github.com/pwndbg/pwndbg) — 访问于 2026-12-14
- [gef](https://github.com/bata24/gef) — 访问于 2026-12-14
- [libc.rip](https://libc.rip/) — 访问于 2026-12-14
- [libc-database](https://github.com/niklasb/libc-database) — 访问于 2026-12-14
- [patchelf](https://github.com/NixOS/patchelf) — 访问于 2026-12-14
- [seccomp-tools](https://github.com/david942j/seccomp-tools) — 访问于 2026-12-14
- [one_gadget](https://github.com/david942j/one_gadget) — 访问于 2026-12-14
