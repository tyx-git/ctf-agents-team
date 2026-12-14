---
title: "CTF Pwn - MIPS cache 一致性与延迟槽"
categories: ["pwn"]
topics:
  - "I-cache/D-cache 非一致性与 cacheflush 契约"
  - "分支延迟槽对 shellcode 与 ROP 链的影响"
  - "O32/N32/N64 ABI、syscall 号基址与端序"
  - "qemu-user 与真实硬件的 cache 行为差"
  - "synci 在 SMP 上的局限与替代路径"
signals:
  - "运行脚本是 qemu-mips/mipsel/mips64 并附带 rootfs"
  - "readelf flags 出现 o32/n32，或字节序与目标机不符"
  - "写入后跳转 SIGILL，qemu-user 下却一切正常"
  - "分支指令后紧跟一条有用指令，ROP 链在第 2 条跑飞"
  - "syscall 返回 $a3 非零而 $v0 看似合理"
  - "需要手写 cache 指令或调用 _flush_cache"
  - "gadget 形态与老文档不符，疑似 compact branch"
  - "payload 在实物偶发失败、在评测容器里稳定"
load_when: "目标为 MIPS/MIPSEL 且出现写入后可执行内存不生效、分支后总有一条指令被跳过、或 qemu 与实物行为不一致时加载本文"
---

# CTF Pwn - MIPS cache 一致性与延迟槽

> **适用版本**：Linux/MIPS 主线内核 4.19–6.12 的 o32/n32/n64 ABI；GCC 9–15 与 LLVM/Clang 18–21 的 MIPS 后端；QEMU user-mode 4.2–10.x；MIPS32/64 Release 1–6 硬件与对应 qemu 镜像
> **最后更新**：2026-12-14
> **覆盖**：把「写进去的代码」变成「取指可见的代码」，以及延迟槽、ABI、端序对 exploit 布局的连带影响
> **参考**：man-pages cacheflush(2)、compiler-rt clear_cache.c、GCC MIPS Options
> **边界**：执行权限与缓存可见性归本文；gadget 搜索与栈迁移见 `pwn-mips-rop.md`，ARM64 的 DC CVAU/IC IVAU 与 PAC/BTI 见 `pwn-arm64-pac-mte.md`，RISC-V 的 fence.i 见 `pwn-riscv-exploit.md`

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

- 运行脚本是 `qemu-mips -L ./rootfs ./chall` 而不是直接跑二进制 → 目标是 O32 大端；`qemu-mipsel` 才是小端，先按 `readelf -h` 的 `Data:` 与 flags 定罪，不要按脚本名猜端序。
- `readelf -h` 的 `Flags: 0x70001007, noreorder, pic, cpic, o32, mips3` → O32 ABI + `$gp` 相对寻址 + 汇编器默认不自动补延迟槽；若 ELF 是 ELF64 且 flags 含 `n32`（`EF_MIPS_ABI2`），则是 N32：64 位寄存器配 32 位指针，syscall 号基址也从 4000 换成 6000。
- 注入点能写、跳过去第一次取指就 `SIGILL` 或 `SIGSEGV` → 先怀疑 I-cache 里还是旧指令（D-cache 未写回、I-cache 未失效），而不是 gadget 找错。
- 反汇编里 `beq`/`bne`/`jal`/`jr` 后面紧跟一条很有用的指令（常见 `addiu $sp,$sp,-N`、`move $a0,$s0`）→ 这条在**延迟槽**里，会先于跳转目标执行；把它当独立 gadget 会算错两条指令的语义。
- `syscall` 返回后 `$v0` 是个像指针的大数而 `$a3` 非零 → MIPS 错误约定是看 `$a3 != 0`，真正的错误码在 `$v0` 的负值里；按 x86 的 `rax < 0` 判断会误判成功。
- 二进制里有对 `_flush_cache` 或 `cacheflush` 的调用，或编译选项带 `-mflush-func` → 自带刷新契约，二次写入后应复用它或按同签名调用，别假设「写完就能跑」。
- shellcode 或 plt 里出现 `mmap2` 且偏移参数按 4096 缩放 → O32 的 `mmap2` 用页号而不是字节；N32/N64 用 `mmap`，混用会拿到错地址。
- gadget 池只有 `jr $t9`/`jalr $t9` 且讨厌空字节填充 → 检查是否 `-mcompact-branches=always`（仅 R6+）或手写 `noreorder`；R6 精简分支没有延迟槽，老 payload 的偏移会整体错位。
- 同一份 shellcode 在 qemu-user 稳定、在板子或评测容器上偶发 → qemu-user 不模拟 cache，`cacheflush` 是空操作；这类差异优先按 cache 可见性排查，而不是按栈布局排查。
- `context.arch='mips'` 但 `p32` 打包出来的地址跑飞 → pwntools 的 `mips` 默认大端；小端目标必须显式 `context.endian='little'`，`mipsel` 没有单独的 arch 名。

## 核心知识点

### 1. I-cache 与 D-cache 不共享一致性

MIPS 采用独立的 I-cache/D-cache，取指路径不查 D-cache。把指令写到内存后，D-cache 里的新内容要先写回内存，I-cache 中对应的旧行要失效，硬件默认不做这件事（少数带硬件一致的实现除外），必须由软件显式 flush。

用户态入口是 `cacheflush(2)`：o32 号为 147（`arch/mips/kernel/syscalls/syscall_o32.tbl` 里 `147 o32 cacheflush sys_cacheflush`），n32/n64 用 `__NR_Linux` 基址 6000/5000 加同一偏移。glibc 只在 ARC/CSKY/MIPS/NIOS2 上提供 `int cacheflush(void *addr, int nbytes, int cache)` 包装，第三个参数取 `ICACHE`/`DCACHE`/`BCACHE`。

man 页记录了两条容易踩的细节：早期内核（2.6.11 之前）忽略 `addr`/`nbytes` 而整片刷新；当前实现按 BCACHE 语义处理且不校验 `cache` 取值。因此可移植写法是 `__builtin___clear_cache(begin, end)`，由编译器决定降级成 `synci` 循环还是 `_flush_cache` 调用。

实操要点：flush 范围要覆盖 `[dst, dst+len)`，且**在写之后、跳转之前**完成，中间不要插入别的取指动作。

### 2. 分支延迟槽：跳转生效前还会执行一条指令

pre-R6 的每个分支/跳转（`beq`/`bne`/`bal`/`j`/`jal`/`jr`/`jalr`）都带延迟槽：紧跟其后的那条指令总会被执行，然后转移才生效。R6 引入 compact branch（`beqzc`/`bnezc`/`jic`/`jialc`）取消了延迟槽，GCC 用 `-mcompact-branches=never|optimal|always` 控制，默认 `optimal` 只在 R6 目标上启用。

对 exploit 有三个直接后果：

1. ROP 链里每条 `jr $ra`/`jr $t9` 后面必须留一拍（通常是 `nop`，但也可以把 `addiu $sp` 这类有副作用的指令塞进槽里），否则会吃掉下一条 gadget。
2. shellcode 手写返回时，`jr $ra` 的延迟槽是「返回前最后一件事」的位置，适合恢复 `$sp`、清 `$t9`、写返回码。
3. 字节过滤场景下，延迟槽是唯一能放「必须无空字节」指令的位置，gadget 搜索时要显式建模「分支 + 槽」两拍。

### 3. O32/N32/N64：三套 ABI，三套 syscall 号

- O32：32 位指针，参数走 `$a0-$a3` 再上栈，`__NR_Linux` 基址 4000，用 `mmap2`（偏移以 4096 字节为单位）。
- N32：64 位寄存器 + 32 位指针，基址 6000，ELF 是 ELF64 但 `EF_MIPS_ABI2` 置位，栈帧与 O32 接近。
- N64：64 位指针，基址 5000，前 6 个参数依次走 `$a0-$a3`、`$a4-$a5`，更多参数上栈。

识别靠三件套：`readelf -h` 的 class + flags、`file` 输出、以及函数入口对 `$sp` 的减法量。写 shellcode 时三者的 syscall 号必须分别查表（o32 用 `syscall_o32.tbl`，另外两份是 `syscall_n64.tbl`/`syscall_n32.tbl`，交叉工具里的 `<asm/unistd.h>` 也够用）；**号拼错是「能跑但什么都没发生」最常见的原因**，别按 x86 习惯加偏移。

### 4. synci 与 SMP：一条指令刷不干净整机

MIPS32 R2 起有 `synci`（按地址行刷新 I-cache），R6 的 compiler-rt 路径是：`rdhwr $1` 取 synci step → 逐行 `synci 0(p)` → `sync` → `addiupc` 取回跳地址 → `jr.hb`（其延迟槽放 `move $at,$0`）。

但 GCC 文档明确提醒：SMP 上 `synci` 不会失效**其它核**的 I-cache，多核自修改代码可能 UB；单核、单线程或内核 `flush_icache_range` 走 IPI 才是稳的。`-msynci` 默认关闭（默认 `-mno-synci`），开启后 `__builtin___clear_cache` 直接生成 synci；pre-R6 没有 `jr.hb`，所以 compiler-rt 在 `__mips_isa_rev < 6` 时退化成 `_flush_cache(start, len, BCACHE)` 调用，裸机必须自备该符号。

### 5. qemu-user 把「漏 flush」的 bug 完美隐藏

qemu-user 用 TCG 把客户指令翻成宿主指令，取指直接从宿主内存读，因此写进去的代码立刻可见：`cacheflush` 被忽略，`synci` 无效但也不报错。这既是联调便利，也是最大的假阳性来源。

联调姿势要分层：qemu-user 只负责跑通逻辑、对齐偏移、验证 syscall 参数；cache 与延迟槽的正确性必须在实物或仿真 cache 的模拟器（如 gem5）上验证。`-strace`（或 `QEMU_STRACE=1`）用来核对 syscall 参数；`-d in_asm,cpu` 用来看翻译块；`-L ./rootfs` 指定解释器/库前缀，缺库时报「No such file or directory」其实是 ld.so.1 找不到。

### 6. 端序：指令编码与数据布局是两套字节序

MIPS 支持 `-EB`/`-EL`，qemu 对应 `qemu-mips*`（大端）与 `qemu-mipsel*`（小端）。常见事故是用大端 `p32` 打包地址丢进小端目标，地址高位错位后看起来像「随机崩溃」。

`context.arch='mips'` 默认大端；小端目标要 `context.endian='little'`。手写机器码时，`ori $v0,$zero,11`（execve 号）编码为 `0x3402000b`，大端落地 `34 02 00 0b`，小端落地 `0b 00 02 34`。跨端序复用汇编字符串时，用目标端序的 context 重新 asm 一次，而不是对结果整体 `byteswap`（会把立即数与指令字一起搅乱）。

### 时效性：当前版本窗口与失效分层

- `cacheflush(2)`：从 MIPS 时代继承，man-pages 6.20（2026-02）仍在维护；当前状态「可用但不可移植」，新代码由 `__builtin___clear_cache`（GCC/Clang 均支持）取代。
- `synci`（MIPS32 R2 起）：可用；R6 上由 compiler-rt 的 `rdhwr`+`jr.hb` 序列配合；SMP 上不可靠，功能上被内核 `flush_icache_range`（IPI）取代。
- `-msynci`（GCC 4.6 起）：默认关闭，当前仍可用但只建议单核/裸机；多核场景被 `-mflush-func` 或内核 IPI 刷新取代。
- `-mcompact-branches`（R6 起，GCC 6+）：`optimal` 为默认，2025–2026 的 R6 目标（部分路由与嵌入式 SoC）常见；老 payload 的延迟槽假设在此失效，用 `-mcompact-branches=never` 生成对照二进制复现旧布局。
- qemu-user 的 cache 模拟缺失：4.2–10.x 一直是这个行为，未修复；它不构成「失效」，但必须把验证分层为「qemu 逻辑层 / 实物 cache 层」。
- MIPS 作为新题来源的窗口：MIPS Technologies 在 2021 年宣布把重心转向 RISC-V，2025–2026 的 CTF 新题以存量固件、qemu 镜像为主，新架构题更多落在 RISC-V/ARM64；对应知识见 `pwn-riscv-exploit.md`。

## 攻击链与解题流程

### Step 1：指纹化目标（架构/ABI/端序/运行环境）

**目的**：一次钉死「谁在跑、跑在什么上」，避免后续所有偏移都建立在猜测上。

**命令**：

```bash
file ./chall; readelf -h ./chall | egrep 'Class|Data|Flags|Machine'
python3 -c "from pwn import *; e=ELF('./chall'); print(e.arch, e.bits, e.endian)"
qemu-mipsel -L ./rootfs ./chall 2>&1 | head -5
```

**失败分支**：`file` 说 ELF64 但 flags 带 `n32` → ABI 是 N32，换 `qemu-mipsn32(el)`；动态链接跑不起来先补 rootfs 里的 `ld.so.1` 与 libc（`-L` 指向的目录要能解析 `/lib/ld.so.1`）；`ELF()` 抛异常说明文件被 strip 或加了非标准段，改用 `readelf -a` 手工确认。

### Step 2：确认注入点与可执行落点

**目的**：区分「能写」与「能被执行」，并拿到落点在目标上的真实地址。

**命令**：

```python
from pwn import *
context.binary = e = ELF('./chall')
context.arch, context.endian = e.arch, e.endian
io = process(['qemu-mipsel', '-L', './rootfs', './chall'])
payload = flat({0x40: p32(e.sym['main'])}, length=0x100)
io.sendlineafter(b'>', payload)
io.interactive()
```

**失败分支**：跳过去 SIGSEGV 且 `$sp` 正常 → 落点不可执行（NX），转 ROP 或先 `mmap2` 造页；`p32` 抛 `AttributeError: arch` → context 没设全；qemu 与实物地址不同（ASLR/加载基址）→ 先关 ASLR，或在 Step 1 记录 `info proc mappings` 的基址差。

### Step 3：写入第二级代码并建立 flush 契约

**目的**：让新写入的指令在取指路径上可见，而不是「在 D-cache 里看起来写成功了」。

**命令**：

```c
/* 最小原语：先写、再 flush、最后跳；在目标 ABI 下编译 */
extern void __clear_cache(void *begin, void *end);   /* GCC/Clang 内建亦可 */
memcpy(dst, stage2, len);                            /* dst 已可写 */
__builtin___clear_cache((char *)dst, (char *)dst + len);
((void (*)(void))dst)();
```

**失败分支**：第一次取指 `SIGILL` → 检查 flush 范围是否从 `dst` 开始、是否覆盖 `len`、是否在跳转前完成；`cacheflush` 返回 -1 且 `errno=EFAULT` → 地址不在用户态映射；裸机环境链接期缺 `_flush_cache` → 自写 `cache` 指令循环，或改 `-mflush-func` 指定自己的刷新函数。

### Step 4：按延迟槽重排 shellcode 与 ROP 链

**目的**：让每条分支后的那一拍成为链的一部分，而不是吃掉下一条 gadget。

**命令**：

```python
# 每条 jr 后必须留一拍：用 nop 占位，或把有副作用的指令塞进延迟槽
rop  = p32(gadget_jr_t9) + p32(gadget_nop)
rop += p32(gadget_move_a0_s0) + p32(gadget_nop)
# R6 目标先确认没有 compact branch，否则偏移整体错位
```

**失败分支**：链在第 2 条 gadget 处跑飞 → 第 1 条 `jr` 的延迟槽吞掉了它；R6 上地址对不上 → `-mcompact-branches=never` 重编对照；`jalr $t9` 的延迟槽里改了 `$ra` → 返回地址被覆盖，检查槽内指令是否触碰 `$ra`/`$sp`。

### Step 5：双向验证（qemu 逻辑层 / 实物或容器 cache 层）

**目的**：把「qemu 能跑」升级成「目标上能跑」，并留下可复现的验证记录。

**命令**：

```bash
qemu-mipsel -strace -L ./rootfs ./chall < payload.bin   # 核对 syscall 参数与返回
# 实物侧：同一 payload，观察是否在第一次取指处 SIGILL
python3 check_mips.py ./payload.bin --raw               # 本文脚本，扫描 flush 痕迹
```

**失败分支**：qemu 通过、实物 SIGILL → 补 flush 或换 `__builtin___clear_cache`；实物通过、评测容器失败 → 容器多半是 qemu-user 且 rootfs 缺库，核对 `-L`；两边都失败但偏移自洽 → 回 Step 4 查延迟槽与 syscall 号。

## 常见变体与绕过

1. **纯栈上 shellcode + 显式 cacheflush**：最常见形态；失败于栈 NX 或 flush 范围算错。
2. **`mmap2` 造页再写再跳**：O32 的参数以 4096 为单位，必须带 `PROT_EXEC`；失败于 seccomp 拦 `mmap2` 或地址非页对齐。
3. **复用二进制自带的 `-mflush-func`**：签名是 `(addr, size, 3)`，第三参数为 cache 类型；失败于函数被 strip 或只在启动时调一次。
4. **ROP 到 `__clear_cache` 再返回**：要同时控制 `$a0`/`$a1`，gadget 不足时改用「先写一小段 trampoline 再跳」。
5. **R6 compact branch 目标**：没有延迟槽，老链整体错位；绕过是按 R6 重搜 gadget，或强制 `-mcompact-branches=never` 造对照二进制。
6. **大端/小端双份 payload**：同一份汇编在两个 `context.endian` 下各 asm 一次；失败于把整体 `byteswap` 当端序转换用。
7. **N32 混合 ABI**：指针 32 位、寄存器 64 位，`p64` 打地址会在高 32 位留垃圾；绕过是指针统一 `p32`、纯数值才 `p64`。
8. **qemu-user 里「免 flush」的假成功**：删掉 flush 仍能跑，只说明 qemu 不模拟 cache；绕过是把 flush 写成幂等操作并在实物侧再验一次。
9. **整数溢出触发超大 `nbytes` 的 cacheflush**：`nbytes` 是 `int`，负数会被当巨大范围；失败于内核整片刷新导致超时或越界，验证时用 `strace` 看入参。

## 工具与脚本模板

- `file` + `readelf -h` + `readelf -A`：ABI、端序、MIPS 属性段。
- `qemu-mips`/`qemu-mipsel`/`qemu-mips64(el)`/`qemu-mipsn32(el)`：按 ABI+端序选解释器。
- `qemu-*-strace`（或 `QEMU_STRACE=1`）：syscall 轨迹，确认 `cacheflush`/`mmap2` 入参。
- `qemu-* -g 1234` + `gdb-multiarch -ex 'target remote :1234'`：断在第一次取指，看 `$pc/$ra/$sp`。
- `mipsel-linux-gnu-gcc -EL -mabi=32`：交叉编译最小验证程序。
- `mipsel-linux-gnu-objdump -d -M no-aliases`：看 `noreorder` 与分支后那一拍。
- `pwntools shellcraft.mips.linux.sh()` / `.syscall()` / `.stager(sock, size)`：生成基线 shellcode 与 stager。
- `pwnlib.asm.asm(..., vma=0x400000)`：指定加载地址，避免 `$gp` 相对寻址算错。
- `-mcompact-branches=never` / `-msynci` / `-mflush-func=fn`：三种编译期开关，用来造对照二进制。
- `capstone`（Python）：批量反汇编 gadget 池，标注每条分支的延迟槽归属。
- `perf`/`ltrace` on 实物：确认 `cacheflush` 真的被调用过，而不是被优化掉。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""MIPS 载荷自检：只读 ELF/裸载荷，判断 ABI、端序与 flush 痕迹。

用法：
    python3 check_mips.py ./chall              # 只看 ELF 头
    python3 check_mips.py ./payload.bin --raw  # 裸载荷按两种端序各扫一遍
"""
import struct
import sys

EF_MIPS_ABI_O32 = 0x00001000
EF_MIPS_ABI2 = 0x00000020

QEMU = {
    ("o32", True): "qemu-mipsel", ("o32", False): "qemu-mips",
    ("n32", True): "qemu-mipsn32el", ("n32", False): "qemu-mipsn32",
    ("n64", True): "qemu-mips64el", ("n64", False): "qemu-mips64",
}


def elf_info(path):
    with open(path, "rb") as f:
        head = f.read(64)
    if head[:4] != b"\x7fELF":
        return None
    cls, data = head[4], head[5]          # 1=32 位, 2=64 位；1=小端, 2=大端
    endian = "<" if data == 1 else ">"
    machine = struct.unpack_from(endian + "H", head, 18)[0]
    flags = struct.unpack_from(endian + "I", head, 36 if cls == 1 else 48)[0]
    if flags & EF_MIPS_ABI2:
        abi = "n32"
    elif cls == 1 or flags & EF_MIPS_ABI_O32:
        abi = "o32"
    else:
        abi = "n64"
    return {"abi": abi, "little": data == 1, "machine": machine, "flags": flags}


def scan_words(blob, little):
    """按 4 字节扫描指令字，识别 syscall / synci / cache / jr.hb 的编码特征。"""
    order = "little" if little else "big"
    for off in range(0, len(blob) - 3, 4):
        w = int.from_bytes(blob[off:off + 4], order)
        if (w & 0xFC000000) == 0x30000000:
            yield off, "syscall"
        elif (w & 0xFC00003F) == 0x7000001F:
            yield off, "synci"
        elif (w & 0xFC000000) == 0xBC000000:
            yield off, "cache"
        elif (w & 0xFC00003F) == 0x00000008 and ((w >> 11) & 0x1F) == 0x10:
            yield off, "jr.hb"


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    path = sys.argv[1]
    blob = open(path, "rb").read()
    info = None if "--raw" in sys.argv else elf_info(path)
    if info:
        print(f"[+] ABI={info['abi']} 端序={'小端' if info['little'] else '大端'} "
              f"flags=0x{info['flags']:08x} machine={info['machine']}")
        print(f"[+] 建议解释器：{QEMU[(info['abi'], info['little'])]} -L ./rootfs ./{path}")
        little = info["little"]
    else:
        big, small = len(list(scan_words(blob, False))), len(list(scan_words(blob, True)))
        little = small > big
        print(f"[+] 裸载荷：大端命中 {big} 处，小端命中 {small} 处，"
              f"按{'小端' if little else '大端'}继续")
    hits = list(scan_words(blob, little))
    if not hits:
        print("[!] 未见 syscall/synci/cache：若载荷会自修改代码，确认调用方已做 flush")
    for off, name in hits[:16]:
        print(f"    0x{off:04x}  {name}")
    print("[!] qemu-user 不模拟 cache：qemu 下通过不代表目标上取指可见")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

脚本只做只读检查：ELF 头判 ABI/端序给出解释器建议；裸载荷按两种端序扫指令字特征，提示是否缺 flush。它不能替代实物验证，但能在拿到 payload 的第一分钟发现「根本没写 flush」、「端序选反」这两类错误。

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 写完跳过去 SIGILL | D-cache 未写回、I-cache 未失效 | 跳转前插 `__builtin___clear_cache`；qemu 下删掉 flush 仍通过，说明是实物专属问题 |
| gadget 链第 2 条被跳过 | 前一条 `jr` 的延迟槽吞了一条 | `objdump -d` 看每个 `jr` 下一条；用 `nop` 占位重跑 |
| R6 目标上偏移整体错位 | compact branch 没有延迟槽 | `-mcompact-branches=never` 重编对照，逐条比 gadget 地址 |
| syscall 后判断成功但没动作 | o32 错误约定看 `$a3`，不是 `$v0 < 0` | 打印 `$a3/$v0`；对照该 ABI 的 syscall 表确认号 |
| N32 上 `p64` 打指针跑飞 | 指针只有 32 位，高 32 位残留 | 改 `p32`，`readelf -h` 确认 n32 |
| 小端目标里地址看起来反了 | `p32` 用了默认大端 | `context.endian='little'`；`hexdump` 检查落地字节 |
| qemu 通过、评测环境失败 | qemu-user 不模拟 cache/部分 CP0 | 实物跑一次；`-strace` 对比 syscall 参数 |
| 裸机链接缺 `_flush_cache` | 无 libc，内建 clear_cache 需运行时支持 | `nm` 查符号；自实现 `cache 0x19/0x01` 循环或改 `-mflush-func` |

## 进阶方向

- `pwn-mips-rop.md`：gadget 选取、`$gp` 相对寻址与栈迁移，和本文的延迟槽建模是互补关系。
- `pwn-arm64-pac-mte.md`：ARM64 用 `DC CVAU`/`IC IVAU` + `dsb ish`/`isb` 解决同类问题，对照看更清楚「软件 flush 契约」的共性。
- `pwn-riscv-exploit.md`：RISC-V 的 `fence.i` 与 `__NR_riscv_flush_icache`（259，flags=0 表示所有线程）是同一问题的另一种解法。
- 研究方向：R6 compact branch 下 gadget 的自动延迟槽标注；`-mflush-func` 在 JIT 场景里如何与 `mmap2` 配合；uClibc/musl 下 `cacheflush` 的实现差异。

## 参考来源

- [cacheflush(2) — Linux manual page](https://man7.org/linux/man-pages/man2/cacheflush.2.html)（访问于 2026-12-14）
- [Linux arch/mips/kernel/syscalls/syscall_o32.tbl](https://raw.githubusercontent.com/torvalds/linux/master/arch/mips/kernel/syscalls/syscall_o32.tbl)（访问于 2026-12-14）
- [Linux arch/mips/include/uapi/asm/unistd.h](https://raw.githubusercontent.com/torvalds/linux/master/arch/mips/include/uapi/asm/unistd.h)（访问于 2026-12-14）
- [LLVM compiler-rt lib/builtins/clear_cache.c](https://raw.githubusercontent.com/llvm/llvm-project/main/compiler-rt/lib/builtins/clear_cache.c)（访问于 2026-12-14）
- [GCC MIPS Options](https://gcc.gnu.org/onlinedocs/gcc/MIPS-Options.html)（访问于 2026-12-14）
- [QEMU — user mode emulation documentation](https://www.qemu.org/docs/master/user/main.html)（访问于 2026-12-14）
- [pwntools — pwnlib.shellcraft.mips](https://docs.pwntools.com/en/stable/shellcraft/mips.html)（访问于 2026-12-14）
