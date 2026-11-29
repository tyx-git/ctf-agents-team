---
title: CTF Pwn - 字节码虚拟机与 JIT
categories: ["pwn"]
topics:
  - bytecode VM
  - interpreter
  - JIT
  - opcode
  - dispatch
  - RWX
  - custom ISA
signals:
  - vm
  - bytecode
  - opcode
  - interpreter
  - jit
  - dispatch
  - rwx
  - mprotect
  - custom isa
load_when: 题目要求输入“程序/字节码”由内置解释器执行，或程序有 JIT/动态代码生成，需要先反汇编自定义 ISA，再利用解释器缺陷或 JIT 内存做控制流劫持。
---

# CTF Pwn - 字节码虚拟机与 JIT

> **适用版本**: 自研 VM 为主；宿主为 Linux x86-64, glibc 2.31–2.41, gcc 9–13
> **最后更新**: 2026-11-28
> **覆盖**: 自定义 ISA 逆向、dispatch 结构、寄存器/内存模型、JIT 与 RWX、VM 漏洞类型、利用路径、自动化解码
> **参考**: ctf-wiki 虚拟机逆向, angr, Ghidra, revng, pwntools, how2heap

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [VM 题的结构](#vm-题的结构)
  - [ISA 与 dispatch 还原](#isa-与-dispatch-还原)
  - [寄存器与内存模型](#寄存器与内存模型)
  - [JIT 与可执行内存](#jit-与可执行内存)
  - [VM 的典型漏洞](#vm-的典型漏洞)
  - [从 VM 漏洞到宿主控制流](#从-vm-漏洞到宿主控制流)
  - [自动化解码与符号执行](#自动化解码与符号执行)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

VM 题有两个子类：**解释执行**（字节码被 `switch` 分发）和 **JIT**（字节码被翻译成机器码执行）。前者考“读懂自定义 ISA + 找解释器越界”，后者多一层“生成代码的缓冲区是否可写可执行、边界是否检查”。

五分钟内做完：

1. 找“程序里的程序”：菜单里有 `load program`、`run`、`input bytecode`，或题目给一个 `.bin` 字节码文件。
2. 找 dispatch：大 `switch`、函数指针表、`opcode` 数组索引；IDA 里常见 `jmp [rax*8+table]`。
3. 确定 VM 状态：寄存器数组、内存数组、栈、PC；看它们是不是全局/堆上。
4. 看边界检查：opcode、寄存器号、内存地址、跳转目标有没有校验。
5. 看 JIT：`mmap(PROT_EXEC)`、`mprotect`、`VirtualAlloc`；生成代码的缓冲区大小与写入长度。

| 现象 | 推断 | 下一步 |
|---|---|---|
| 大 `switch` + `opcode` 字段 | 解释器 | 提取 opcode 语义 |
| 函数指针表 `handlers[]` | 表驱动 dispatch | 看表是否可写、索引是否校验 |
| `mmap` 带 `PROT_EXEC` | JIT | 找生成代码的写指针与长度 |
| 字节码文件开头有魔数/版本 | 自定义格式 | 解析头部，定位指令流 |
| 寄存器号来自输入 | 可能越界访问 `regs[i]` | 试 `i > N` |
| 内存地址由两条指令相加 | 可能整数溢出 | 构造回绕地址 |
| 程序能执行任意字节码 | 攻击面=整个 ISA | 先写汇编器/反汇编器 |

## 核心知识点

### VM 题的结构

典型实现：

```c
typedef struct {
    uint64_t regs[16];
    uint8_t *mem;
    size_t mem_size;
    uint64_t pc;
    uint64_t stack[256];
    size_t sp;
} VM;

while (running) {
    uint8_t op = code[pc++];
    switch (op) {
        case 0x01: regs[code[pc++]] = imm; break;   // MOV
        case 0x02: regs[dst] = regs[a] + regs[b]; break;
        case 0x03: mem[regs[addr]] = regs[val]; break;
        ...
    }
}
```

攻击面在四个地方：**opcode 分发**（未知 opcode 是否安全退出）、**寄存器索引**（是否 `< 16`）、**内存访问**（地址+长度是否在 `mem_size` 内）、**控制流**（跳转目标是否在代码段内）。JIT 还多一个“生成缓冲区”。

### ISA 与 dispatch 还原

先确定指令格式：定长还是变长、操作数编码（寄存器号位数、立即数宽度）、字节序。做法：

1. 在 Ghidra/IDA 里看 `switch` 的 case 数，每个 case 对应的操作就是一条指令。
2. 用“差分执行”：输入两条只差一个字节的字节码，观察 VM 状态/输出差异，推断字段位置。
3. 写一个最小汇编器，把“想执行的操作”编码成字节码，验证语义。
4. 对函数指针表 dispatch：读表项地址，映射到处理函数，再逆向每个 handler。

常见 opcode 集合：`MOV`/`LOAD`/`STORE`/`ADD`/`SUB`/`XOR`/`JMP`/`JZ`/`CALL`/`RET`/`PRINT`/`HALT`。CTF 里还会加 `SYS`（调用宿主函数）、`ALLOC`、`FREE`，这些是最容易出漏洞的指令。

### 寄存器与内存模型

寄存器通常是 `uint64_t regs[N]`，索引来自字节码。若没有 `index < N` 检查，`regs[256]` 就能读写 VM 结构体后面的字段（函数指针、返回地址）。这是 VM 题最经典的漏洞。

内存模型有两种：

- **平坦内存**：`mem[addr]`，检查 `addr < mem_size`；溢出常来自 `addr + len` 回绕或 `len` 未检查。
- **分段/页表**：地址翻译多一层，漏洞在翻译函数（越界页、权限位）。

栈模型：VM 自己的 `stack[]` 与宿主栈混用时，`CALL/RET` 可能直接操作宿主返回地址。

### JIT 与可执行内存

JIT 流程：读字节码 → 翻译成机器码 → 写入 `rwx` 缓冲区 → 跳转执行。漏洞点：

1. 生成缓冲区大小固定，翻译后代码超长 → 堆/栈溢出；
2. 缓冲区 `rwx`，攻击者能改字节码让 JIT 生成任意指令（等价于任意代码执行）；
3. 跳转目标计算错误，跳到缓冲区外；
4. 常量池/立即数被直接拼进机器码，未转义（类似 SQL 注入的代码注入）。

CTF 里“JIT 题”往往直接给你“写任意字节码 → 生成任意机器码”的能力，此时不需要内存破坏，直接让 JIT 生成 `execve("/bin/sh")` 即可。要先确认：JIT 是否限制 opcode 集合、是否对立即数做过滤。

### VM 的典型漏洞

| 漏洞 | 触发方式 | 利用 |
|---|---|---|
| 寄存器越界 | `regs[idx]` 无检查 | 读写 VM 结构体邻接字段 |
| 内存越界 | `mem[addr]` 检查缺失/回绕 | 读写堆上相邻对象 |
| 栈溢出 | VM 栈无深度限制 | 覆写宿主栈/VM 结构 |
| 未知 opcode | `default` 不退出 | 落到未初始化逻辑，可能执行任意 handler |
| 跳转越界 | `pc = target` 无范围检查 | 执行代码段外的字节（堆/栈） |
| 类型混淆 | 同一槽位既存整数又存指针 | 伪造指针读写 |
| JIT 缓冲溢出 | 翻译长度 > 缓冲 | 覆写相邻可执行页/元数据 |
| 宿主调用未校验 | `SYS` 直接调函数指针 | 传任意参数给 `system`/`open` |

### 从 VM 漏洞到宿主控制流

目标是把“VM 内的任意读写”升级为“宿主进程的任意代码执行”：

- **改 VM 结构体**：若 VM 在堆上，`regs` 越界可改 `mem` 指针/`pc`，让下一条指令从任意地址取指。
- **改函数指针表**：表在 `.data` 且可写时，改 handler 指向 `system`，再触发对应 opcode。
- **改返回地址**：VM 栈与宿主栈相邻时，深递归 `CALL` 覆盖宿主返回地址。
- **JIT 直接生成**：若 JIT 无过滤，生成 `execve` 机器码，跳到缓冲区。
- **SYS 指令滥用**：若 `SYS` 的参数是寄存器值，构造 `SYS(open, "/flag")` + `SYS(read)` + `SYS(write)`。

拿到宿主控制流后，按常规 pwn 做 ROP（见 `knowledge/pwn-stack-rop.md`）；有 `system` 就直接调。

### 自动化解码与符号执行

手工读 ISA 慢，两个加速手段：

1. **写反汇编器**：从 handler 表提取每条指令的语义，生成可读汇编；再用它写 exploit 字节码。
2. **符号执行**：把字节码输入当符号，用 angr 探索“到达危险 handler”的路径；适合校验复杂的 VM。

angr 对自定义 ISA 不直接支持，通常需要写一个 lifter 或用 `angr` 的 `SimProcedure` 模拟 VM 指令；更实际的是用 Unicorn 做动态追踪，记录每条指令的寄存器和内存变化。

## 攻击链与解题流程

### Step 1：确认 VM 边界

找到“字节码入口”和“宿主与 VM 的接口”：哪些宿主函数被暴露给 VM（print/read/alloc/syscall），参数怎么传。接口就是攻击面。

### Step 2：还原指令集

用 Ghidra 的 `switch` 反编译 + 动态差分，列出 opcode 表：编号、助记符、操作数、语义、是否有边界检查。产出一个小型汇编器。

### Step 3：写“Hello World”字节码

用汇编器生成一条 `PRINT` 或 `HALT`，确认格式正确；再逐步加算术、内存读写、跳转，验证每条指令语义。

### Step 4：找越界/未校验点

按上表逐项试：寄存器号 `0xff`、内存地址 `-1`/`0xffff...`、超长程序、未知 opcode、深递归。用 gdb 在 handler 下断点看是否触发。

### Step 5：构造原语

先做“VM 内任意读”（泄露宿主地址），再做“VM 内任意写”（改 handler 表/返回地址）。若 JIT 无过滤，跳过这步直接生成代码。

### Step 6：宿主 ROP 或直接命令

改 handler 为 `system` 并让 RCX 指向 `/bin/sh`；或 JIT 生成 `execve`；或 `SYS` 指令直接读 flag。远程验证时注意字节码传输编码（hex/base64/原始字节）。

## 常见变体与绕过

- **加密字节码**：运行时解密，先 dump 解密后的指令流。
- **多线程 VM**：指令在一个线程执行，宿主在另一个线程读写共享内存，竞态叠加。
- **嵌套 VM**：VM 里再跑 VM，先还原外层再进内层。
- **JIT 常量池过滤**：只允许白名单 opcode 时，找“合法指令组合”构造调用。
- **解释器用 computed goto**：`goto *table[op]`，表可写时直接改表。
- **VM 与沙箱**：seccomp 限制宿主 syscall，需要 `openat`/`sendfile` 组合，见 `knowledge/pwn-shellcode-seccomp.md`。

## 工具与脚本模板

```bash
# 1. 定位 dispatch 与可执行内存
objdump -d ./vm | grep -E "jmp.*\*|call.*\*" | head
grep -a "PROT_EXEC" ./vm
strace -e trace=mmap,mprotect ./vm
```

```python
# 2. 字节码汇编器骨架（按题目 ISA 填）
OPS = {'MOV': 0x01, 'ADD': 0x02, 'LOAD': 0x03, 'STORE': 0x04,
       'JMP': 0x05, 'JZ': 0x06, 'PRINT': 0x07, 'HALT': 0xff}

def asm(insns):
    out = bytearray()
    for op, *args in insns:
        out.append(OPS[op])
        for a in args:
            out += a.to_bytes(4, 'little') if isinstance(a, int) else a
    return bytes(out)

code = asm([('MOV', 0, 0x41), ('PRINT', 0), ('HALT',)])
open('prog.bin', 'wb').write(code)
```

```python
# 3. Unicorn 动态追踪 VM 指令（示意）
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
uc = Uc(UC_ARCH_X86, UC_MODE_64)
# map code/data, hook_code 打印每条指令的 PC 与寄存器
```

```python
# 4. 差分测试：找字段位置
base = bytearray(open('prog.bin', 'rb').read())
for i in range(len(base)):
    for v in (0x00, 0xff, 0x7f):
        mut = bytearray(base); mut[i] = v
        run_vm(bytes(mut))   # 比较输出/崩溃
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| 字节码格式总是不对 | 头部有魔数/长度/校验 | 先解析头部，别直接喂指令 |
| 手工反汇编语义猜错 | 操作数编码是变长/位域 | 用差分执行验证每个字段 |
| 寄存器越界没崩溃 | VM 结构体后面是填充 | 加大索引，找有意义的邻接字段 |
| JIT 生成代码不执行 | 缓冲区未 `mprotect`/NX | 确认 JIT 自己做了权限切换 |
| 改 handler 表后无反应 | 表在只读段或有副本 | 找可写副本/改 GOT |
| 远程字节码被截断 | 传输用文本编码 | 先 hex 编码再发送 |
| angr 跑不动 | 自定义 ISA 无模型 | 改用 Unicorn 记录轨迹 |

验证：每条指令语义用“输入-输出”对照确认；越界点用 gdb 看实际读写地址；JIT 用 `gdb` 看生成缓冲区权限。

## 进阶方向

- 写完整的 VM lifter，把字节码转成 LLVM IR 做优化/符号执行。
- JIT 编译器漏洞（代码注入、常量池逃逸）的通用模式。
- 用 `rr`/`QEMU` 记录 VM 执行轨迹做回放分析。
- 与浏览器 JS 引擎（JIT）漏洞的相似性：类型混淆 + 任意读写。
- VM 题自动求解：从 handler 表生成汇编器 + 搜索危险路径。

## 参考来源

- [ctf-wiki 逆向工程](https://ctf-wiki.org/reverse/introduction/) — 访问于 2026-11-28
- [angr](https://github.com/angr/angr) — 访问于 2026-11-28
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — 访问于 2026-11-28
- [revng](https://github.com/revng/revng) — 访问于 2026-11-28
- [Unicorn Engine](https://github.com/unicorn-engine/unicorn) — 访问于 2026-11-28
- [pwntools 文档](https://docs.pwntools.com/en/stable/) — 访问于 2026-11-28
- [how2heap](https://github.com/shellphish/how2heap) — 访问于 2026-11-28
- [CTF Archives](https://github.com/sajjadium/ctf-archives) — 访问于 2026-11-28
