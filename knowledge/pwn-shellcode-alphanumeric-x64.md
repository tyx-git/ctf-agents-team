---
title: "CTF Pwn - x64 字母数字编码"
categories: ["pwn"]
topics:
  - "字母数字表的指令空间"
  - "REX 前缀与 modrm 偏移窗口"
  - "自修改写入与常数合成"
  - "pwntools amd64 编码器的缺陷"
  - "可写页与解码入口约束"
signals:
  - "输入只允许 [0-9A-Za-z]，长度不受限但字符集极窄"
  - "程序把输入拷入 mmap 出的 RWX 页后直接跳转"
  - "密文中看不到 0x00、0x0f、0xcd 等关键 opcode"
  - "stub 中出现 push imm8 / pop r64 的成对序列"
  - "stub 中出现 xor [reg+disp8], reg8 形式的自修改写"
  - "解码后仍需 mprotect/跳转，且 syscall 字节不在字符集内"
  - "题目在 32 位下可用、换 64 位后原 payload 直接 #UD"
load_when: "题目把输入限制在字母数字字符集、又要求在 x64 上自解码执行时，判断指令空间、自修改原语与入口约束"
---

# CTF Pwn - x64 字母数字编码

> **适用版本**：x86-64（长模式全世代）；Linux 4.19–6.16（x86-64，含 `mseal` 6.10+）；Windows 10 1709–11 24H2（ACG/XFG/CET 策略）
> **最后更新**：2026-12-14
> **覆盖**：`[0-9A-Za-z]` 62 字节字符集下的指令空间、自修改原语、常数合成、编码器缺陷与入口约束
> **参考**：pwnlib.encoders、SkyLined alpha3、Intel 长模式 REX 语义
> **边界**：本文只讲 x86-64 的字母数字约束；字节重排与旋转见 `pwn-shellcode-ror-permutation.md`，密钥流见 `pwn-shellcode-rolling-xor.md`，加减法链见 `pwn-shellcode-add-sub-chain.md`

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

1. **看到过滤谓词是 `isalnum` 或正则 `^[0-9A-Za-z]+$`，且长度不受限** → 意味着 62 字节字符集是唯一约束，编码空间极小但长度可换空间 → 下一步先确认目标页是否可写可执行，再决定是否值得走自修改路线。
2. **看到程序 `mmap(PROT_READ|PROT_WRITE|PROT_EXEC)` 后 `read` 再跳转** → 意味着最理想的字母数字落点存在，payload 可以原地自修改 → 下一步确认映射大小与是否贴页尾，避免自修改越界。
3. **看到 32 位版本能跑的 alnum payload 换到 64 位直接 `#UD`** → 意味着 `0x40`–`0x4F` 从 INC/DEC 变成了 REX 前缀，指令边界整体错位 → 下一步按"每个 REX 前缀吞掉下一个字节作 opcode"重新反汇编。
4. **看到密文里完全没有 `0x0f 0x05`（syscall）与 `0xcd 0x80`** → 意味着这两条关键指令必须以自修改方式写进内存，或复用已有代码 → 下一步在进程内存里搜现成的 `syscall` gadget，省掉一半工作量。
5. **看到密集的 `push imm8` / `pop r64` 成对序列** → 意味着在合成小常数（0x30–0x7A 范围内的值）→ 下一步把这些常数串起来还原出目标值，通常是在拼地址或标志位。
6. **看到 `xor byte ptr [reg+disp8], reg8` 形式且 disp8 落在 `0x30`–`0x7A`** → 意味着自修改写，disp 必须是字母数字这件事直接框定了可触及的偏移窗口 → 下一步算出目标偏移相对基址寄存器的距离，判断是否可达。
7. **看到 `imul` + `xor` 的常数合成链** → 意味着编码器无法直接放入任意立即数，只能靠算术构造 → 下一步按代数顺序复算，注意 32 位截断与符号扩展。
8. **看到解码后第一件事是往栈上写数据** → 意味着 `push`/`pop` 是主要的数据搬运手段，寄存器与栈的对齐必须精确 → 下一步单步核对 `rsp` 的奇偶性，`call` 类指令要求 16 字节对齐。
9. **看到题目要求"不出现大小写差异"或后端会做大小写归一化** → 意味着纯 alnum 仍会被二次变换，字母部分不可靠 → 下一步转纯数字或大小写无关字母表（同类思路见大小写不敏感主题）。
10. **看到目标为 ARM64 且限制同样字符集** → 意味着没有 REX 这种"单字节前缀"可利用，且指令固定 4 字节对齐，难度显著高于 x64 → 下一步先确认字符集是否也约束了高位字节，再决定是否放弃 alnum 路线。
11. **看到过滤只拦 `\x00`、空格与引号，字母数字是"最省事"而非硬约束** → 意味着不必强行 alnum，可以放宽到可打印 ASCII 换取更短 payload → 下一步比较两种字符集下的长度与失败面，选成本低的。
12. **看到题目给的缓冲区很小（<128 字节）** → 意味着自修改写指令的数量被严格限制，只能合成最关键的一两条指令 → 下一步先算"合成 `syscall` 需要多少字节"，超过预算就直接放弃 alnum。

## 核心知识点

### 字母数字表的指令空间

- 62 个可用字节分布在三段：`0x30`–`0x39`（数字）、`0x41`–`0x5A`（大写）、`0x61`–`0x7A`（小写）。这三段恰好各对应一类语义：XOR/CMP 族、REX 与 PUSH/POP 族、Jcc 与 IMUL/PUSH 族。
- `0x30`–`0x39`：`30/31/32/33` 是 XOR 的四种寄存器/内存形式，`34/35` 是 `XOR AL/EAX, imm`，`36` 是 SS 前缀，`37` 是 AAA（64 位下无效），`38/39` 是 CMP。这一段是整个方案的算术核心。
- `0x41`–`0x4F`：在长模式下全部是 REX 前缀（`0x40` 是 `@`，不在字符集内，因此"无位 REX"不可用）。`0x48` 即 REX.W，是唯一能切到 64 位操作数的字母数字前缀；`0x41`/`0x44`/`0x42` 分别扩展 B/R/X 位，用来选 r8–r15。
- `0x50`–`0x57` 是 `PUSH r64`，`0x58`–`0x5A` 是 `POP rax/rcx/rdx`；`0x5B`–`0x5F` 是 `[ \ ] ^ _`，不在字符集内，所以只能弹三个寄存器，这是寄存器分配的硬约束。
- `0x61` 是 `POPAD`（长模式无效）、`0x62` 是 `BOUND`（长模式无效）、`0x63` 是 `MOVSXD`；`0x68`/`0x6A` 是 `PUSH imm32/imm8`，`0x69`/`0x6B` 是 `IMUL`，`0x6C`–`0x6F` 是 `INS/OUTS`。
- `0x70`–`0x7A` 是 `Jcc rel8`，覆盖 `JO` 到 `JP`。这意味着条件跳转完全可用，循环与分支不需要额外编码；`0x7B` 起是 `{ | } ~`，不可用，因此 `JNP` 之后的短跳转全部缺席。
- 缺失的关键字节：`0x0F`（两字节 opcode 前缀，含 `syscall`）、`0xCD`（`int`）、`0xB8`–`0xBF`（`mov r32/64, imm`）、`0xE8/0xE9`（`call/jmp rel32`）、`0xFF`（`call/jmp r/m`）。这些缺席直接决定了"必须自修改"这一结论。
- 因此纯 alnum x64 的可行路线只有一条：用 XOR/CMP/IMUL 做算术、用 PUSH/POP 搬数、用 `Jcc` 控制流、用 `xor [reg+disp8], reg8` 把任意字节写进内存，最后跳到被改写出来的代码上。
- **一条容易忽略的约束**：`0x36` 是 SS 段前缀，`0x37` 是 AAA（长模式无效），`0x3A`–`0x3F` 是 `: ; < = > ?` 全部不在字符集内；因此"数字段"的有效 opcode 实际只有 `0x30`–`0x35` 与 `0x38`/`0x39` 六种。
- **大小写敏感**：`isalnum` 放行大小写，但若后端做了 `tolower` 归一化，`0x41`–`0x5A`（REX 与 PUSH/POP）会被整体压低 `0x20`，指令语义完全改变；这类入口必须先测归一化行为。

### REX 与 modrm 的巧合：x64 为何仍可编码

- modrm 字节 `0x30`–`0x39` 对应 `mod=00`、`rm=000`–`001`，即 `[rax]`/`[rcx]` 等无位移形式；`0x70`–`0x7A` 对应 `mod=01`（disp8），即 `[reg+disp8]`。两段都落在字符集内，这是 x64 alnum 能成立的根基。
- `0x34` 与 `0x35` 作 modrm 时是特殊形式：`0x34` 需要 SIB 字节，`0x35` 是 RIP 相对寻址。`0x35` 在长模式下反而有用——用 `xor [rip+disp32], ...` 可以访问固定偏移的数据，但 disp32 的四个字节必须都是字母数字，实际很难凑齐。
- `mod=10`（disp32）的 modrm 是 `0xB0`–`0xBF`，`0xB0` 是 `°`、`0xB1` 是 `±`，全部不在字符集内。**这是最重要的硬约束**：可达的偏移只有 `disp8`，而且 disp8 自身也必须是字母数字，即 `0x30`–`0x7A`（48–122）。
- 由此推出：从任意基址寄存器出发，只能触及 `[base+48, base+122]` 这 75 个偏移。要访问更远的目标，必须先把 base 调到目标附近（用 `pop` 或算术），这也是 alnum payload 里大量 `push/pop` 的真实原因。
- 负位移（`0x80`–`0xFF`）不可用，意味着**不能向低地址写**；所有自修改都必须是"基址在前、目标在后"的布局，缓冲区的排布方案要提前设计。
- REX 前缀与 opcode 的组合也受限：`0x48`（REX.W）后面必须跟一个字母数字 opcode，`0x48 0x31 0x70 0x30`（`xor qword [rax+0x30], rsi`）是合法的全 alnum 指令，但 `0x48 0x00 ...` 因 `0x00` 不在字符集而不可用。
- 寄存器选择因此被压缩到 `rax/rcx/rdx/rsi/rdi` 与 `r8`–`r15`（通过 `0x41/0x44/0x42`），`rbx/rbp/rsp` 作为基址时 modrm 会引入 `0x03/0x04/0x05` 等非 alnum 字节，基本不可用。

### 自修改写入的最小原语

- 核心原语是 `xor byte ptr [base+disp8], reg8`：目标字节 `T` 与当前字节 `C` 的差值为 `Δ = C ^ T`；只要 `Δ` 能写成两个字母数字字节的异或，就能用两条 XOR 完成改写。
- 选择 `C` 的自由度来自布局：payload 里可以故意留一片已知的填充（如全 `0x30`），使 `Δ = 0x30 ^ T` 落在可分解集合内；这比"先算出 Δ 再找分解"灵活得多。
- 分解的存在性可以离线判定：对 `Δ` 枚举 `a ∈ alnum`，检查 `a ^ Δ` 是否也在 alnum；命中率约为 `62²/256 ≈ 15`，也就是大多数 Δ 都有解，少数需要三步或换填充字节。
- `0x31` 给出 4 字节写（`xor dword [rax+disp8], esi`），`0x48 0x31` 给出 8 字节写；批量改写比逐字节快，但一次写 8 字节意味着 8 个 Δ 必须同时可分解，成功率按指数下降。
- 写入顺序必须与执行顺序错开：正在执行的指令不能被提前改写，否则 CPU 取到的是半新半旧的指令。标准做法是把解码代码放在低地址、被改写目标放在高地址，且改写从后向前推进。
- 写完到执行之间需要保证指令缓存一致：x86 有自修改检测，通常无需显式刷新；ARM64 必须 `dc cvau` + `ic ivau`，这也是 alnum 方案在 ARM64 上更麻烦的原因之一。
- 若目标页初始不可写（`r-x`），自修改会在写入时 `SIGSEGV`；此时只能走"另开可写页 + 跳过去"的路线，而跳转指令本身又不在字符集内，形成死循环，必须借助已有 gadget。

### 解码入口约束：可写页与跳转落点

- 最理想入口是 `mmap` 出的 RWX 页：写入即可执行，不需要 `mprotect`，也不需要合成 `syscall`。
- 次优是"可写但不可执行"的页：需要先改权限，而 `mprotect` 需要 `syscall` 指令（`0x0f 0x05`），这两个字节都不在字符集内，必须先在栈或数据区合成再跳过去执行。
- 第三优是复用进程内已有 gadget：在 libc 或主程序里搜 `syscall; ret`，用 `push`/`pop` 布置参数后 `ret` 过去；缺点是地址随机化，必须先泄露基址。
- 若进程启用了 ACG（`ProcessDynamicCodePolicy`），任何"新增可执行内存或改写已可执行页"的操作都会被拒；alnum 自修改方案在该进程内直接失效，只能回到 ROP。
- 若启用了 CET shadow stack，`push addr; ret` 这类"用栈做跳板"的手法会 `#CP`；此时必须走合法的 `call`/`jmp` 相对跳转，而这两者的 opcode 都不在字符集内。
- macOS 上 `MAP_JIT` 页的写窗口由 `pthread_jit_write_protect_np` 控制：自修改只能在写窗口内进行，窗口关闭后页变为可执行不可写；这实际上把"边写边执行"拆成了两段。
- Android 上 W^X 与 SELinux `execmod` 双重限制，匿名可执行映射基本被拒；可行落点是 ART 的 JIT cache 或已映射的 `lib*.so` 代码段，CTF 里通常不会走到这一层。

### pwntools amd64 字母数字编码器的已知缺陷

- `pwnlib.encoders.encoder.alphanumeric` 的文档只承诺"输出仅含 `[A-Za-z0-9]`"，并未承诺在 amd64 上语义正确；社区 issue 明确指出 amd64 下该编码器是坏的（见参考来源第 2 条）。
- 典型症状：生成的字节在 32 位下按 INC/DEC 解释，在 64 位下被当成 REX 前缀，执行到第二三条就 `#UD`；或者编码器直接抛异常找不到可行编码。
- 根因是编码器的指令模板库按 i386 语义构建，`0x40`–`0x4F` 被当作单字节算术指令使用；在长模式下这段字节是前缀，指令边界被整体重排。
- 正确做法：把它当作"字符集检查器"而不是"编码器"——用 `set(out) <= alnum` 校验，但绝不直接投喂给目标执行。
- 替代方案是 SkyLined 的 alpha3（多架构字母数字编码器），或自己按本节的 XOR/PUSH/POP 原语手写；无论哪种，落地前都必须在 64 位模拟器里跑一遍终态内存。
- 判定"编码器是否可信"的最低标准：用 Unicorn 64 位模式执行，检查 (1) 不触发 `#UD`，(2) 目标内存出现预期字节，(3) `rip` 最终落在预期入口。
- 这条经验同样适用于其他"历史遗留编码器"：凡是 2010 年前后为 32 位写的工具，迁移到 x64 时必须重新验证指令边界。

### 常数合成与长度控制

- `push imm8; pop rax` 是最短的常数构造（3 字节），但只覆盖 `0x30`–`0x7A`；要得到更大或更小的值必须用算术。
- `xor eax, imm32`（`0x35`）的立即数四字节必须全 alnum，实际可用的组合只有 `62^4` 中的一小部分，通常用于"微调"而非"从零构造"。
- `imul eax, eax, imm8`（`0x6B`）可以把小常数放大：先 `push` 一个基数，再乘一个 alnum 立即数，两次即可覆盖 16 位空间的相当一部分；代价是引入 32 位截断，超过 `0xffffffff` 的部分丢失。
- 构造 64 位常量要靠 `push`/`pop` 拼高低 32 位，再用 `shl`/`or` 组合；`shl` 的 opcode 是 `0xC1`，不在字符集内，所以只能用 `imul` 乘以 2 的幂来间接移位。
- 长度控制的核心是"摊平"：每条写指令 4–7 字节，一个 100 字节的目标代码需要 30 条以上写指令，总长度轻松破 300 字节；若输入长度受限，必须优先改写最关键的前几条指令（如合成 `syscall`）。
- 常见取舍：不追求完整功能，只合成 `execve` 所需的最短序列（`syscall` + 寄存器设置），其余靠已有 gadget 补齐。
- 调试长度预算的实用方法：先写"最小可行集"（合成 `syscall` 并跳过去），跑通后再逐步加入参数设置，避免一次性写完难以定位。

### 时效性：当前版本窗口与失效分层

- **x86-32 字母数字 shellcode（2004–2015 主流）**：在 32 位下已封堵大半、在 64 位下直接失效。`0x40`–`0x4F` 的单字节 INC/DEC 是当年方案的支柱，长模式下变成 REX 前缀，整段编码语义崩坏。
- **x64 alnum + 自修改（本文主题）**：条件可用。成立前提是目标页初始可写可执行、进程未开 ACG、未开 CET 影子栈、且 `syscall` 字节可由已有 gadget 或自修改得到；任一前提破缺都要退到 ROP。
- **Win10 1709+ ACG（`ProcessDynamicCodePolicy`）**：窗口自 2017 起。动态代码生成与"改写已可执行页"被拒，自修改方案在该进程内不可用；这是 alnum 在 Windows 上最主要的封锁线。
- **Win11 22H2+ XFG**：间接调用目标需符合函数原型哈希，`call` 到自修改出来的代码会失败；即使 ACG 未开，XFG 也会拦住"跳到数据页"的最后一步。
- **Win11 24H2 用户态 shadow stack（CET）**：`ret` 必须匹配影子栈；alnum payload 常用的 `push addr; ret` 跳板在该环境 `#CP`，与编码方式无关。
- **Linux 6.10+ `mseal(2)`**：2024-07 起，sealed VMA 拒绝 `mprotect` 改权限；"先 RW 写入、再改 RX"的两段式在 sealed 区 `EPERM`，必须一开始就拿到 RWX 或走 `memfd_create` + `fexecve`。
- **macOS 10.14+ `MAP_JIT`**：可执行映射需 `com.apple.security.cs.allow-jit`，写窗口由 `pthread_jit_write_protect_np` 控制；自修改只能在窗口内完成，窗口外写入即崩。
- **ARM64 BTI/PAC（Android 12+、Linux 6.x，视编译与硬件）**：间接跳转需落在合法 landing pad，跳到刚写完的数据页会触发分支异常；alnum 的"最后一步跳转"在 ARM64 上比 x64 更难。
- **检测侧（2025）**：2025-03 IBM X-Force 把"解码器调用链不在任何模块 `.pdata`"作为强信号；2025-06 CrowdStrike 将 patchless AMSI 与硬件断点关联，说明对"改写代码页"的监控已从静态扫描转向运行时写保护。

## 攻击链与解题流程

### Step 1 确认字符集与目标页权限

**目的**：判断是"纯 alnum 硬约束"还是"仅拦 `\x00`"，并确认是否存在可写可执行落点。
**命令**：
```bash
python3 - <<'PY'
alnum = set(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
print("alnum size:", len(alnum), "sample:", bytes(sorted(alnum)[:8]))
PY
checksec --file=./chall; readelf -lW ./chall | grep -E 'LOAD|GNU_STACK'
```
**失败分支**：若没有 RWX 段且 `GNU_STACK` 为 `RW`（NX），先确认程序是否有可控参数的 `mprotect`；都没有则放弃自修改，转 ROP 链。
**判据**：字符集谓词可执行复现，且目标页权限（RWX / RW / RX）已明确。

### Step 2 反汇编现有 alnum 片段，确认指令边界

**目的**：避免把 REX 前缀当成独立指令，也避免把 modrm 误读成 opcode。
**命令**：
```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
md = Cs(CS_ARCH_X86, CS_MODE_64)
for ins in md.disasm(payload, 0x1000):
    print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}  [{ins.bytes.hex()}]")
```
**失败分支**：若 `capstone` 在中间报 invalid，说明前面某条 REX 吞掉了本应是 opcode 的字节；逐字节回退 1 位重试，直到边界对齐。
**判据**：反汇编能连续走完整个 payload，且每条指令的字节都落在 alnum 集合内。

### Step 3 选定自修改写入原语并计算偏移窗口

**目的**：确认目标字节相对基址寄存器的距离落在 `[48, 122]` 内，否则调整布局。
**命令**：
```python
ALNUM = set(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
def splittable(delta):
    return [(a, a ^ delta) for a in ALNUM if (a ^ delta) in ALNUM][:3]
for t in (0x0F, 0x05, 0x48, 0x31):
    print(hex(t), "delta from 0x30:", hex(0x30 ^ t), splittable(0x30 ^ t))
```
**失败分支**：若某个 Δ 无二元分解，改用三元（两次 XOR）或更换填充字节；若目标偏移超出 122，先 `pop` 一个更近的基址再写。
**判据**：每个待写字节都有可分解的 Δ，且偏移全部落在 disp8 的字母数字窗口内。

### Step 4 在 Unicorn 中跑通自修改并检查终态

**目的**：在不动真实进程的前提下验证"写进去的字节确实被执行"。
**命令**：
```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(0x1000, 0x2000)
mu.mem_write(0x1000, payload)
mu.emu_start(0x1000, 0x1000 + len(payload), count=200)
print(mu.mem_read(0x1000, 32).hex())
```
**失败分支**：若在写入处停下，检查页权限是否只读；若在 `#UD` 停下，回 Step 2 重新对齐指令边界；若写入成功但跳到旧指令，说明写入顺序覆盖了尚未执行的代码。
**判据**：终态内存出现预期的 `0x0f 0x05` 或目标指令序列，且 `rip` 落在预期入口。

### Step 5 落地复现并记录失效条件

**目的**：产出可重复 PoC，并明确"在哪些环境下必然失败"。
**命令**：
```bash
python3 -c "from pwn import *; p=process('./chall'); p.send(open('alnum.bin','rb').read()); p.interactive()"
grep -i shstk /proc/cpuinfo; cat /proc/self/status | grep -i seccomp
```
**失败分支**：本地通、远程不通时先查远程是否开 CET/ACG/seccomp；若远程页大小 16K（ARM64 或部分内核），偏移窗口的页内假设需整体重算。
**判据**：同一 PoC 连续 3 次结果一致，且失效环境清单已记录。

## 常见变体与绕过

1. **纯 alnum + XOR 自修改**：用 `xor [base+disp8], reg8` 逐字节合成 `syscall`。适用于 RWX 页；失效条件是 ACG 或只读代码页。
2. **alnum + IMUL 常数合成**：用 `imul` 放大基数构造 32 位常量。适用于需要地址或标志位；失效条件是 32 位截断导致高半部分丢失。
3. **alnum + PUSH/POP 布局**：用 `push imm8; pop r64` 精调基址寄存器。适用于目标偏移超出 122 时重定位；失效条件是栈上已有数据被覆盖。
4. **alnum + Jcc 循环**：`0x70`–`0x7A` 提供完整条件跳转。适用于批量改写；失效条件是循环体内指令被自身改写，导致下一次迭代取到新指令。
5. **混合字符集**：放宽到可打印 ASCII（`0x20`–`0x7E`），换取更短 payload 与直接可用的 `syscall`。适用于过滤只拦控制字符；失效条件是入口确实用 `isalnum` 硬校验。
6. **两阶段 alnum**：第一段只解出第二段的解码器，第二段用宽字符集。适用于长度受限又需要复杂逻辑；失效条件是第一段必须自包含，体积压不下来。
7. **大小写不敏感字母表**：只允许 `isalpha` 且后端做大小写归一化时，改用字母表编码。适用于注册/口令类入口；失效条件是数字也被禁。
8. **数字优先变体**：只用 `0`–`9` 构造，字节空间更小但某些入口只放行数字。适用于极窄字符集；失效条件是可用 opcode 只剩 `0x30`–`0x39`，几乎无法构成完整逻辑。
9. **复用已有 syscall gadget**：不合成 `syscall`，改为泄露基址后 `ret` 过去。适用于 RX 页且 ASLR 可泄露；失效条件是 CET 影子栈拦截 `ret`。
10. **ARM64 alnum**：固定 4 字节指令、无 REX 可利用，通常只能构造极短的加载器。适用于 ARM64 CTF 题；失效条件是字符集同时约束了指令高位字节。
11. **x86-32 遗留 payload 迁移**：把 32 位 alnum 模板逐条替换为 64 位等价指令。适用于旧题改造；失效条件是 `0x40`–`0x4F` 语义变化导致边界全错，实际很少值得迁移。
12. **只合成一条 `syscall`**：其余逻辑全部复用现有 gadget。适用于缓冲区极小或长度受限；失效条件是进程内没有可达的 `syscall` 落点且基址不可泄露。

## 工具与脚本模板

- `pwnlib.encoders.encoder.alphanumeric`：只用于生成候选与字符集对照，amd64 结果必须逐条复核（见参考第 2 条）。
- `SkyLined/alpha3`：多架构字母数字编码器，作为独立实现对照，输出同样需要验证。
- `capstone` + `CS_MODE_64`：反汇编并打印每条指令的原始字节，检查是否全 alnum。
- `unicorn` + `UC_MODE_64`：执行并检查终态内存与 `rip`，是"编码器可信度"的唯一硬判据。
- `gdb`/`pwndbg`：`x/20i $rip`、`info registers`、`catch signal SIGILL`。
- `objdump -D -b binary -m i386:x86-64`：无 ELF 时直接反汇编裸 payload。
- `rizin -AA` + `/ad xor`：在二进制里搜可复用的 `xor [reg+disp8]` 模板。
- `ROPgadget --only "syscall|ret"`：找现成的 `syscall` 落点，省掉合成步骤。
- `xxd -g1`：逐字节核对，确认没有 `0x0f`、`0xcd`、`0x00` 漏进来。
- `python3` 的集合运算：`set(payload) <= ALNUM` 一行完成字符集断言。
- `nasm -f bin`：把汇编片段编译后取字节，用于验证"某条指令是否可能全 alnum"。
- `qemu-aarch64 -d in_asm`：验证 ARM64 变体的指令语义与对齐。
- `checksec`/`readelf -lW`：确认目标页权限与 NX 状态，决定是否需要合成 `mprotect`。
- `seccomp-tools dump ./chall`：确认解码后能用的系统调用集合，避免"解码成功但调用被杀"。
- `ndisasm -b64`：与 capstone 交叉验证指令边界，两个反汇编器同时报错才说明真的对齐错了。
- `python3 -m unicorn` 的 `emu_start(..., count=N)`：限定指令条数，防止跑飞后卡死。

```python
#!/usr/bin/env python3
# 字母数字可行性检查：字符集断言 + XOR 差分可分解性。只读分析，不生成载荷。
# 用法: python3 alnum_check.py <hex> [target_byte_hex ...]
import sys

ALNUM = set(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")

def report_charset(data):
    bad = [(i, hex(b)) for i, b in enumerate(data) if b not in ALNUM]
    print(f"len={len(data)} alnum={not bad} violations={len(bad)}")
    print("first violations:", bad[:8])
    return not bad

def split_delta(delta, depth=2):
    # 把 delta 分解为若干个字母数字字节的异或；depth=2 即两条 xor 指令
    if depth == 1:
        return [delta] if delta in ALNUM else None
    for a in sorted(ALNUM):
        rest = split_delta(a ^ delta, depth - 1)
        if rest is not None:
            return [a] + rest
    return None

def main():
    data = bytes.fromhex(sys.argv[1])
    report_charset(data)
    for arg in sys.argv[2:]:
        target = int(arg, 16)
        delta = 0x30 ^ target          # 假定填充字节为 '0'
        print(f"target={target:#04x} delta={delta:#04x} split={split_delta(delta)}")

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 编码结果在 64 位下第二条指令就 `#UD` | 编码器按 i386 语义把 `0x40`–`0x4F` 当 INC/DEC | 用 capstone 64 位模式反汇编，看是否出现 REX 后接非法 opcode |
| 自修改写入 `SIGSEGV` | 目标页只读，或偏移落在 disp8 窗口之外 | 查 `maps` 权限，算 `target - base` 是否在 `[48,122]` |
| 写进去了但执行的是旧指令 | 改写覆盖了尚未执行的解码代码 | 调整布局，让解码区在被改写目标之前 |
| 合成 `syscall` 后仍不生效 | 只写了 `0x0f 0x05`，但寄存器未按 ABI 布置 | 在 Unicorn 里打印 `rax/rdi/rsi/rdx` 再对照 syscall 表 |
| 某个字节始终无法分解 | Δ 需要三条以上 XOR，或填充字节选错 | 换填充（如 `0x41`）或改三元分解 |
| `push`/`pop` 后 `rsp` 错位 | 入口栈未对齐，`call` 类 gadget 要求 16 字节 | 单步看 `rsp & 0xf` |
| ARM64 上写完立即执行崩溃 | 缺 `ic ivau`，指令缓存仍是旧内容 | 调用 `__builtin___clear_cache` 后重测 |
| 远程环境一律失败 | 开了 CET/ACG，或页被 `mseal` 封住 | 查 `shstk`、`seccomp`、`VmFlags` |
| 自修改后跳到旧指令 | 写入顺序覆盖了尚未执行的解码代码 | 检查解码区与目标的相对地址，解码区应在前 |
| 某条指令单独看合法，连起来就错 | REX 前缀吞掉了下一条指令的首字节 | 按指令边界重新切分，而不是按字节 |
| `push imm8` 得到的值是负数 | imm8 被符号扩展，`0x80`–`0xFF` 会扩展到 64 位 | 只用 `0x30`–`0x7A` 范围，或后续用 `and` 截断 |
| 字符集检查通过但长度超限 | 自修改写指令平均 4–7 字节，字节数随目标线性增长 | 先算"合成 syscall 的最小集"再决定是否全量合成 |

## 进阶方向

- **字符集放宽的收益曲线**：从 alnum（62）到可打印 ASCII（95）能省下多少指令，值得量化；多数题里"能多用一个 `syscall`"就足以改变方案（对照 `pwn-shellcode-ror-permutation.md` 的约束叠加思路）。
- **常数合成搜索**：把"用 IMUL/XOR/PUSH 构造目标常量"建模成最短路问题，自动求出最短指令序列，比手写可靠。
- **编码器自检流水线**：任何编码器输出都先过"字符集断言 → 反汇编连续 → Unicorn 终态"三道闸，形成可复用的 CI 检查。
- **与 ROP 的边界**：当自修改不可行时，alnum 只剩"构造参数 + 跳已有 gadget"这条路，值得单独研究寄存器布置的最短序列（见 `pwn-shellcode-add-sub-chain.md` 的入口约束部分）。
- **ARM64 alnum**：固定 4 字节指令与 BTI landing pad 要求，使难度显著高于 x64；可研究"只用 `add/sub/orr` 构造加载器"的极简方案。
- **检测侧**：ACG/CET 的思路是"不让你执行新代码"，而 2025 年之后的检测更关注"代码页被改写"这一行为本身；研究重点应从字符集转向写保护与调用栈。
- **出题视角**：给出 RWX 页 + `isalnum` 过滤 + 短长度限制，可以逼出"只合成 `syscall`、其余靠 gadget"的最优解，是这类题的最佳形态。

## 参考来源

1. [pwnlib.encoders — Encoding Shellcode](https://docs.pwntools.com/en/stable/encoders.html)（访问于 2026-12-14）
2. [Encoder alphanumeric is broken on amd64（pwntools issue #1996）](https://github.com/Gallopsled/pwntools/issues/1996)（访问于 2026-12-14）
3. [SkyLined/alpha3 — Alphanumeric shellcode encoder](https://github.com/SkyLined/alpha3/)（访问于 2026-12-14）
4. [x86 and amd64 instruction reference（Felix Cloutier）](https://www.felixcloutier.com/x86/index.html)（访问于 2026-12-14）
5. [Writing IA32 Restricted Instruction Set Shellcode Decoder Loops（full-disclosure）](https://lists.openwall.net/full-disclosure/2004/11/16/29)（访问于 2026-12-14）
6. [English Shellcode（Mason et al., CCS 2009）PDF](https://www.cs.jhu.edu/~sam/ccs243-mason.pdf)（访问于 2026-12-14）
7. [mprotect(2) — Linux manual page](https://www.man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
8. [Control-flow Enforcement Technology (CET) Shadow Stack — Linux kernel docs](https://docs.kernel.org/arch/x86/shstk.html)（访问于 2026-12-14）
9. [Exploit protection reference — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)（访问于 2026-12-14）
