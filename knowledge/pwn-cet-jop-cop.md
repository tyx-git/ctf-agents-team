---
title: CET、PAC/BTI 与 JOP/COP/BROP 实战
categories: ["pwn"]
topics:
  - Intel CET 的 SHSTK 与 IBT
  - endbr64 与影子栈
  - ARM PAC/BTI 指针认证
  - JOP/COP dispatcher 链
  - BROP 盲利用
  - gadget 稀缺下的 ret2dlresolve/SROP
  - ROP/JOP/BROP 决策
signals:
  - readelf -n 显示 x86 feature IBT/SHSTK 或 AArch64 BTI/PAC
  - 反汇编函数入口大量 endbr64、paciasp/autiasp
  - 崩溃报 Control Protection Fault 或 Windows c0000409 子码 0x39
  - 二进制几乎没有 ret gadget，但有大量 jmp/call 间接跳转
  - 远程服务盲测、无二进制附件
load_when: 目标开启 CET/PAC/BTI，ret 链失效或 gadget 稀缺，需要改走 JOP/COP、BROP、ret2dlresolve、SROP 时加载。
---

# CET、PAC/BTI 与 JOP/COP/BROP 实战

> **适用版本**: x86-64 CET（Linux 5.18+/Windows 10+）、ARMv8.3 PAC、ARMv8.5 BTI；工具以 ROPgadget/Ropper/pwntools 当前版为准
> **最后更新**: 2026-11-29
> **覆盖**: SHSTK/IBT、PAC/BTI、JOP/COP dispatcher、BROP、ret2dlresolve/SROP 在 gadget 稀缺场景的应用、决策表与验证方法
> **参考**: 见文末「参考来源」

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

- `readelf -n chall` 的 GNU property 出现 `x86 feature: IBT, SHSTK`，或反汇编函数入口成片 `endbr64`。
- AArch64 二进制入口是 `paciasp`、返回是 `autiasp`/`retaa`，或函数开头有 `bti c`：PAC/BTI 开启。
- 崩溃不是普通 SIGSEGV，而是 `Control Protection Fault`（Linux dmesg）或 Windows `c0000409` 子码 `0x39`（Shadow stack violation）。
- `ROPgadget` 几乎找不到可用 `pop rdi; ret`，但二进制里有大量 `jmp qword ptr [reg]`/`call [reg]`：考虑 JOP/COP。
- 题目只给远程地址、无附件，服务每次连接地址不变：BROP 的典型场景。

### 5 分钟检查清单

```bash
readelf -n ./chall | sed -n '/GNU_PROPERTY/,+4p'
readelf -h ./chall | grep -E 'Machine|Type'
objdump -d ./chall | grep -c endbr64
objdump -d ./chall | grep -E 'paciasp|autiasp|bti' | head
ROPgadget --binary ./chall --only 'pop|ret' | head
ropper --file ./chall --type jop --inst-count 6 | head
```

### 现象与推断

| 现象 | 推断 | 下一步 |
|---|---|---|
| 大量 endbr64，ret 链仍能打通 | IBT 开、SHSTK 可能未启用 | 确认是否只启 IBT；ret 不受 IBT 限制 |
| 改返回地址后必崩，栈上原值正常 | 影子栈启用 | 放弃改 ret，转 JOP/COP 或数据-only |
| `endbr64` 处崩溃 | 间接跳转目标不以 endbr 开头 | 给每个 indirect 目标加 endbr 或换合法入口 |
| `paciasp`/`autiasp` 成对 | PAC 开启 | 不能伪造返回地址；找签名 gadget/重用 |
| 函数入口 `bti c` | BTI 开启 | 间接 call 目标需 `bti c/jc`，jmp 需 `bti j` |
| 远程无附件、每次 fork | BROP 可行 | 先找 stop gadget，再找 PLT/write |
| 有 `syscall; ret` 且可写内存 | SROP 可行 | 构造 sigreturn frame，注意影子栈校验 |

## 核心知识点

### 1. Intel CET：SHSTK 与 IBT

- CET 是两个独立机制：SHSTK 保护返回地址，IBT 限制间接 `jmp`/`call` 的目标。
- CPUID leaf 7：`ECX[7]` = SHSTK，`EDX[20]` = IBT；用户态还要 OS 在 `XCR0`/`CR4` 与进程属性里启用，二进制带 property 不等于运行时一定开。
- IBT：间接 `jmp`/`call` 目标必须以 `endbr64`（`F3 0F 1E FA`）或 `endbr32`（`F3 0F 1E FB`）开头，否则 `#CP`；非 CET CPU 把 endbr 当 NOP，因此同一二进制可兼容。
- SHSTK：`RET` 时把栈上的返回地址与影子栈顶比较，不等就 `#CP`（Linux 通常表现为 SIGSEGV，Windows 为 `c0000409/0x39`）；`call`/`jmp` 不检查影子栈。
- 影子栈由 `INCSSP/RDSSP/WRSS/SAVEPREVSSP` 等指令维护，普通写内存改不了，需 `WRSS` 特权。
- 编译：GCC/Clang `-fcf-protection=full`（或 `branch,return`）生成 endbr 与 `rdssp` 序言；`-mshstk` 提供 intrinsics。检查 `readelf -n` 与运行时配置，不能只看编译选项。

### 2. ARM PAC 与 BTI

- PAC：对指针加认证码。AArch64 用 `PACIA/PACIB/PACDA/PACDB/PACGA` 签名，`AUTIA/AUTIB/AUTDA/AUTDB/AUTGA` 验证；函数序言常见 `paciasp`（用 SP 作 modifier），返回前 `autiasp` 或 `retaa`。
- 密钥：`APIA/APIB` 指令密钥、`APDA/APDB` 数据密钥、`APGA` 通用密钥；由内核/固件初始化，用户态不能直接读。
- PAC 位宽由 VA 大小决定：内核文档给的是 `55 - VA_BITS`（48-bit VA 约 7 位，52-bit 约 3 位）；位数少意味着可暴力，但每次尝试都可能崩进程。
- `XPACLRI`/`XPACI` 可去除认证码但不验证；攻击者若能让程序对伪造指针执行 `autiasp`，认证失败会崩，而不是跳转。
- BTI：在 guarded 页上，间接分支目标必须是对应类型的 `BTI c`（call）、`BTI j`（jump）、`BTI jc`（两者）；否则 `#CP`。`BTI` 只检查目标指令，不验证调用者。
- PAC/BTI 可单独启用；`readelf -n` 的 `AArch64 feature: BTI, PAC` 与运行时 HWCAP（`HWCAP_PACA/PACG`）都要看。

### 3. JOP/COP：dispatcher 链

- JOP 不靠 `ret`，而靠一个 dispatcher gadget 反复从表/寄存器取下一个 gadget 地址并跳转；每个 gadget 结尾 `jmp dispatcher`。因此不改返回地址，SHSTK 不触发。
- 典型 dispatcher：`mov rax, [rbx]; jmp qword ptr [rax+8]`、`add rbx, 8; jmp qword ptr [rbx-8]`；具体指令因二进制而异，用 `ropper --type jop` 找。
- COP 用 `call [reg]` 而不是 `jmp`：`call` 会压返回地址，若不清理会很快把栈打穿；需要 dispatcher 配合 `add rsp, 8` 或 pivot。
- 约束：所有间接目标都要满足 IBT（以 endbr 开头）；没有 endbr 时用 `endbr64` + `jmp reg` 的 thunk。
- 寄存器调度：JOP 链通常固定一两个寄存器做“虚拟 PC”，其余寄存器放参数；在进入链前用一次 ROP/栈溢出设置这些寄存器。
- 与 SHSTK 的关系：JOP/COP 不修改返回地址，能绕过 SHSTK；但仍受 IBT/CFG 约束。Windows 的 COOP 就是“伪造对象 + CFG 合法 vfgadget”。

### 4. BROP：无二进制盲利用

- BROP（Blind ROP）假设：服务 fork 后地址空间不变、无 PIE/ASLR 或每次相同、崩溃可观察、服务可重启；攻击者只能通过网络观察“连接断开/挂起/返回数据”。
- 基本构件：stop gadget（返回后进入无限循环/阻塞，连接保持），probe gadget（崩溃 vs 挂起可区分），PLT 表，`pop rdi; ret` 类传参 gadget，`write`/`puts` 泄漏，最后 ROP。
- 流程：先找 stop（扫描返回地址，连接不崩）；再找 `pop rdi; ret`（用“跳到 stop 前后行为”做 oracle）；再找 PLT（逐个试 call 目标，观察是否输出）；用 write 泄漏 GOT/内存；最后按常规 ROP。
- 现代限制：ASLR/PIE 让 BROP 基本失效；CTF 里常故意关 ASLR 或给固定基址。
- BROP 的“ret”仍会被 SHSTK 拦；若目标开 CET，BROP 只能用于找 IBT 合法入口/JOP，不再是纯 ret 链。

### 5. gadget 稀缺时的替代路线

- **ret2dlresolve**：不需要 libc 泄露，伪造 `Elf64_Rela`/`Elf64_Sym`/字符串，调用 PLT0 让动态链接器解析 `system`；需要可写内存、已知 PLT0 与 `read`  gadget。pwntools 的 `Ret2dlresolvePayload` 可自动布局，但 `dlresolve.unreliable` 要检查。
- **SROP**：用 `syscall; ret` + `rax=15`（`rt_sigreturn`）恢复一整套寄存器（含 `rip`、`rsp`），只需一个 syscall gadget和可写栈。CET 下 `rt_sigreturn` 直接设置 `rip`，是否校验影子栈取决于内核实现，必须实测，不能默认绕过。
- **ret2csu**：x86-64 用 `__libc_csu_init` 的 `pop rbx/rbp/r12-r15; call [r12+rbx*8]` 调函数，适合无 `pop rdi` 时传参；仍需 ret。
- **数据-only**：改函数指针表、长度字段、权限位，不碰控制流；对 CET/CFG 最稳。


### 6. 决策表

| 条件 | 首选 | 备选 | 备注 |
|---|---|---|---|
| 无 CET/PAC，ret gadget 足够 | ROP | ret2csu | 最稳、工具最全 |
| 仅 IBT，SHSTK 未启 | ROP（ret 不受 IBT 限制） | JOP | 确认影子栈真的没开 |
| SHSTK 开，IBT 开 | JOP/COP + endbr 入口 | 数据-only | 不要改返回地址 |
| ARM PAC 开 | 重用已签名指针/签名 gadget | 数据-only、JOP | 伪造指针会被 autiasp 拦 |
| ARM BTI 开 | 以 `bti c/j` 开头的目标 | JOP with bti j | 间接 call/jmp 分开选 |
| 无二进制、地址固定、fork | BROP | 盲 JOP | 先找 stop，再找 PLT |
| 只有一个 syscall gadget | SROP | 直接 execve | 注意影子栈校验 |

## 攻击链与解题流程

### Step 1：确认到底开了什么

```bash
readelf -n ./chall
readelf -h ./chall | grep Type
objdump -d ./chall | grep -c endbr64
objdump -d ./chall | grep -c paciasp
```

前提：有二进制；失败分支：stripped/无 property，改用运行时崩溃特征（dmesg、Windows 事件、QEMU CET 插件日志）判断。

### Step 2：选路线并找入口

```bash
ROPgadget --binary chall --only 'pop|ret' > rop.txt
ropper --file chall --type jop --inst-count 6 > jop.txt
ROPgadget --binary chall --only 'syscall' 
```

- 若 `rop.txt` 为空或 ret 链一试就崩，转 JOP/COP。
- 若目标是 ARM，先看 `bti`/`paciasp`，再决定是否重用签名指针。

### Step 3：搭 JOP dispatcher 链

```python
from pwn import *
context.arch = 'amd64'
# 以下地址均为占位，必须按目标二进制替换
DISPATCHER = 0x401100   # mov rax,[rbx]; jmp [rax+8]
END_BR     = 0x401200   # endbr64; jmp rbx 之类的 thunk
WRITE_PLT  = 0x401030
POP_RBX    = 0x401300   # 进入链前用栈设置 rbx

chain  = b'A'*offset
chain += p64(POP_RBX) + p64(table_addr)
chain += p64(DISPATCHER)
# table 内每项: [gadget_addr, next_table_ptr]
```

前提：有一次栈溢出/寄存器控制；失败分支：dispatcher 找不到，改找 `call [reg]` 的 COP dispatcher，或直接用 `endbr64` thunk + `jmp`。

### Step 4：BROP 扫描（无二进制）

```python
def probe(addr, payload=b''):
    io = remote(host, port)
    io.send(b'A'*offset + p64(addr) + payload)
    try:
        data = io.recv(timeout=1)
        return 'data', data
    except EOFError:
        return 'crash', b''
    finally:
        io.close()
```

- 先找 stop：返回地址指向“无限循环/阻塞”代码，连接不崩。
- 再找 `pop rdi; ret`：用 stop 作为“成功”信号，扫描 gadget。
- 再找 PLT：逐个试 `write`/`puts`，观察是否回显；失败分支：服务不 fork，扫描会打断服务，需重启脚本。

### Step 5：ret2dlresolve / SROP

```python
# ret2dlresolve（pwntools）
dl = Ret2dlresolvePayload(elf, symbol='system', args=['/bin/sh'])
rop.read(0, dl.data_addr)
rop.ret2dlresolve(dl)
```

```python
# SROP
frame = SigreturnFrame()
frame.rax = 59
frame.rdi = binsh
frame.rsi = 0
frame.rdx = 0
frame.rip = syscall_ret
payload = b'A'*off + p64(syscall_ret) + p64(15) + bytes(frame)
```

前提：有 `syscall; ret` 与可写内存；失败分支：SROP 被影子栈拦，改 JOP 或数据-only。

### Step 6：验证

- 在 QEMU CET 插件/真实 CET 机器上跑，确认失败点：`endbr` 缺失、影子栈不匹配、PAC 认证失败。
- 用 `gdb` 看 `ssp`、`rip`、`x/i $rip`；Windows 看 `c0000409` 子码。
- 失败分支：本地通过、远程失败，检查目标是否真的启用 CET（发行版/内核/进程配置差异）。

## 常见变体与绕过

- **只开 IBT**：ret 链照常；JOP 目标必须 endbr；可用 `endbr64` + `jmp rax` 的 thunk 做“合法入口”。
- **只开 SHSTK**：ret 链失效；JOP/COP 可用；SROP 是否可用需实测。
- **Windows CFG/COOP**：CET 目前主要落 SHSTK，IBT 未全面实现；用伪造对象 + vfgadget，调用链不碰返回地址（见 offsec 的 Looper/Invoker）。
- **ARM PAC 暴力**：PAC 位宽小（48-bit VA 约 7 位）时可尝试 2^7 次，但错误即崩，需 fork 重启。
- **PAC 签名 gadget**：若程序对攻击者可控指针调用 `paciasp` 后再 `autiasp`，可借合法签名；需要找“签名后不解引用”的路径。
- **BTI 绕过**：找以 `bti j`/`bti c` 开头的 dispatcher，或跳到 `bti` 后的指令；数据-only 不受 BTI 限制。
- **QEMU 仿真**：普通 QEMU 不模拟 CET，需 CET 插件（`-plugin libcet.so,mode=user,ibt=on,ss=on`），否则误判成功。

## 工具与脚本模板

### 属性与 gadget

```bash
readelf -n chall
ROPgadget --binary chall --only 'pop|ret|jmp|call'
ropper --file chall --type jop --inst-count 6
ropper --file chall --type rop --chain execve
```

### pwntools 检查

```python
from pwn import *
e = ELF('./chall', checksec=False)
print(e.checksec())
rop = ROP(e)
print(rop.gadgets)
```

### gdb 观察 CET

```text
(gdb) p/x $ssp
(gdb) x/i $rip
(gdb) info registers rip rsp
# Windows
0:000> .exr -1
0:000> r
```

## 易错点与验证

| 易错点 | 现象 | 如何确认假设 |
|---|---|---|
| 看到 endbr 就认为 SHSTK 开 | ret 链仍可用 | 分别查 CPUID/运行时；IBT 与 SHSTK 独立 |
| 认为 IBT 检查 ret | 改 ret 后崩就归因 IBT | IBT 只管间接 jmp/call；ret 由 SHSTK 管 |
| JOP 目标没 endbr | 一跳就 `#CP` | 每个间接目标检查首字节 `f3 0f 1e fa` |
| PAC 伪造指针 | `autiasp` 处崩 | 认证失败是崩溃，不是跳转 |
| BROP 在 ASLR 下硬扫 | 命中率 0 | 确认 fork 后地址是否固定 |
| SROP 默认绕过 CET | 远程崩 | 在目标内核实测 `rt_sigreturn` 行为 |

## 进阶方向

- COOP 对象伪造：把 vtable/函数指针换成 CFG 合法目标，构造 Looper/Invoker 链。
- PAC 签名 oracle：寻找“签名后存储/返回”的代码路径，重用合法签名指针。
- 内核 CET：`CONFIG_X86_CET`、用户态影子栈与信号帧；内核 JOP 与 `entry_SYSCALL_64` 的 endbr 约束。

## 参考来源

- [Intel CET Bypass（QEMU CET 插件与实验）](https://www.cubeyond.net/volume/1/intel-cet-bypass/) — 访问于 2026-11-29
- [Bypassing Intel CET with Counterfeit Objects](https://www.offsec.com/blog/bypassing-intel-cet-with-counterfeit-objects/) — 访问于 2026-11-29
- [ARM64 Pointer Authentication（内核文档）](https://docs.kernel.org/arch/arm64/pointer-authentication.html) — 访问于 2026-11-29
- [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) — 访问于 2026-11-29
- [Ropper](https://github.com/sashs/Ropper) — 访问于 2026-11-29
- [pwntools ret2dlresolve](https://docs.pwntools.com/en/stable/rop/ret2dlresolve.html) — 访问于 2026-11-29
- [QEMU user-mode](https://www.qemu.org/docs/master/user/main.html) — 访问于 2026-11-29
