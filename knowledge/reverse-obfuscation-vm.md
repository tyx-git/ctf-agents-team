---
title: CTF Reverse - 混淆、虚拟机保护与脱壳
categories:
  - reverse
topics:
  - obfuscation
  - control flow flattening
  - virtual machine protection
  - self-modifying code
  - unpacking
  - IDAPython
signals:
  - ollvm
  - control flow flattening
  - junk code
  - string encryption
  - self-modifying code
  - vm handler
  - packer
  - upx
  - opaque predicate
load_when: 样本函数巨大、控制流呈分发器结构、字符串不可见或代码在运行时改写，需要去平坦化、脱壳、还原 VM handler 或编写反混淆脚本。
---

# CTF Reverse - 混淆、虚拟机保护与脱壳

> **适用版本**: IDA Pro 9.x, Ghidra 11.x, angr 9.x, Unicorn 2.x, UPX 4.x, Python 3.10+
> **最后更新**: 2026-11-28
> **覆盖**: 控制流平坦化、花指令、字符串加密、SMC、VM 保护、壳与 OEP、OLLVM、IDAPython 去混淆
> **参考**: ctf-wiki 混淆与 VM 章节, OLLVM 仓库, UPX, Unicorn, miasm, Triton

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [OLLVM 四类变换](#ollvm-四类变换)
  - [控制流平坦化](#控制流平坦化)
  - [花指令](#花指令)
  - [字符串加密](#字符串加密)
  - [SMC 自修改代码](#smc-自修改代码)
  - [虚拟机保护](#虚拟机保护)
  - [壳与脱壳](#壳与脱壳)
- [攻击链与解题流程](#攻击链与解题流程)
  - [Step 1：确认混淆类型](#step-1确认混淆类型)
  - [Step 2：静态去花与修函数](#step-2静态去花与修函数)
  - [Step 3：脱壳与内存 dump](#step-3脱壳与内存-dump)
  - [Step 4：拆分发器与 handler](#step-4拆分发器与-handler)
  - [Step 5：还原字节码](#step-5还原字节码)
  - [Step 6：验证与脚本化](#step-6验证与脚本化)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

混淆识别的核心是"找不自然"：函数异常大、基本块之间没有正常的前驱后继、字符串区几乎为空、代码段熵偏高、导入表只有 `mprotect`/`VirtualProtect`。先用下表定性，再决定投入哪种分析。

| 观察点 | 命令/方法 | 典型结论 |
|--------|-----------|----------|
| 段熵 | `binwalk -E`、`rabin2 -S` | `.text` 熵高且可写 → SMC 或壳；`.data` 高熵 → 加密字节码/字符串 |
| 函数规模 | IDA 函数列表按大小排序 | 单函数数万字节且 `while(1)+switch` → 平坦化 |
| 字符串 | `strings -n 6` 数量 | 几乎为空 → 字符串加密或 API hashing |
| 导入表 | `rabin2 -i` | 只有 `mprotect`/`VirtualProtect`/`mmap` → 自解密或壳 |
| 控制流 | IDA 图形视图 | 大量块汇入同一分发块，块尾写同一变量 → CFF |
| 花指令 | 反汇编出现 `jmp +1`、`call $+5` | 反汇编错位，函数边界被污染 |
| 段名 | `readelf -SW` | `UPX0`/`UPX1`、`.aspack`、异常短段 → 已知壳 |

```bash
rabin2 -S ./chall          # 段大小、权限、熵
rabin2 -i ./chall          # 导入表
upx -l ./chall 2>/dev/null # 是否 UPX
python3 -c "import lief; b=lief.parse('./chall'); print([(s.name, s.entropy) for s in b.sections])"
```

Triage 产出应是一句判断："这是 OLLVM 平坦化 + 字符串加密，无壳"，或"这是自定义 VM，dispatcher 在 0x40A120，handler 表在 0x40C000"，或"UPX 变体，OEP 需要手动找"。判断错了后面全白做，所以宁可多花十分钟验证。

## 核心知识点

### OLLVM 四类变换

OLLVM 在 LLVM IR 层插入四类 pass，编译出的二进制有稳定的结构特征：

| Pass | 作用 | 识别特征 |
|------|------|----------|
| `-fla` | 控制流平坦化，把所有基本块塞进一个 switch 分发器 | 入口设置状态变量，循环 `switch(state)`，块尾更新 state |
| `-bcf` | 虚假控制流，用不透明谓词制造永不执行的分支 | 条件恒真/恒假，两个分支跳向同一目标 |
| `-sub` | 指令替换，把简单运算改写成等价复杂形式 | `a+b` → `a-(-b)`、`a^b` → `(a\|b)-(a&b)`、`a+b` → `(a^b)+2*(a&b)` |
| `-split` | 基本块拆分 | 大量只含一两条指令的块，靠 `jmp` 串联 |

`-bcf` 的不透明谓词常写成 `(x*(x+1)) % 2 == 0`、`(y*y) >= 0`，编译器无法证明但数学上恒真。识别后直接把条件改成恒真或 NOP 掉假分支即可，不必求值。

`-sub` 会让常量特征消失，但运算的代数结构还在：看到 `(a|b)-(a&b)` 就还原成 `a^b`，看到 `(a^b)+2*(a&b)` 还原成 `a+b`。写脚本在 ctree 上做模式匹配比手工快，模板见后文。

### 控制流平坦化

典型结构是"入口块 → 分发器 → 真实块 → 回分发器"：

```c
state = 0x1A2B;
while (1) {
    switch (state) {
    case 0x1A2B: /* block A */ state = 0x3C4D; break;
    case 0x3C4D: /* block B */ state = 0x5E6F; break;
    case 0x5E6F: return check(buf);
    }
}
```

还原的关键是拿到 `(block, next_state)` 映射。三条路径：

1. **静态收集**：分发器里每个 `case` 对应一个块地址；每个块尾部对 state 变量的赋值就是出边。把两者拼起来即可重建 CFG。
2. **动态 trace**：在分发器入口记录 state，运行一遍合法输入，得到真实执行序列。只能覆盖走到的路径，适合配合约束求解。
3. **符号执行**：把 state 变量符号化，让 angr 直接探索到目标分支，绕开平坦化。状态空间大时配合 Veritesting 与 `find/avoid`。

现代变体会对 state 做编码：`state = real_state ^ 0xDEADBEEF`，或每轮 `state = state * 3 + 7`。此时静态常量对不上，但"块尾写入 → 分发器读取"的数据流不变，仍可按块尾表达式建立映射；实在解不出就退回动态 trace。

去平坦化不是必须"还原成源码"才算成功。能把 30 个真实块按执行顺序排出来、看懂算法，就已经够了；写 writeup 时用 mermaid 画一张真实 CFG 比贴 IDA 截图更清楚。

### 花指令

花指令的目标是让反汇编器错位，产生"看起来是代码、实际不执行"的字节。常见形态：

| 花指令 | 字节特征 | 反汇编表现 |
|--------|----------|------------|
| 跳进指令中间 | `EB 01`、`74 01` 后跟垃圾字节 | 后续指令从中间被切开 |
| `call $+5` 取 EIP | `E8 00 00 00 00` 后 `pop reg` | 反编译器把 call 当函数调用 |
| 恒真分支 | `xor eax,eax; jz +5` | 死代码被当正常块 |
| `pushf/popf` | `9C`/`9D` 包裹垃圾 | 标志位保存，干扰数据流 |
| 无效前缀 | `66 66 66 90` 等 | 反汇编长度判断出错 |
| 重叠指令 | 同一字节被两条指令解码 | 函数内出现非法 `sp` 分析 |

处理流程：`U` 取消定义 → 从真实入口重新 `C` 转代码 → `Alt+K` 修栈指针 → `P` 重建函数。批量时写脚本扫描"条件跳转目标落在下一条指令内部"的模式，先标黄再人工确认。

```python
# IDAPython: 找跳到指令内部的条件跳转（花指令常见签名）
import idautils, idc, ida_funcs
for fea in idautils.Functions():
    f = ida_funcs.get_func(fea)
    if not f:
        continue
    for h in idautils.Heads(f.start_ea, f.end_ea):
        if idc.print_insn_mnem(h).startswith("j"):
            tgt = idc.get_operand_value(h, 0)
            nxt = idc.next_head(h)
            if tgt != idc.BADADDR and nxt < tgt <= nxt + 2:
                print(f"{h:#x} {idc.GetDisasm(h)} -> {tgt:#x}")
```

另一种思路是"只信执行过的字节"：用 Unicorn 跑一遍，记录 `UC_HOOK_CODE` 触发的地址，把未执行的字节全部标成数据。这比逐个判断花指令更彻底，尤其适合花指令密集的入口段。

### 字符串加密

字符串加密的三种常见实现：

- **逐字符 XOR**：`for (i=0; i<n; i++) buf[i] ^= key[i % k];`，密钥可能是一个常量字节或一段 key 数组。
- **栈上拼串**：`mov qword [rbp-20h], 'gnp.'` 一类立即数写入，运行时才组成完整字符串，`strings` 完全看不到。
- **整块加密**：`.data` 里一段高熵 blob，启动时用 RC4/AES/TEA 解密，密钥由常量或输入派生。

定位方法：找 `.data`/`.rodata` 的高熵区间，看谁引用它；在解密循环的出口下断，dump 目标缓冲区；若程序有反调试，改用 Unicorn 模拟解密循环。API hashing（djb2/FNV）会把导入表也抹掉，此时只能从调用点反推函数用途。

### SMC 自修改代码

SMC 的代码在运行时改写自身，静态看到的永远是加密态。识别信号：`.text` 可写（`readelf -lW` 看 `W` 权限）、调用 `mprotect`/`VirtualProtect`、对代码段地址的写操作、入口处一段与后续逻辑风格不一致的 stub。

```c
mprotect(page, 0x1000, PROT_READ | PROT_WRITE | PROT_EXEC);
for (i = 0; i < n; i++) code[i] ^= key[i % 16];
((void (*)(void))code)();
```

处理方式：在 `mprotect` 返回处、解密循环结束后各下一次断点，dump 整页；或在 Unicorn 里模拟 stub，把写内存的 hook 记录下来，结束后导出。注意有些样本会分多段解密、解密后擦除密钥、甚至重新加密已执行过的块，所以 dump 要趁"刚解密完"的窗口。

### 虚拟机保护

VM 保护把真实指令翻译成自定义字节码，由一个解释器循环执行。结构固定：

```
vm_entry:
  vip = bytecode; vsp = vm_stack;
dispatch:
  op = *vip++;
  handler = handlers[op];
  handler();                 // 读操作数、改 vsp/vip、执行语义
  goto dispatch;
```

分析步骤：

1. **找 dispatcher**：函数内有 `jmp [table + reg*8]` 或大 `switch`，且循环不依赖外部输入。表通常在 `.data`/`.rodata`，项数是 opcode 空间大小。
2. **dump handler 表**：把表项读成地址数组，过滤非法地址，得到 opcode → handler 映射。
3. **分类 handler**：看每个 handler 消费多少字节、操作哪个 VM 寄存器、是否读写 `vsp`、是否修改 `vip`。
4. **建语义表**：`push imm`、`pop`、`add`、`xor`、`load`、`store`、`jmp`、`jcc`、`call`、`syscall` 等。
5. **写反汇编器**：按字节码格式输出 `opcode operand` 序列，再翻译成伪代码。
6. **验证**：用同一段字节码在 Unicorn 里跑解释器，对比输出。

handler 识别技巧：统计每条 handler 内 `movzx eax, byte ptr [vip]` 的次数，就知道它消费几个立即数；看它对 `vsp` 的增减，就知道栈效应；看它是否写 `vip`，就知道是不是跳转类指令。寄存器型 VM 没有 `vsp`，而是固定的一组"虚拟寄存器"槽位，此时看它访问的偏移。

### 壳与脱壳

| 壳类型 | 识别 | 脱法 |
|--------|------|------|
| UPX | `UPX!` 魔数、`UPX0/UPX1` 段、`upx -l` 可识别 | `upx -d`；魔数被改则修回再脱 |
| ASPack/PECompact | 段名、入口在最后一个节、导入极少 | 找 OEP 后 dump + 修 IAT |
| 自定义壳 | 入口 stub 解密、`mprotect`、多次跳转 | 硬件断点 + 内存 dump |
| 商业保护 | 反调试、虚拟化、代码校验 | 组合手段，单点突破 |

OEP 的找法：入口处 `pushad` 后栈上有旧 `ESP`，`popad` 后紧跟 `jmp OEP`；或在 `VirtualProtect`/`mprotect` 返回后对新代码区下硬件执行断点；或单步跟过所有解密循环，观察第一次跳到高熵段之外。找到 OEP 后 dump 进程内存，用 Scylla 修复 IAT，再检查节表与入口点是否合理。

Linux 下同理：`mprotect` 返回后 dump `/proc/pid/mem`，或 gdb `dump binary memory`。注意 PIE 基址，dump 的是运行时地址，写回文件要减去基址。

## 攻击链与解题流程

### Step 1：确认混淆类型

```bash
binwalk -E ./chall
rabin2 -S ./chall
rabin2 -i ./chall
strings -a -n 6 ./chall | wc -l
```

看段熵、可写代码段、导入表、字符串数量。再在 IDA 里按函数大小排序：最大函数若是 `while(1)+switch` 结构，基本可判 CFF；若函数里有 `jmp [table+reg*8]` 且表项指向一批小函数，基本可判 VM。

### Step 2：静态去花与修函数

- 扫描 `jmp +1`/`call $+5` 模式，`U` 后重新 `C`。
- 修复栈指针（`Alt+K`），让 Hex-Rays 不再报 "sp-analysis failed"。
- 对不透明谓词分支直接 NOP 或反转，减少伪代码噪声。
- 对 `-sub` 的等价运算做模式替换（ctree 脚本）。
- 重建函数边界，确保没有把数据当代码。

验收：F5 能出伪代码，函数调用图不再有孤立块。

常规的符号恢复、switch 表与 patch 流程见 `knowledge/reverse-static-analysis.md`；本节只处理混淆特有的部分。

### Step 3：脱壳与内存 dump

1. 判断壳类型；UPX 先试 `upx -d`。
2. 自定义壳在入口下硬件断点，跟到 OEP。
3. OEP 处 dump 整个映像，记录基址。
4. 修复 IAT（Scylla/ImpREC），检查入口点与节权限。
5. 对 SMC 样本，在解密完成后 dump 代码页，单独保存。

dump 后先用 `strings` 与 `rabin2 -I` 复检：镜像是否完整、导入是否恢复、入口是否落在合理段。

### Step 4：拆分发器与 handler

```python
# IDAPython: dump handler 表（假设表在 0x40C000，64 项）
import ida_bytes, idc
base, n = 0x40C000, 64
for i in range(n):
    p = ida_bytes.get_qword(base + i * 8)
    if ida_bytes.is_mapped(p):
        print(f"opcode {i:#04x} -> {p:#x}  {idc.get_func_name(p)}")
```

对每个 handler 记录：消费字节数、栈效应、是否写 `vip`、是否调用原生函数。把结果填进语义表，遇到不认识的 handler 就先标记 `unknown`，跑一段真实字节码看它被触发的上下文。

### Step 5：还原字节码

按语义表写反汇编器，输出形如：

```text
0x0000  push 0x41
0x0002  load
0x0003  push 0x07
0x0005  xor
0x0006  store
0x0007  jmp 0x0000
```

再把序列翻成 Python，与输入输出对拍。若字节码经过压缩/加密，先在 VM entry 处 dump 解密后的缓冲区。

### Step 6：验证与脚本化

- 用 Unicorn 跑原始 VM 解释器，输入同一段字节码，比对寄存器/内存结果。
- 用还原出的算法独立实现一遍，对拍多组输入。
- 把去花、dump、反汇编步骤写成脚本，保证换样本可复用。
- 记录每步的地址、字节数、假设，方便复盘。

## 常见变体与绕过

- **CFF + 间接跳转表**：没有 `switch`，块尾 `jmp [table + state*8]`。按表项反查 state → 块地址，重建映射。
- **state 加密**：`state = a*state + b`，静态常量失效。动态 trace 或对更新表达式做符号求逆。
- **嵌套 VM**：外层 VM 的 handler 里再起一个解释器。先还原外层，识别内层 entry，再递归分析。
- **handler 表加密**：表在运行时解密。在 dispatcher 首次读取前下断，dump 表。
- **字节码变长编码**：操作数用 LEB128 或自定义编码，按 handler 的消费模式反推。
- **壳中壳**：UPX 外套自定义壳。先脱外层，再对内存镜像重复 Triage。
- **反调试 + 反 dump**：擦除 PE 头、篡改节大小。dump 后手动修复头，或用 `PE-sieve` 一类工具辅助。
- **商业虚拟化保护**：handler 数量大、语义混淆重，优先动态 trace 关键路径，不要试图全量还原。

## 工具与脚本模板

Unicorn 模拟 SMC stub 并导出解密后的代码段：

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_MEM_WRITE
from unicorn.x86_const import UC_X86_REG_RSP

CODE, SIZE, STACK = 0x400000, 0x200000, 0x700000
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(CODE, SIZE, 7)                  # rwx，容纳自修改
mu.mem_write(CODE, open("./packed.bin", "rb").read())
mu.mem_map(STACK, 0x10000)
mu.reg_write(UC_X86_REG_RSP, STACK + 0x8000)

hits = []
def on_write(uc, access, addr, size, value, ud):
    if CODE <= addr < CODE + SIZE:
        hits.append((addr, size))
mu.hook_add(UC_HOOK_MEM_WRITE, on_write)
mu.emu_start(CODE + 0x1000, CODE + 0x1000 + 0x800)   # stub 区间
open("dump.bin", "wb").write(mu.mem_read(CODE, SIZE))
print("writes:", len(hits), "dump saved")
```

IDAPython 收集分发器 case 与块尾状态赋值，输出边表：

```python
import idautils, idc, ida_funcs
ea = 0x401000
f = ida_funcs.get_func(ea)
edges, cases = {}, {}
for h in idautils.Heads(f.start_ea, f.end_ea):
    m = idc.print_insn_mnem(h)
    if m in ("cmp", "sub") and idc.get_operand_type(h, 1) == idc.o_imm:
        val, nxt = idc.get_operand_value(h, 1), idc.next_head(h)
        if idc.print_insn_mnem(nxt) in ("jz", "je"):
            cases[val] = idc.get_operand_value(nxt, 0)
    if m == "mov" and idc.get_operand_type(h, 1) == idc.o_imm:
        dst = idc.print_operand(h, 0)
        if "state" in dst or "var_" in dst:
            edges.setdefault(idc.get_func_attr(h, idc.FUNCATTR_START), []).append(
                (h, idc.get_operand_value(h, 1)))
print("cases:", {hex(k): hex(v) for k, v in cases.items()})
print("state writes:", len(edges))
```

angr 定位分发器（后继最多的块）并尝试直接求解：

```python
import angr
proj = angr.Project("./chall", auto_load_libs=False)
cfg = proj.analyses.CFGFast()
func = cfg.functions[0x401000]
dispatcher = max(func.blocks, key=lambda b: len(list(b.successors())))
print("dispatcher:", hex(dispatcher.addr))
simgr = proj.factory.simgr(proj.factory.entry_state())
simgr.explore(find=0x401500, avoid=0x401600)
print("found:", bool(simgr.found))
```

UPX 与常见壳的快速处理：

```bash
upx -l ./chall              # 是否可识别
upx -d ./chall -o ./chall.unpacked
python3 - <<'PY'
data = bytearray(open("./chall", "rb").read())
i = data.find(b"UPX!")
print("UPX magic at", hex(i) if i >= 0 else "not found")
PY
```

VM handler 语义统计（按 handler 内 `movzx` 次数猜操作数长度）：

```python
import idautils, idc, ida_funcs
for op in range(16):
    h = 0x40C000 + op * 8
    target = idc.get_qword(h) if hasattr(idc, "get_qword") else 0
    if not target:
        continue
    f = ida_funcs.get_func(target)
    if not f:
        continue
    n = sum(1 for ea in idautils.Heads(f.start_ea, f.end_ea)
            if idc.print_insn_mnem(ea) == "movzx")
    print(f"opcode {op:#04x} handler {target:#x} movzx={n}")
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|------|------|------|
| F5 报 "sp-analysis failed" | 花指令/栈不平衡 | `Alt+K` 修栈，`U`+`C` 重建 |
| 伪代码全是 `JUMPOUT` | 间接跳转表未识别 | 手动建表或 `Create > Switch` |
| dump 出来仍是密文 | dump 时机太早 | 断在解密循环结束/`mprotect` 返回 |
| OEP 落在壳里 | 跟错跳转 | 对新代码区下硬件执行断点 |
| UPX 脱壳失败 | 魔数/头被改 | 修回 `UPX!` 或手动 dump |
| handler 表全是无效地址 | 表在运行时解密 | 首次 dispatch 前 dump |
| 反汇编错位 | 从花指令中间开始解码 | 从真实入口重新分析 |
| 去平坦化后块顺序乱 | 只做了静态映射，忽略 state 编码 | 动态 trace 校验边表 |
| patch 后崩溃 | 自校验 CRC | 同步修 CRC 或只改内存 |

验证闭环：脱壳后镜像能独立运行 → 去花后伪代码可读 → handler 语义表能解释一段真实字节码 → 还原算法对拍通过。任一步失败，回到上一步找假设错误，不要继续叠加补丁。

## 进阶方向

- 自动化去平坦化：angr 符号执行 + 状态变量求解，或 IDA 插件（如 D810）做规则化简化。
- 指令级 IR：miasm/Triton 把 handler 提升为中间表示，做符号化与语义等价判断。
- 编译器视角：写 LLVM pass 复现 OLLVM 变换，理解其可逆边界。
- VM 逆向工程化：自动提取 handler 语义、生成字节码反汇编器、构建 CFG。
- 壳与反壳：PE-sieve 一类内存扫描、IAT 重建、异常目录修复。
- 与动态分析配合：用 Frida/Unicorn 采集 handler 执行序列，见 `knowledge/reverse-dynamic-analysis.md`。

## 参考来源

- [angr documentation](https://docs.angr.io/) — 访问于 2026-11-28
- [Unicorn Engine](https://github.com/unicorn-engine/unicorn) — 访问于 2026-11-28
- [IDAPython documentation](https://python.docs.hex-rays.com/) — 访问于 2026-11-28
- [Obfuscator-LLVM](https://github.com/obfuscator-llvm/obfuscator) — 访问于 2026-11-28
- [UPX: the Ultimate Packer for eXecutables](https://upx.github.io/) — 访问于 2026-11-28
- [D810: IDA 反混淆插件](https://github.com/joydo/d810) — 访问于 2026-11-28
- [FLOSS: FLARE Obfuscated String Solver](https://github.com/mandiant/flare-floss) — 访问于 2026-11-28
- [VMHunt: A Verifiable Approach to Partially-Virtualized Binary Code Simplification (CCS 2018)](https://dl.acm.org/doi/10.1145/3243734.3243827) — 访问于 2026-11-28
- [Triton: Dynamic Binary Analysis Framework](https://triton-library.github.io/) — 访问于 2026-11-28
- [Detect It Easy](https://github.com/horsicq/Detect-It-Easy) — 访问于 2026-11-28
- [miasm: reverse engineering framework](https://github.com/cea-sec/miasm) — 访问于 2026-11-28
