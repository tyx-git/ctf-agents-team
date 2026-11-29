---
title: CTF Reverse - Patch、Keygen 与符号执行
categories: ["reverse"]
topics:
  - patching
  - keygen
  - angr
  - z3
  - constraint solving
  - anti-debug
  - integrity check
signals:
  - keygen
  - patch
  - angr
  - z3
  - checksum
  - crc
  - anti-debug
  - license
load_when: 题目要求绕过校验、生成注册码/key、修复被篡改的二进制，或需要从校验逻辑提取约束求解输入。
---

# CTF Reverse - Patch、Keygen 与符号执行

> **适用版本**: x86-64/ARM64 Linux/Windows 二进制，angr 9.x，z3 4.12–4.13，radare2 5.x，LIEF 0.14
> **最后更新**: 2026-11-28
> **覆盖**: 静态 patch、CRC/校验和修复、keygen 约束提取、angr 符号执行、z3 建模、反调试对抗
> **参考**: angr, z3, radare2, Ghidra, LIEF, Keystone

---

## Table of Contents
- [识别与 Triage](#识别与-triage)
- [核心知识点](#核心知识点)
  - [Patch 的层次](#patch-的层次)
  - [校验和与完整性](#校验和与完整性)
  - [Keygen 的两种路线](#keygen-的两种路线)
  - [angr 符号执行](#angr-符号执行)
  - [z3 建模](#z3-建模)
  - [反调试与反 patch](#反调试与反-patch)
  - [修复被破坏的二进制](#修复被破坏的二进制)
- [攻击链与解题流程](#攻击链与解题流程)
- [常见变体与绕过](#常见变体与绕过)
- [工具与脚本模板](#工具与脚本模板)
- [易错点与验证](#易错点与验证)
- [进阶方向](#进阶方向)
- [参考来源](#参考来源)

---

## 识别与 Triage

这三类题共享一个目标：**改变程序行为**。Patch 是“改二进制”，keygen 是“算出让校验通过的输入”，符号执行是“自动找输入”。先判断题目要什么：要 flag（通常是输入通过校验后打印）、要 key（注册码）、还是要修好一个坏文件。

五分钟内做完：

1. 跑程序看提示：输入 flag？还是“license invalid”？
2. 找校验函数：`strcmp`/`memcmp`/自定义循环；交叉引用错误字符串。
3. 看是否有反调试/反 patch：`ptrace`、`IsDebuggerPresent`、CRC 自校验。
4. 判断能否直接 patch（改跳转/返回值）绕过。
5. 若校验复杂（多轮变换），考虑 angr/z3。

| 现象 | 推断 | 下一步 |
|---|---|---|
| `strcmp` 直接比 | 简单校验 | 读常量得 flag，或 patch |
| 逐字符循环 + 变换 | 需逆算法 | keygen 或 z3 |
| 多处 `ptrace` | 反调试 | patch/hook |
| 启动时算 CRC | 自校验 | 修 CRC 或跳过 |
| 输入长度固定 + 多分支 | 符号执行合适 | angr |
| 文件打不开/头损坏 | 需修复 | 按格式补头 |

## 核心知识点

### Patch 的层次

| 层次 | 方法 | 工具 |
|---|---|---|
| 指令级 | 改 `jz`→`jnz`、`call`→`nop` | r2/Ghidra/IDA/hex |
| 函数级 | 直接 `ret`/返回 1 | 同上 |
| 导入级 | 改 IAT/GOT 指向自己的函数 | LIEF/PE 编辑器 |
| 运行时 | `LD_PRELOAD`/hook | Frida/Detours |
| 源码级 | 有源码时改源代码 | 编译器 |

原则：**改最小、可验证**。改完立即跑，确认没有崩溃/校验未过。

### 校验和与完整性

很多题会自校验：启动时对 `.text` 算 CRC32/MD5，与硬编码值比较，不一致就退出。Patch 后必须处理：

1. 找到校验函数与存储的期望值；
2. 改期望值（如果校验值是常量）；
3. 或 patch 校验函数直接返回成功；
4. 或重算 CRC 写回（注意大小端与覆盖范围）。

PE 还有 `CheckSum` 字段（可选），部分加载器会校验；ELF 一般没有。

### Keygen 的两种路线

- **逆算法**：读懂变换（异或/置换/矩阵/哈希），反向计算输入。适合线性、可逆变换。
- **约束求解**：把校验写成约束（`z3`/`angr`），让求解器找满足的输入。适合分支多、非线性但可表达的逻辑。

选路线：先试逆算法（更快、更可控），卡住再上求解器。

### angr 符号执行

angr 把输入符号化，探索到目标地址（打印成功）的路径，自动求解输入。基本流程：

```python
import angr, claripy

p = angr.Project('./chall', auto_load_libs=False)
flag = claripy.BVS('flag', 8 * 32)
state = p.factory.entry_state(stdin=flag)
simgr = p.factory.simulation_manager(state)
simgr.explore(find=0x401234, avoid=0x401250)
print(simgr.found[0].posix.dumps(0))
```

要点：

- **find/avoid**：用成功/失败分支地址；不知道地址就用字符串引用找。
- **输入长度**：`BVS` 的位数要匹配；长度不定时用 `BVS` 数组或 `claripy` 约束。
- **路径爆炸**：加 `avoid`、限制 `max_steps`、用 `veritesting`。
- **库函数**：`auto_load_libs=False` 减少噪声；必要时用 `SimProcedure` 替换 `strcmp`。
- **hook**：`p.hook(addr, hook_func)` 跳过反调试/复杂函数。

angr 对“逐字符校验”最有效；对哈希/加密（不可逆）会失败，需要换思路。

### z3 建模

当逻辑能写成算术/位运算约束时，z3 比 angr 更轻：

```python
from z3 import *

flag = [BitVec(f'c{i}', 8) for i in range(32)]
s = Solver()
for c in flag:
    s.add(c >= 0x20, c <= 0x7e)
# 逐字符约束，例如 (flag[i] ^ 0x5a) == target[i]
s.add([flag[i] ^ 0x5a == t for i, t in enumerate(target)])
if s.check() == sat:
    print(bytes(s.model()[c].as_long() for c in flag))
```

技巧：位运算用 `BitVec`，算术用 `Int`；数组/循环展开成逐元素约束；不可逆操作用查表建模。

### 反调试与反 patch

| 手段 | 绕过 |
|---|---|
| `ptrace(PTRACE_TRACEME)` | patch 返回值，或 `LD_PRELOAD` hook |
| `IsDebuggerPresent` | 改 PEB/返回值 |
| 时间差检测 | hook `clock_gettime`/`rdtsc` |
| 父进程检测 | 改 `getppid` |
| 硬件断点检测 | 避免用硬件断点 |
| 代码段 CRC | 修 CRC 或 patch 校验 |
| `mprotect` 自修改 | 断在解密后 dump |

### 修复被破坏的二进制

题目可能给“头被改/段被删/CRC 错”的文件。步骤：

1. 识别格式（PE/ELF/PNG/ZIP）；
2. 对照规范补头（`e_magic`、`MZ`、`\x89PNG`）；
3. 修大小/偏移字段；
4. 重算校验和；
5. 用格式工具验证（`readelf`、`pefile`、`pngcheck`）。

## 攻击链与解题流程

### Step 1：明确目标

跑程序，确认要 flag、key 还是修复文件；记录成功/失败输出。

### Step 2：定位校验

`strings` 找提示 → 交叉引用 → 反编译校验函数。记录关键地址与分支。

### Step 3：判断复杂度

线性变换 → 逆算法；多分支/约束 → angr/z3；简单比较 → 直接读常量或 patch。

### Step 4：求解或 patch

- patch：改跳转/返回值，跑通；
- keygen：写脚本重算；
- angr：设 find/avoid，求解；
- z3：建模，求解。

### Step 5：处理保护

反调试先绕过；自校验先修 CRC 或 patch 校验函数。

### Step 6：验证

本地跑通，远程提交；patch 后的二进制要确认没有破坏其他逻辑。

## 常见变体与绕过

- **多阶段校验**：每阶段输出下一阶段输入，逐段解。
- **输入编码**：hex/base64 后再校验，先解码。
- **虚拟机/混淆**：先还原 ISA（见 `knowledge/reverse-obfuscation-vm.md`）。
- **浮点校验**：z3 的 `FP` 或按位建模。
- **哈希校验**：不可逆，只能找碰撞/弱哈希或 patch。
- **时间/license 过期**：patch 时间比较。

## 工具与脚本模板

```bash
# 1. 定位与 patch（r2）
r2 -A ./chall
# afl; s sym.check; pdf; wa nop; wa jmp 0x...
r2 -w -q -c "s 0x401234; wa ret" ./chall
```

```python
# 2. LIEF 改 PE/ELF 导入或入口
import lief
b = lief.parse('chall.exe')
b.optional_header.address_of_entry_point = 0x1234
b.write('patched.exe')
```

```python
# 3. angr 模板
import angr, claripy
p = angr.Project('./chall', auto_load_libs=False)
inp = claripy.BVS('inp', 8 * 24)
st = p.factory.entry_state(stdin=inp)
for c in inp.chop(8):
    st.solver.add(c >= 0x20, c <= 0x7e)
sm = p.factory.simulation_manager(st)
sm.explore(find=0x401200, avoid=0x401260)
print(sm.found[0].posix.dumps(0) if sm.found else 'not found')
```

```python
# 4. z3 模板
from z3 import *
x = [BitVec(f'x{i}', 8) for i in range(16)]
s = Solver()
s.add([x[i] ^ 0x33 == t[i] for i in range(16)])
print(s.check(), s.model() if s.check() == sat else '')
```

## 易错点与验证

| 现象 | 原因 | 处理 |
|---|---|---|
| patch 后崩溃 | 改了指令长度/对齐 | 用等长指令或跳板 |
| patch 后仍失败 | 自校验/多处校验 | 搜全部校验点 |
| angr 找不到 | find 地址错/路径爆炸 | 用字符串定位，加 avoid |
| angr 超时 | 输入太长/循环多 | 缩短输入/分字符求解 |
| z3 建模错 | 有符号/无符号混淆 | 用 `BitVec` 明确位宽 |
| CRC 修完仍失败 | 覆盖范围/字节序错 | 对照校验函数确认 |
| 反调试绕过无效 | 多处检测 | 全 patch 或 hook |

验证：求解结果必须让原程序输出成功；patch 后用 `diff` 确认只改了目标字节。

## 进阶方向

- angr 的 veritesting/Decompiler 加速。
- 用 Triton/Miasm 做符号执行。
- 自动化 keygen：从反编译 IR 提取约束。
- 反 patch 的自修改代码与完整性保护。
- 二进制重写（LIEF/Keystone）做无源码修复。

## 参考来源

- [angr](https://github.com/angr/angr) — 访问于 2026-11-28
- [z3](https://github.com/Z3Prover/z3) — 访问于 2026-11-28
- [radare2](https://github.com/radareorg/radare2) — 访问于 2026-11-28
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — 访问于 2026-11-28
- [LIEF](https://github.com/lief-project/LIEF) — 访问于 2026-11-28
- [Keystone](https://github.com/keystone-engine/keystone) — 访问于 2026-11-28
- [Capstone](https://github.com/capstone-engine/capstone) — 访问于 2026-11-28
- [ctf-wiki 逆向](https://ctf-wiki.org/reverse/introduction/) — 访问于 2026-11-28
