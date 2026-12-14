---
title: "CTF Pwn - ROL/ROR 与字节置换编码"
categories: ["pwn"]
topics:
  - "先置换后旋转的可逆性"
  - "popcount 不变量与位平面分析"
  - "x86 可变旋转量与 CL 掩码"
  - "pshufb/NEON tbl 批量置换"
  - "置换表参数空间与体积"
signals:
  - "密文熵与明文完全相同，直方图只是重新排列"
  - "解码 stub 出现 rol/ror（C0/D0/D2 族）指令"
  - "stub 含 16/32 字节的常量置换表或 pshufb"
  - "字节统计量不变但字节顺序明显被打乱"
  - "解码结果按 16 字节块呈现规律性错位"
  - "题面提到 ROL/ROR、置换、permutation、shuffle"
  - "明文头部已知但仍无法直接对齐（顺序被换过）"
load_when: "遇到熵不变但字节顺序被打乱的编码、或自解码 stub 使用旋转与置换时，判断可逆条件与检测面并落地解码"
---

# CTF Pwn - ROL/ROR 与字节置换编码

> **适用版本**：x86-64（SSE2 必备、SSSE3 `pshufb` 自 2006 起）、ARM64（`ror` 立即数 + NEON `tbl`）；Linux 4.19–6.16、Win10–Win11 24H2、macOS 10.14+
> **最后更新**：2026-12-14
> **覆盖**：旋转与置换的组合编码、不变量分析、x86/ARM64 实现差异、参数空间与解码验证
> **参考**：Felix Cloutier ROL/ROR、Intel SSSE3 `pshufb`、ARM NEON `tbl`
> **边界**：本文只处理位旋转与字节/位平面置换；XOR 密钥流见 `pwn-shellcode-rolling-xor.md`，加减法链见 `pwn-shellcode-add-sub-chain.md`，字符集约束见 `pwn-shellcode-alphanumeric-x64.md`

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

1. **看到密文熵与明文熵完全相等（不是接近，是相等）** → 意味着编码只做了双射变换与重排，没有引入新的字节值 → 下一步直接比对字节直方图，而不是做熵分析。
2. **看到直方图相同但顺序不同** → 意味着存在置换层；旋转不改变直方图形状，置换只改顺序 → 下一步用 popcount 直方图进一步定位是"逐字节旋转"还是"整块重排"。
3. **看到 stub 里出现 `c0 /0 ib`、`d0 /0`、`d2 /0` 等 opcode** → 意味着就地旋转，`/0` 是 ROL、`/1` 是 ROR → 下一步解码 modrm 确认目标操作数，避免把 ROR 误当 ROL 用（方向反了结果差 2r）。
4. **看到 16 字节对齐的常量表，长度恰为 16 或 32** → 意味着块内置换表，常见于 `pshufb` 实现 → 下一步验证表项是否构成 0–15 的排列（重复项会让置换不可逆）。
5. **看到 `pshufb`/`tbl`/`vperm` 一类 SIMD 置换指令** → 意味着一次处理 16 字节且**只在 lane 内置换**，跨 16 字节边界的表项会被清零或截断 → 下一步确认块大小与 lane 边界是否一致。
6. **看到解码结果按 16 字节块呈规律性错位（每块内部对、块之间错）** → 意味着置换只作用在块内，而调用方按整段处理 → 下一步把块大小作为参数扫一遍。
7. **看到明文头部已知（如 `\x7fELF`、syscall 序列）却对不上任何偏移** → 意味着整段被置换过，不能靠"错一位"的经验定位 → 下一步用已知前缀反解置换表，而不是暴力枚举。
8. **看到旋转量来自 CL 且 CL 与循环计数器共用一个寄存器** → 意味着作者很可能踩了"CL 被循环覆盖"的坑，或者故意用它做混淆 → 下一步单步观察每次 `rol` 前的 CL 值。
9. **看到题面给出置换表或旋转量表但被编码过** → 意味着参数可离线还原，属于"复算型" → 下一步先解表，再验证表项是否满足双射。
10. **看到 ARM64 目标且 stub 出现 `ror wN, wN, #imm` 或 `tbl`** → 意味着语义与 x86 对齐但指令形式不同，`ror` 是 `EXTR` 别名 → 下一步用 `qemu-aarch64` 复现，不要按 x86 直觉改寄存器宽度。
11. **看到解码后 `capstone` 报 invalid 但程序偶尔能跑** → 意味着部分块解错（置换表在块边界处被截断），或旋转量与块偏移绑定 → 下一步按块粒度逐块比对明文。
12. **看到 stub 里有 `movzx` + `imul` + `and` 三连** → 意味着公式化置换，参数藏在立即数里 → 下一步把 `a`、`b`、`n` 三个常量提出来，先验证 `gcd(a, n) == 1`。
13. **看到 16 字节表里出现大于 15 的值** → 意味着表被当成"目标下标"而不是"源下标"使用，或表本身被二次编码 → 下一步按两种解释各解一遍，取能通过双射检查的那个。

## 核心知识点

### 先置换后旋转：可逆性的三个前提

- 编码定义为 `E = R(π(P))`：先按置换表 `π` 重排字节，再对每个字节做旋转 `r_i`。解码必须严格反序：`P = π⁻¹(R⁻¹(E))`，先逆旋转再逆置换；顺序反了在 `r_i` 不全相同时必然出错。
- **前提一：π 必须是双射**。表项重复意味着两个源字节映射到同一目标，逆变换不存在；CTF 里偶尔故意给重复表，正确做法是识别出"多对一"后放弃精确还原，改为约束求解。
- **前提二：旋转量按 8 取模**。8 位旋转的等效周期是 8，传 11 与传 3 结果相同；如果编码器按"传 11 表示另一种变换"设计，解码端必须也用同一个取模规则。
- **前提三：块大小与长度对齐**。块内置换要求长度是块长的整数倍；不足一块的尾部要么原样保留，要么用固定填充，两种约定必须与 stub 一致。
- 组合顺序不能交换的原因很直观：置换会把字节搬到别的位置，旋转则只改值；先转后换与先换后转，同一字节经历的旋转量不同。

### popcount 不变量：旋转与置换都改不了它

- ROL/ROR 是位循环移位，**保持每个字节的 Hamming weight 不变**；置换只改顺序，也保持权重不变。因此"全体字节 popcount 的直方图"在编码前后**完全一致**，与密钥、表、旋转量都无关。
- 更强的不变量是**位平面**：把第 j 位单独抽出来看，旋转只是把平面 j 映射到平面 `(j + r) mod 8`，置换只重排平面内的比特顺序。于是"8 个位平面各自的 1 的个数"这个多重集合恒定不变。
- 这两个不变量给出极强的检测面：即使不知道表和旋转量，也能判断一段密文是否只经过旋转+置换。反过来，任何想要真正躲避统计分析的方案都必须额外引入改变 popcount 的运算（XOR、加减），这就是"组合编码"的动机。
- 字节直方图同样守恒（旋转是双射、置换只重排），所以**熵严格不变**。这是与 XOR 族最本质的区别：XOR 族熵也不变，但直方图会被"平移"；旋转族直方图连平移都没有，只是换了位置。
- 利用方式：已知明文头部时，按 popcount 分组可把候选位置从 n 缩到"同权重集合"，再结合位平面计数唯一确定 π 的一行。
- **注意边界**：popcount 不变量只在"逐字节旋转"下成立；若编码器先把两个字节合并再旋转（16 位旋转），字节级权重会被打散，此时要退到 16 位粒度重新统计。

### x86 可变旋转量：CL 与掩码

- 三种形式：`rol r/m8, 1`（`d0 /0`）、`rol r/m8, imm8`（`c0 /0 ib`）、`rol r/m8, cl`（`d2 /0`）。ROR 把 `/0` 换成 `/1`。
- 立即数形式是"就地旋转"，不需要寄存器中转，stub 最短；但每个位置的旋转量写死在指令里，等于把 `r_i` 明文暴露在代码段。
- 可变旋转量必须走 CL：`mov cl, [table + i]` 再 `rol byte [rsi + i], cl`。硬件对 CL 只取低 5 位（64 位且 REX.W 时取低 6 位），8 位操作数的等效周期仍是 8，因此 `cl = 11` 等价于 `cl = 3`，不会报错。
- CL 与循环计数器共用寄存器是最常见的实现 bug：循环体里 `inc cl` 之后再 `rol ..., cl`，旋转量会随迭代漂移，表现为"前 8 字节正确、之后全错"。
- 标志位：旋转只影响 CF 与 OF，不影响 ZF/SF/PF；用 `jne` 做循环控制时不会被旋转干扰，这一点比 `add` 链省心。

### 置换的实现：查表、pshufb 与 NEON tbl

- **标量查表**：`mov al, [rsi+i]; mov bl, [table+i]; mov [rdi+bl], al` 之类，指令多但块大小任意；表本身若含坏字符需要二次编码。
- **`pshufb`（SSSE3）**：`pshufb xmm_dst, xmm_mask` 用掩码的低 4 位选源字节，**只在 16 字节 lane 内**工作；掩码最高位为 1 时输出 0，这一特性常被用来做"部分清零"。
- **ARM64 NEON `tbl`**：`tbl v0.16b, {v1.16b}, v2.16b` 用索引向量查表，跨 16/32/64 字节的表需要多条 `tbl` 拼接；与 x86 不同，`tbl` 越界索引输出 0 而不是回绕。
- **位平面置换**：`movmskb` 取符号位、`pext`/`pdep` 做位压缩，可以把 8 个平面的比特重新排列；这类变换会改变字节值，popcount 不变量仍在（因为只是位的重排），但字节直方图会被打散。
- 块大小选择：16 字节最自然（与 SIMD lane 对齐），32/64 字节需要多条指令；全缓冲置换需要 O(n) 的表或"按公式计算下标"（如 `π(i) = (i * a + b) mod n`，a 与 n 互素），后者表体积为零但规律性强。

### 参数空间与检测面

- 置换表空间是 `b!`（b 为块大小），16 字节块即 16! ≈ 2×10^13，暴力不可行；但实际题目里表往往由简单公式生成或有明显结构（递增、交错、按位反转），先试结构化假设比硬解快得多。
- 旋转量空间是 `8^b`，若逐字节独立则与表空间相乘；CTF 里通常把旋转量做成"常量 + 位置偏移"，参数只有 1–2 个。
- 表体积直接决定静态特征：16 字节表在二进制里是 16 个连续字节，YARA 规则很容易写；公式化置换没有表，但会在 stub 里留下 `imul`/`mod` 的指令特征。
- 检测侧不看"表长什么样"，而看"内存写入模式"：置换要求把字节写到非连续位置，`mov [rdi+bl], al` 的写入地址序列本身就是特征；连续 `stosb` 反而更像正常拷贝。
- 想在 CTF 里快速判断"是表还是公式"，看 stub 有没有 `imul` 与 `div/mod`：有则公式化，无则查表。

### 解码器结构：表驱动与公式驱动

- **表驱动**：stub 内嵌一段 `b` 字节的表，循环里 `movzx ecx, byte [table + i]` 再据此搬运。优点是参数任意；缺点是表本身是静态特征，且必须通过坏字符过滤。
- **公式驱动**：用 `π(i) = (a * i + b) mod n` 之类公式现算下标，无表、体积小；缺点是 `imul` + `div/mod` 的指令序列极具辨识度，且 `a` 必须与 `n` 互素才能保证双射。
- **混合式**：小块用内嵌表，大块用公式分段，表只存"段偏移"。这是 CTF 里最耐解的一种，因为静态看到的是两套参数，需要先判断段边界。
- **原地 vs 双缓冲**：原地置换必须从"目标位置尚未被覆盖"的一端开始，或借助一个临时字节；双缓冲简单但需要两倍空间与一次额外拷贝。
- **循环不变量的初始化**：表指针、源指针、目标指针三者在循环里递增的步长必须分别核对，混用 `i` 与 `i*b` 是块内错位的常见原因。
- **失败可见性**：表驱动方案在表项缺失时会写入 0（`pshufb` 掩码高位为 1、`tbl` 越界），表现为"某些位置固定是 0"，这反而是最快的诊断线索。

| 结构 | stub 体积 | 静态特征 | 逆变换难度 | 典型失效点 |
| --- | --- | --- | --- | --- |
| 内嵌表 | 中（b 字节） | 表项连续、易被 YARA 命中 | 低，表可直接读出 | 表项含坏字符 |
| 公式 | 小 | `imul`/`div` 序列显眼 | 中，需解 a/b | a 与 n 不互素 |
| 混合 | 大 | 两套参数并存 | 高，需先分段 | 段边界判断错 |

### 时效性：当前版本窗口与失效分层

- **固定旋转量（全文 ROL 3，2010 年前后常见）**：已封堵。字节直方图只是 8 种旋转类的重排，枚举 8 个旋转量做直方图匹配即可还原；YARA 对 `c0 06 03` 一类就地旋转序列也有现成规则。
- **逐字节变旋转 + 块内置换（本文主题）**：条件可用。统计不变量（popcount/位平面）仍然泄漏"只做了旋转与重排"，已知明文下可在秒级反解置换表；只有在额外叠加改变 popcount 的运算后才具备实际隐蔽性。
- **整段公式化置换（`π(i) = a*i + b mod n`）**：条件可用但规律性强。参数只有两三个，已知首尾若干字节即可解出；对 CTF 够用，对检测方等于送分。
- **Linux 6.10+ `mseal(2)`**：2024-07 起，sealed VMA 拒绝 `mprotect` 改权限；"写 RW 再改 RX"的两步在 sealed 区 `EPERM`，解码必须落在既有可执行页或走 `memfd_create` + `fexecve`。
- **Win10 1709+ ACG / Win11 22H2+ XFG**：动态代码生成被拒、间接调用需匹配原型哈希；旋转解码本身不受影响，受影响的是"解码完怎么跳"。
- **Win11 24H2 用户态 shadow stack**：`ret` 跳入数据页会 `#CP`；把置换结果当"返回地址"用的技巧在该环境失效。
- **macOS 10.14+ `MAP_JIT`**：可执行页写入需在 `pthread_jit_write_protect_np` 的写窗口内，且需 `com.apple.security.cs.allow-jit`；未签名时写 JIT 页直接崩。
- **检测侧（2025）**：2025-03 IBM X-Force 的 reflective call stack 分析把"解码器调用链不在模块 `.pdata`"作为强信号；2025-06 CrowdStrike 将 patchless AMSI 与硬件断点关联，说明 DR 寄存器监控可捕获"对缓冲区的批量写"——旋转与置换只改字节，不改写入行为。

## 攻击链与解题流程

### Step 1 用统计不变量判定编码族

**目的**：在不知道参数的前提下，先确定"是不是旋转/置换族"，避免在错误的编码族上浪费时间。
**命令**：
```python
from collections import Counter
def hist(b): return sorted(Counter(b).values(), reverse=True)
def pop(b): return sorted(bin(x).count("1") for x in b)
print("byte hist equal:", hist(ct) == hist(pt))
print("popcount hist equal:", pop(ct) == pop(pt))
for j in range(8):
    print(j, sum((x >> j) & 1 for x in ct), sum((x >> j) & 1 for x in pt))
```
**失败分支**：若 popcount 直方图不等而字节直方图相等，说明存在未建模的变换（多半是加法或 XOR 常量），转 `pwn-shellcode-add-sub-chain.md` 的处理路径。
**判据**：字节直方图与 popcount 直方图同时相等，且位平面计数只是被重排。

### Step 2 确定块大小与置换边界

**目的**：把"整段混乱"拆成"块内可解"，否则解空间无法收敛。
**命令**：
```python
for b in (8, 16, 32, 64, 128, 256):
    ok = all(sorted(ct[i:i+b]) == sorted(pt[i:i+b]) for i in range(0, len(ct) - b + 1, b))
    print(b, ok)
```
**失败分支**：若没有任何块长让"块内多重集相等"成立，说明置换跨越了块边界，改用"整段置换 + 已知明文反解"路线，或直接怀疑块长不是 2 的幂。
**判据**：至少一个块长使每个块内的字节多重集完全一致。

### Step 3 由已知明文反解置换表与旋转量

**目的**：用少量已知明文（头部魔数、已知 stub、已知填充）把 `π` 的一行与 `r_i` 一起定出来。
**命令**：
```python
# 单块：对每个目标位置试 8 个旋转量，找与已知明文同 popcount 的源位置
def match_block(ct_blk, pt_blk):
    table, rots = {}, {}
    for dst in range(len(ct_blk)):
        cands = [(src, r) for src in range(len(pt_blk)) for r in range(8)
                 if ((pt_blk[src] << r) | (pt_blk[src] >> (8 - r))) & 0xFF == ct_blk[dst]]
        if len(cands) == 1:
            table[dst], rots[dst] = cands[0]
    return table, rots
```
**失败分支**：候选不唯一时追加第二个已知块联合约束；仍不唯一说明该块内存在重复字节，必须靠更多明文或校验值消歧。
**判据**：解出的表是双射（每行每列各出现一次），且旋转量在 0–7 内。

### Step 4 生成逆变换 stub 并单步验证

**目的**：确认解码顺序（先逆旋转再逆置换）与块边界处理正确。
**命令**：
```bash
gdb -q ./chall -ex 'b *decoder_loop' -ex run -ex 'x/16bx $rsi' \
  -ex 'p/x $rcx' -ex 'p/x $cl' -ex 'si 20'
```
**失败分支**：若首块正确、后续块从第二块起错位，多半是源/目标指针在同一缓冲上原地操作导致"读己写己"；改为双缓冲或从尾部向前处理。
**判据**：`x/16bx` 结果与离线逆变换逐字节一致，且 `$cl` 在每次 `ror` 前等于离线表里的值。

### Step 5 端到端复盘并记录不变量证据

**目的**：产出可重复 PoC，并把"为什么判定是旋转/置换族"的证据留给后续题目复用。
**命令**：
```bash
python3 -c "from pwn import *; p=process('./chall'); p.send(open('enc.bin','rb').read()); p.interactive()"
python3 - <<'PY'
from collections import Counter
print(sorted(Counter(open('enc.bin','rb').read()).values(), reverse=True)[:8])
PY
```
**失败分支**：本地通、远程不通时优先比对块大小假设（远程可能按 32 字节对齐）与页大小；其次确认两端是否都在同一 lane 边界上做 SIMD 置换。
**判据**：连续 3 次运行结果一致，且统计不变量在明文与密文之间严格成立。

## 常见变体与绕过

1. **固定旋转 + 整段置换**：全文 ROL 3 再按 256 字节表重排。适用于已知明文充足的题；失效条件是被枚举 8 个旋转量做直方图匹配后直接还原。
2. **逐字节变旋转（CL 驱动）**：旋转量表与置换表并存。适用于需要拉高参数空间；失效条件是 popcount 不变量泄漏，已知明文可逐位置定参。
3. **块内置换（16 字节，`pshufb`）**：块边界与 SIMD lane 对齐。适用于追求短 stub；失效条件是块长被试探出来后按块独立求解。
4. **旋转后叠加 XOR 常量**：先旋转再异或。适用于破坏 popcount 不变量；失效条件是 XOR 常量又带来直方图平移特征，两类特征叠加反而更容易被分类。
5. **双置换交错**：奇数块用 π、偶数块用 π⁻¹。适用于打乱"同一张表"的假设；失效条件是块类型可由块内统计判断，等于自带标记。
6. **位平面重排**：用 `movmskb`/`pext` 把 8 个平面重新打包。适用于改变字节值形态；失效条件是位平面计数仍守恒，且 `pext` 的特征指令极易被规则匹配。
7. **旋转 + 加法链**：先 ROL 再按字节加常量。适用于同时规避两类统计；失效条件是加法引入进位，块边界与进位边界必须一起建模（见 `pwn-shellcode-add-sub-chain.md`）。
8. **块长自描述**：块头 1 字节存块长，块内置换。适用于长度不定的输入；失效条件是块头本身不可加密，成为可定位的锚点。
9. **NEON `tbl` + `ror`**：ARM64 上用索引向量做置换。适用于跨架构题；失效条件是 `tbl` 越界输出 0 而非回绕，与 x86 掩码语义不同。
10. **置换表二次编码**：表本身被 XOR 或旋转过，运行时先解表。适用于增加静态分析成本；失效条件是解表 stub 又是一层可识别的解码循环。
11. **交织字节序**：先按奇偶拆分再分别置换。适用于制造"两个独立块"的假象；失效条件是奇偶拆分本身可由直方图分组发现。
12. **双重旋转**：先 ROL 再 ROR 一个不同量，净效果是固定平移。适用于让静态看到的旋转量失去意义；失效条件是两次旋转可合并，统计上与单次旋转无差别。
13. **置换后填充**：块尾补 `nop` 再置换，解码后截断。适用于长度不规整的输入；失效条件是填充字节参与置换后会在明文里留下可识别的 `0x90` 簇。

## 工具与脚本模板

- `capstone`：反汇编 stub 与解码结果，确认 `c0/d0/d2` 的 modrm 与 `/digit` 指向正确。
- `unicorn`：模拟解码循环，观察每次 `rol` 前的 CL 与写入地址序列。
- `gdb`/`pwndbg`：`x/16bx`、`p/x $cl`、`watch *(char*)$rsi`，用于抓第一次写错的位置。
- `objdump -D -b binary -m i386:x86-64`：反汇编裸密文，确认块边界处没有残留密文。
- `xxd -g1 -c16`：按 16 字节一行看，块内规律一眼可见。
- `python3` 的 `collections.Counter`：字节直方图与 popcount 直方图比对，最便宜的第一步。
- `numpy`：位平面统计与相关矩阵，长度上万时比纯 Python 快两个数量级。
- `z3-solver`：置换表未知时把"双射 + popcount 约束 + 已知明文"编码成约束求解。
- `qemu-aarch64 -d in_asm`：验证 `ror`/`tbl` 语义，不用真机。
- `rizin -AA` + `/ad rol`：在二进制里搜旋转解码器模板。
- `yara`：用 `pshufb` 掩码表和 `rol` 序列写规则自测。
- `perf stat -e l1d.replacement`：置换造成的随机写会让 L1 替换显著上升，可作为"非顺序写"的旁证。
- `python3 -c "import itertools; print(list(itertools.permutations(range(8)))[:2])"`：小规模表空间的可控枚举，仅用于前 8 字节的候选剪枝。
- `gdb` 的 `watch *(unsigned char*)$rsi`：抓第一次写坏的位置，比事后比对整段快得多。
- `radare2` 的 `/x c006..` 字节搜索：快速定位 `rol byte [rsi], imm8` 的模板实例。
- `z3` 的 `Distinct` 约束：把"表是排列"直接写成约束，比手写剪枝可靠。

```python
#!/usr/bin/env python3
# 旋转 + 置换自检：验证可逆性、双射性与不变量是否成立。只读分析。
# 用法: python3 rot_perm_check.py <cipher_hex> <perm_csv> [rot_csv]
import sys
from collections import Counter

def ror8(x, r):
    r &= 7
    return ((x >> r) | (x << (8 - r))) & 0xFF if r else x

def rol8(x, r):
    r &= 7
    return ((x << r) | (x >> (8 - r))) & 0xFF if r else x

def pop_hist(b):
    return sorted(bin(x).count("1") for x in b)

def block_ok(ct, pt, b):
    # 判断块长 b 是否让每块的字节多重集一致（块内置换的必要条件）
    return all(sorted(ct[i:i + b]) == sorted(pt[i:i + b]) for i in range(0, len(ct) - b + 1, b))

def main():
    ct = bytes.fromhex(sys.argv[1])
    perm = [int(x) for x in sys.argv[2].split(",")]
    rots = [int(x) for x in sys.argv[3].split(",")] if len(sys.argv) > 3 else [0] * len(ct)
    # 1) 置换必须是双射，否则逆变换不存在
    print("perm is bijection:", len(set(perm)) == len(perm) == len(ct))
    # 2) 逐位置撤销旋转，再按置换搬回
    inv = [0] * len(perm)
    for dst, src in enumerate(perm):
        inv[src] = dst
    stage = bytes(ror8(ct[i], rots[i]) for i in range(len(ct)))
    pt = bytes(stage[perm[i]] for i in range(len(ct)))
    # 3) 不变量：字节直方图与 popcount 直方图必须与密文一致
    print("byte hist equal:", Counter(ct) == Counter(pt))
    print("popcount hist equal:", pop_hist(ct) == pop_hist(pt))
    print("planes ct:", [sum((x >> j) & 1 for x in ct) for j in range(8)])
    print("planes pt:", [sum((x >> j) & 1 for x in pt) for j in range(8)])
    print("plain head:", pt[:16].hex())

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码结果与明文"逐字节都差一个旋转量" | 逆变换方向搞反：该用 ROL 时用了 ROR | 对单个已知字节试 8 个旋转量，看哪个能对上 |
| 首块正确、第二块起全错 | 原地置换导致读己写己 | 改双缓冲，或从尾向前处理 |
| 置换表解出来有重复项 | 题目故意给了多对一，或表被二次编码 | 检查 `len(set(perm))` 是否等于块长 |
| 按整段置换解，结果块间错位 | 实际是块内置换，块长不是长度 | 扫 8/16/32/64 块长，看哪一档块内多重集相等 |
| `pshufb` 版本只在 16 字节内正确 | 表项超过 15 时硬件按低 4 位回绕 | 检查掩码是否都 < 0x10 |
| ARM64 `tbl` 结果出现整块 0 | 索引越界，`tbl` 输出 0 而不是回绕 | 核对索引向量与表长 |
| 解码后能跑但立即崩溃 | 尾部残段未处理，最后不足一块的字节仍是密文 | 长度按块长取整，尾段单独逆变换 |
| 旋转量取自 CL 但结果随迭代漂移 | CL 与循环计数器共用寄存器 | 单步打印每次 `rol` 前的 `$cl` |
| 解码后某些位置恒为 0 | `pshufb` 掩码高位为 1 或 `tbl` 索引越界 | 检查掩码范围与表长 |
| 按公式解出的置换不是双射 | `gcd(a, n) != 1`，映射退化为多对一 | 计算 `gcd`，不为 1 则换参数 |

## 进阶方向

- **组合编码的统计代价**：把旋转/置换与 XOR、加法叠加，观察 popcount 不变量被破坏的程度；这是"隐蔽性 vs 可解性"的定量权衡（见 `pwn-shellcode-rolling-xor.md`）。
- **位平面求解**：把 8 个位平面当作独立信号，用相关矩阵反推旋转量与置换的行列关系，比逐字节枚举快得多。
- **公式化置换的识别**：`π(i) = a*i + b mod n` 一类变换会在 stub 里留下 `imul`/`div`，可作为静态特征；反过来也可以用它替代大表以减小体积。
- **SIMD 边界**：`pshufb` 的 lane 限制与 `tbl` 的越界语义差异，是跨架构移植最容易出错的地方；值得单独写一组对照用例。
- **与自修改结合**：解码器边解边执行，置换会让"已解码区域"不连续，刷新指令缓存的时机必须按块而不是按整段。
- **检测侧**：置换的随机写模式对 L1/DR 监控更显眼；研究重点应从"字节长什么样"转向"写入地址序列长什么样"。
- **CTF 出题视角**：给出部分已知明文 + 一张被编码的表，能构造出"统计上不可区分、但可解"的题面，是这类编码的最佳考点。
- **与字符集约束叠加**：旋转后的字节可能落入禁用区，需要在表里预留"可打印旋转量"的候选集，代价是参数空间变小（见 `pwn-shellcode-alphanumeric-x64.md`）。
- **不变量的检测价值**：popcount 直方图相等这一条，足以在任何内容分析之前把样本归类为"纯重排"，是威胁狩猎里成本最低的初始分流。

## 参考来源

1. [RCL/RCR/ROL/ROR — Felix Cloutier x86 指令参考](https://www.felixcloutier.com/x86/rcl:rcr:rol:ror)（访问于 2026-12-14）
2. [x86 and amd64 instruction reference（Felix Cloutier）](https://www.felixcloutier.com/x86/index.html)（访问于 2026-12-14）
3. [pwnlib.encoders — Encoding Shellcode](https://docs.pwntools.com/en/stable/encoders.html)（访问于 2026-12-14）
4. [English Shellcode（Mason et al., CCS 2009）PDF](https://www.cs.jhu.edu/~sam/ccs243-mason.pdf)（访问于 2026-12-14）
5. [Writing YARA rules](https://yara.readthedocs.io/en/latest/writingrules.html)（访问于 2026-12-14）
6. [mprotect(2) — Linux manual page](https://www.man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
7. [memfd_create(2) — Linux manual page](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
8. [Control-flow Enforcement Technology (CET) Shadow Stack — Linux kernel docs](https://docs.kernel.org/arch/x86/shstk.html)（访问于 2026-12-14）
9. [Reflective call stack detections and evasions — IBM X-Force](https://www.ibm.com/think/x-force/reflective-call-stack-detections-evasions)（访问于 2026-12-14）
