---
title: "CTF Reverse - SIMD/AVX 向量化代码还原"
categories: ["reverse"]
topics:
  - "AVX2 lane 模型"
  - "vpshufb 查表"
  - "movemask 分支"
  - "Unicorn lane 差分"
  - "AES-NI 识别"
  - "NEON 对照"
signals:
  - "反编译结果里出现成片的 vpadd/vpmulld/vpshufb 与 vmovdqu 循环"
  - "校验函数一次处理 8 或 16 个候选字符，最后用 vmovmskps 汇总"
  - "找不到明显的逐字节比较，输入却需要一次性满足多个等式"
  - "程序要求 CPU 支持 AVX2/AVX-512，或在启动时做 CPUID 特性检测"
  - "二进制里有 vaesenc/vpclmulqdq 等密码学向量指令"
load_when: "目标出现上述信号、需要判断利用路线时加载本文"
---

# CTF Reverse - SIMD/AVX 向量化代码还原

> **适用版本**：SSE2/AVX2/AVX-512 与 ARM NEON（编译器自动向量化产物随 GCC/Clang 版本变化，需实测）
> **最后更新**：2026-12-09
> **覆盖**：向量化识别、lane 语义速查、movemask 分支还原、Unicorn 差分求解、AES-NI 与 NEON 变体
> **参考**：Intel Intrinsics Guide、felixcloutier 指令参考、Unicorn 官方文档

**与既有文章的分工**：`reverse-static-analysis.md` 与 `reverse-unicorn-emulation.md` 讲通用静态分析与模拟执行；本文专攻 SIMD/AVX 向量化代码的语义还原，库内无向量化专文。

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

**信号一：strip-mined 循环与 vpxor 清零**

编译器自动向量化的典型形状：循环被拆成「主循环一次处理 16/32 字节 + 尾部标量清理（epilogue）」，进入主循环前常见 `vpxor ymm0, ymm0, ymm0` 清零累加器，随后成片 `vpaddd/vpmulld/vpaddb`，搬运靠 `vmovdqu`（非对齐，且往往没有 `vmovdqa` 那种对齐断言）。GCC 与 Clang 的向量化宽度默认不同，同一份源码换个版本产出的指令序列就变，必须以实测二进制为准。

**信号二：一次比较 8/16 个字节**

手写 intrinsic 的语义直翻特征：`_mm256_cmpeq_epi8` → `vpcmpeqb`，`_mm256_movemask_epi8` → `vpmovmskb`，紧接 `cmp eax, 0xffffffff` 或 `cmp eax, -1` 的全等判定。这类函数通常没有逐字节 `cmp`，而是在结尾一次性比较掩码，反编译视图里表现为「一堆看不懂的与、或，最后只有一个 if」。

**信号三：常量池里成片的 16/32 字节对齐块**

`.rodata` 中出现大量 16 或 32 字节常量，且同一常量被 `vpbroadcastd/vpbroadcastb` 反复广播，基本可以确定是向量化轮常量、S 盒或差分表。先把这些块逐个 dump 出来，再谈后续建模。

**信号四：CPUID 特性检测**

启动时执行 `cpuid` 取 leaf 7 的 EBX（bit5 = AVX2、bit16 = AVX-512F），检测失败则跳转标量 fallback。比赛题一般只要求 AVX2 主路径，标量分支多为语义等价的冗余实现，优先跟进向量分支。

**信号五：密码学向量指令**

`vaesenc/vaesdec/vaeskeygenassist`（AES-NI）、`vpclmulqdq`（GHASH/CRC）、以及反复作用于 16 字节状态的 `vpshufb`，都属于「语义已知」的指令族，识别出来直接按 AES/CRC 还原，不要逐条翻译。

Triage 决策（按序命中即停）：

1. 出现 `vpmovmskb`/`vmovmskps` 且紧跟与 `-1`/`0xffffffff` 的比较 → 典型「全 lane 相等」判定，按核心知识点 3 分组建模。
2. `vpshufb` 反复出现且常量池有 16 字节表 → 先静态抠出表，确认是 S 盒还是置换，再看核心知识点 2。
3. 出现 `vaesenc/vaesdec/vpclmulqdq` → 按常见变体里的 AES/CRC 路线直接还原，跳过指令级翻译。
4. 有 CPUID 检测且存在标量 fallback → 只逆向 AVX2 主路径，减少一半工作量。
5. 以上都不中 → 走核心知识点 7 的 Unicorn 批量差分，先拿黑盒输入输出关系，再回到静态确认 lane 映射。

## 核心知识点

### 1. 寄存器宽度与 lane 视图

`xmm` = 128 位 = 4×32 / 2×64 / 16×8；`ymm` = 256 位 = 8×32 / 4×64 / 32×8；`zmm` = 512 位 = 16×32 / 8×64。除 permute 类指令外，几乎所有 `vp*` 指令都是按 lane 独立的：lane 之间不产生进位或借位，这是把向量程序拆成标量方程的前提。

```c
typedef union { __m256i v; uint32_t u32[8]; uint64_t u64[4]; uint8_t u8[32]; } ymm_u;
ymm_u y; y.v = _mm256_setr_epi32(10,11,12,13,14,15,16,17);
// y.u32[0]=10 … y.u32[7]=17；xmm 低半区 = u32[0..3]
uint32_t lane5 = y.u32[5];                  // 按 32 位 lane 直接取
__m128i lo = _mm256_castsi256_si128(y.v);   // 只拿低 128 位
```
失败分支：把 `ymm` 当成 32 个可线性索引的独立字节，遇到 `vpshufb`（半区独立）或 `vpermps`（可跨 lane）时整体映射错位，后续方程全废。

### 2. vpshufb 的查表语义与 bit7 规则

`vpshufb ymm_dst, ymm_src, ymm_idx` 实际做两次独立的 16 字节查表：低半区用 `idx[0..15]`，高半区用 `idx[16..31]`，索引只取低 4 位；**索引字节 bit7 置 1 时，对应输出字节被清零**。这两条规则是还原 S 盒、字节反转、大小端翻转的关键。

```c
__m256i idx = _mm256_setr_epi8(15,14,13,12, 11,10,9,8, 7,6,5,4, 3,2,1,0,
                               15,14,13,12, 11,10,9,8, 7,6,5,4, 3,2,1,0);
__m256i rev = _mm256_shuffle_epi8(src, idx);      // 半区内字节反转
__m256i hi  = _mm256_set1_epi8((char)0x80);
__m256i clr = _mm256_shuffle_epi8(src, hi);       // bit7=1 → 全零
```
失败分支：把 `vpshufb` 当 32 字节整体置换，或忽略 bit7 清零规则；后者会把「屏蔽位」误当表项 0..15 的普通索引，查表结果出现看似随机的偏差。

### 3. 比较产生全 1 掩码，movemask 汇总

`vpcmpeqb/vpcmpeqd` 的输出是「相等 lane = 全 1，不等 lane = 0」，不是 0/1；`vpmovmskb` 再从每个字节取 bit7 拼成 32 位整数，`vmovmskps` 则取 4/8 个 32 位 lane 的符号位。这条「比较 → 汇总 → 只有一个分支」的链是向量化 crackme 最常见的判定形状。

```c
__m256i a = _mm256_loadu_si256((const __m256i*)buf);
__m256i b = _mm256_loadu_si256((const __m256i*)key);
__m256i eq = _mm256_cmpeq_epi8(a, b);   // vpcmpeqb：相等 = 0xFF，不等 = 0x00
int m = _mm256_movemask_epi8(eq);       // 每字节取 bit7，拼成 32 位
if (m == -1) accept();                  // 0xFFFFFFFF；写成 m == 1 永远不成立
```
失败分支：把掩码当布尔值（`if (m)`）或与 `0x1` 比较，等于接受「任意一字节匹配」，模型约束严重不足。

### 4. 算术族：模 2^32、饱和与成对乘加

`vpaddd/vpsubd/vpmulld` 全部按 32 位 lane 取模 2^32，`vpmulld` 只保留低 32 位；`vpmaddwd` 把 16 位 lane 成对相乘后累加成 32 位（有符号），常见于点积、FFT 与 CRC 混合；`vpackuswb` 是饱和打包，超出 [0,255] 会被夹断而不是回绕。

```c
__m256i acc = _mm256_setzero_si256();
acc = _mm256_add_epi32(acc, _mm256_mullo_epi32(x, k));  // y += x*k (mod 2^32)
__m256i dot = _mm256_madd_epi16(p, q);                  // 16 位成对乘加 → 32 位
__m256i pk  = _mm256_packus_epi16(dot, dot);            // 饱和到 u8，注意是饱和
```
失败分支：用 64 位整数建模 `vpmulld`，或把 `vpackuswb` 当截断处理；前者让方程多出高位约束而「无解」，后者在边界值上得到错误候选。

### 5. 洗牌指令的跨 lane 差异

`vpermilps`（imm 或向量索引）只在 128 位半区内重排；`vpermps/vpermd/vpermq` 用索引向量做全 lane 置换（索引取低 3/2 位）；`vshufps/vunpck*` 同样不跨越半区。写方程前必须先确定每条洗牌指令的「lane 归属」，这是全篇最容易翻车的一步。

```c
__m256i idx = _mm256_setr_epi32(7,6,5,4,3,2,1,0);
__m256i rev = _mm256_permutevar8x32_epi32(v, idx);            // vpermps：真正跨 8 lane
__m256i half = _mm256_shuffle_epi32(v, _MM_SHUFFLE(0,1,2,3)); // 每个半区各自独立
```
失败分支：把 `vpermilps` 的 imm 当成全局 8 lane 编号；实际高半区 lane 4..7 与低半区共享同一 imm 编码，反推会得到两条互斥映射。

### 6. 移位、变量移位与 rotate 组合

`vpslld/vpsrld` 是逻辑移位且按 lane 独立；32 位 rotate 需要两条指令合成 `(x<<n)|(x>>(32-n))`，AVX-512 才有 `vprold`。变量移位 `vpsllvd/vpsrlvd` 每个 lane 使用独立计数，常由 `x << (i & 7)` 这类表达式自动向量化而来，还原时要把计数也当成变量。

```c
static inline __m256i rol32(__m256i x, int n) {
    return _mm256_or_si256(_mm256_slli_epi32(x, n), _mm256_srli_epi32(x, 32 - n));
}
__m256i v = _mm256_sllv_epi32(x, cnt);  // 每 lane 独立计数
```
失败分支：把 `vpslld` 当算术右移用，或用 64 位 rotate 模拟 32 位 rotate；符号位与位宽都不对，负输入直接跑偏。

### 7. Unicorn 批量执行做 lane 级差分

不要一上来就符号执行。先让 Unicorn 把校验函数单独跑起来，观察「输出向量 = 期望常量」的等式结构：改一个输入字节，看输出哪些 lane 变了，先得到 lane ↔ 输入字节的映射，再按 lane 建方程。

```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RDI

uc = Uc(UC_ARCH_X86, UC_MODE_64)
uc.mem_map(0x400000, 0x2000);  uc.mem_write(0x400000, code)
uc.mem_map(0x800000, 0x10000); uc.mem_write(0x800000, inp)
uc.reg_write(UC_X86_REG_RDI, 0x800000)
uc.emu_start(0x400000, 0x400000 + len(code), 0, 100000)
out = uc.mem_read(0x800100, 32)   # 读回 32 字节输出向量
```
失败分支：忘记映射栈或设置 `RSP`，`emu_start` 立刻抛 `UC_ERR_READ_UNMAPPED`；只映射代码段、不映射数据段与栈是最常见的一次性错误。

### 8. AVX-512 掩码与 AES-NI 轮函数

`k0..k7` 是独立的位掩码寄存器：比较类指令（`vpcmpeqd k1, zmm0, zmm1`）把每 lane 结果收进 k 寄存器，再由 `{k1}{z}`（maskz，未选中 lane 清零）或 `{k1}`（mask1/merge，未选中保留旧值）控制写入。未选中 lane 的旧值会参与后续运算，形成隐式状态，这是 AVX-512 与 AVX2 最大的语义差异。

```c
__mmask16 k = _mm512_cmpeq_epi32_mask(a, b);
__m512i z = _mm512_maskz_add_epi32(k, a, b);        // 未选中 lane = 0
__m512i m = _mm512_mask_add_epi32(prev, k, a, b);   // 未选中 lane = prev
__m128i st = _mm_aesenc_si128(state, rk);           // vaesenc：SubBytes+ShiftRows+MixColumns
__m128i ed = _mm_aesenclast_si128(st, rk10);        // 末轮无 MixColumns
```
失败分支：把 `{k}{z}` 当 `{k}` 处理，maskz 产生的零值被当成有效 lane 常量塞进方程；AES 部分手写 S 盒容易弄错列混合顺序，直接借 `pycryptodome` 的 AES 反推密钥更稳。

## 攻击链与解题流程

### Step 1：定位校验函数

**目的**：在几百个函数里挑出真正做输入校验的那个，并确认它确实是向量化的。

**命令**：

```bash
objdump -d --no-show-raw-insn ./chall | grep -nE 'vp(add|sub|mul|shufb|cmpeq|movmsk|blend)' | head -40
rz-bin -zz ./chall | head -c 2000     # 看常量池是否有 16/32 字节对齐块
```

**失败分支**：二进制被 strip 且校验函数通过函数指针表调用，`grep` 只看到指令片段而看不到调用者；此时改用 gdb 在 `vpmovmskb` 上下断点，回溯调用栈拿真实入口。

### Step 2：判定 lane 宽度、轮数与输入分组

**目的**：确定一次处理多少字节、需要多少轮，才能建立「输入字节 → lane」的映射。

**命令**：

```python
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for insn in md.disasm(code, 0x400000):
    if insn.mnemonic.startswith(('vp', 'vmov')):
        print(hex(insn.address), insn.mnemonic, insn.op_str)
```

**失败分支**：把 `vmovdqu` 的 32 字节加载当成 32 个独立变量；后续 `vpcmpeqb` 确实按字节比较，但 `vpmovmskb` 的位序是「最低位 = 最低地址字节」，位序反了会得到看似无解的超定方程组。

### Step 3：把向量程序翻回标量伪代码

**目的**：得到一份可人工核对、可交给求解器的标量语义，而不是停留在汇编层猜。

**命令**：

```bash
analyzeHeadless /tmp/gh proj -import ./chall \
  -postScript PrintDecomp.java -scriptPath ./ghidra_scripts
```

标准六步流程：

1. 标出所有 `vp*` 指令与操作数寄存器，画数据流图。
2. 把每条指令写成「对 8/16 个 lane 同时成立的表达式」。
3. 标出常量来源（常量池、广播、轮常量），逐个抄成十六进制。
4. 处理 lane 重排（shuffle/permute），确定最终 lane ↔ 输入字节映射。
5. 消去中间变量，得到「输出 = f(输入)」的标量方程组。
6. 对照 Unicorn 单点执行，用 3~5 组随机输入核对等价性。

**失败分支**：Ghidra 把 `ymm` 反编译成 `undefined8` 数组后逐元素展开，读起来像 8 个互不相关的变量，容易漏掉「多条 lane 共享同一常量」的约束；此时以手写标量伪代码为准，反编译只用来抄常量。

### Step 4：Unicorn 差分与 lane 归属验证

**目的**：用黑盒方式验证第 3 步的 lane 映射，并为求解器准备预期输出。

**命令**：

```bash
python3 - <<'PY'
# 逐个输入位置翻一位，记录输出向量变化，生成 lane 归属表
base = probe(bytes(32))
for i in range(32):
    t = probe(bytes(32)[:i] + b'\x01' + bytes(31 - i))
    print(i, [j for j in range(32) if base[j] != t[j]])
PY
```

**失败分支**：输入不足 32 字节时程序会读栈上垃圾数据，差分结果抖动；先确认实际读取长度，或把输入缓冲补齐后用固定尾部常量。

### Step 5：求解并验证

**目的**：把方程组交给 z3 或逐 lane 爆破，拿到满足全部等式的输入。

**命令**：

```python
from z3 import *
s = Solver()
flag = [BitVec(f'b{i}', 8) for i in range(32)]
for c in flag:
    s.add(c >= 0x20, c <= 0x7e)
s.add(*build_equations(flag))       # 由 Step 3 得到的标量等式
print(s.check(), s.model())
```

**失败分支**：方程按 32 位模运算写但漏了 `& 0xffffffff`，z3 在无界整数上求解会给出错误解或「无解」；反过来，给 `vpmulld` 强加高位约束同样无解，回到核心知识点 4 核对语义。

## 常见变体与绕过

- **AVX-512 maskz 与 mask1**：同一段源码 `_mm512_maskz_*` 与 `_mm512_mask_*` 只差一个后缀，未选中 lane 分别是 0 与旧值；先确认是哪一种再建模，否则整段状态转移都错。
- **ARM NEON 对照**：`vqtbl1q_u8` 是 16 字节表查表（越界索引返回 0，不看 bit7）、`vaddq_u8/u32` 按 lane 模运算、`vmovl/sxtl` 做 8→16→32 宽化、`vmull` 成对乘。语义与 x86 不完全对称，见到 `tbl` 就按查表还原。
- **AES-NI / PCLMUL**：`vaesenc/vaesdec/vaesenclast` 加 `vaeskeygenassist` 是标准 AES 轮；`vpclmulqdq` 多为 GHASH 或 CRC。识别出轮结构后直接用 AES 库、按密钥调度反推，不必逐条翻译 S 盒。
- **浮点向量化**：`vcmpps/vcmppd` 产生全 1 掩码，NaN 参与比较时结果恒 false；源码用 `float/double` 做校验时舍入会破坏可逆性，应优先找整数路径。
- **绕过思路**：求解器卡住时可 patch 掉 `vpmovmskb` 后的比较，或 hook 校验函数直接返回；比赛环境下更稳的是先用 lane 差分确认等式数量，再把超定部分当校验用。

## 工具与脚本模板

- `objdump -d -M intel` / `rizin -A`：快速列出向量指令分布，先看规模再决定要不要深入。
- `capstone`：按助记符统计 `vp*` 指令，生成 lane 使用表与常量引用表。
- `gdb`：在 `vpmovmskb`、`vaesenc` 上断点，直接看 `ymm/zmm` 寄存器内容与掩码值。
- `unicorn`：批量执行校验函数做输入输出差分（模板见核心知识点 7）。
- `z3`：把标量等式交给 SMT，位向量宽度必须与 lane 宽度一致。

```python
# 最小可用的批量 probe 模板：同一函数跑 N 组输入，收集输出向量
def probe_batch(fn_bytes, inputs, base=0x400000, out=0x800000):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    res = []
    for buf in inputs:
        uc = Uc(UC_ARCH_X86, UC_MODE_64)
        uc.mem_map(base, 0x2000);     uc.mem_write(base, fn_bytes)
        uc.mem_map(out, 0x20000);     uc.mem_write(out, buf)
        uc.emu_start(base, base + len(fn_bytes), 0, 200000)
        res.append(bytes(uc.mem_read(out, 32)))
    return res
```

## 易错点与验证

| 易错点 | 现象 | 纠正 |
| --- | --- | --- |
| 忽略 `vzeroupper` 与 ymm 上半状态 | 从 AVX 代码切到 SSE 代码后结果错乱，Unicorn 里却复现不了 | 真实 CPU 上 `vzeroupper` 清零上半，模拟器不建模；在切换点手动清零 `ymm` 上半再对比 |
| maskz / mask1 混用 | 未选中 lane 出现常量 0 或上一次的残留值 | 区分 `{k}{z}`（清零）与 `{k}`（merge），回看指令后缀与 intrinsic 名 |
| `vpshufb` 的 bit7 规则 | 表项 0x8X 被当成索引 X 使用 | bit7=1 表示输出清零，不是索引高位；先剥掉屏蔽位再建表 |
| 浮点向量化的可逆性 | 校验在 0.1 附近抖动，解不唯一 | 舍入破坏可逆性，改走整数路径或枚举邻域候选 |
| `vpmulld` 当 64 位乘 | z3 报无解，或解明显不在取值范围内 | 只保留低 32 位，显式 `& 0xffffffff` |
| `vpmovmskb` 位序 | lane 映射整体反序，等式全不成立 | 最低位对应最低地址字节，逐 lane 核对一遍 |
| `vpermilps` 的半区语义 | 高位 lane 索引错位，解只对一半 lane 成立 | imm 在两个 128 位半区内各自生效，不是全局编号 |
| `vpackuswb` 当截断 | 边界值候选被夹断成 255，解落在饱和区 | 按 saturating 语义建模，并检查输入是否触达边界 |

## 进阶方向

- 用 Triton/Miasm 做符号化 lifting，把 `vp*` 指令直接翻译成 SMT 表达式，省掉手写标量伪代码。
- 研究 GCC/Clang 的向量化代价模型（`-fvect-cost-model`、`-mprefer-vector-width`），从源码风格反推编译产物的向量宽度。
- 整理 AVX-512 `k` 寄存器跨基本块的存活表，处理掩码未初始化或跨块复用的少见写法。
- 对 AES-NI/PCLMUL 校验，结合已知明文做密钥恢复，而不是求解整段输入。
- 把 lane 差分脚本做成可复用插件，接 Ghidra pcode 输出自动生成约束。

## 参考来源

1. Intel Intrinsics Guide — https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html ，访问于 2026-12-09。
2. Felix Cloutier x86 指令参考 — https://www.felixcloutier.com/x86/ ，访问于 2026-12-09。
3. vpshufb 指令页 — https://www.felixcloutier.com/x86/vpshufb ，访问于 2026-12-09。
4. Unicorn Engine 官方仓库 — https://github.com/unicorn-engine/unicorn ，访问于 2026-12-09。
5. Z3Prover/z3 — https://github.com/Z3Prover/z3 ，访问于 2026-12-09。
6. Arm Developer（NEON/SIMD 文档入口）— https://developer.arm.com/ ，访问于 2026-12-09。
