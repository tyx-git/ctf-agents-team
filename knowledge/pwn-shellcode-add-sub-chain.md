---
title: "CTF Pwn - 加法与减法链式编码"
categories: ["pwn"]
topics:
  - "加法链的进位语义"
  - "减法链与借位定位"
  - "无 XOR 的 mem,reg 型 stub"
  - "常量拆分与坏字符规避"
  - "字长、端序与对齐"
signals:
  - "过滤规则禁用 xor 字节（0x30–0x35）或题面写明不许出现 xor"
  - "解码 stub 出现 add/sub 的 mem,reg 形式（0x00/0x01/0x28/0x29 族）"
  - "密文直方图与明文只差一个整体平移量"
  - "解码结果仅在低位字节正确、高位全是乱码"
  - "解码循环按 dword/qword 批量处理，而非逐字节"
  - "出现 adc/sbb 指令，显式依赖进位标志"
  - "两次运行解码结果不同，或单步与直跑结果不一致"
load_when: "题目禁用 XOR 指令、入口只拦部分字节，或自解码结果在进位/借位处出现规律性错位时加载本文"
---

# CTF Pwn - 加法与减法链式编码

> **适用版本**：x86-64（全部世代）、ARM64（ARMv8.0+，含 `adds/subs` 与 NEON）；Linux 4.19–6.16；Windows 10–11 24H2
> **最后更新**：2026-12-14
> **覆盖**：逐字节与大整数两种加法语义、减法借位链、常量拆分、字长与端序陷阱，以及对应的自检方法
> **参考**：Felix Cloutier 指令参考、pwnlib.encoders、SkyLined 受限指令集解码器论文
> **边界**：本文只处理加/减运算族；带密钥流的 XOR 见 `pwn-shellcode-rolling-xor.md`，按位旋转与字节置换见 `pwn-shellcode-ror-permutation.md`，纯字母数字约束见 `pwn-shellcode-alphanumeric-x64.md`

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

1. **看到过滤规则把 `0x30`–`0x35` 全部拉黑，或题面直说"不许出现 XOR"** → 意味着 XOR 族编码被整体排除，加法/减法是最直接的可逆替代 → 下一步确认过滤是"禁字节"还是"禁 opcode 语义"，前者可以换指令形式绕开。
2. **看到 stub 里出现 `add byte ptr [rsi+rcx], al` / `sub byte ptr [rdi], al`** → 意味着解码是"在内存上原地加减"，不经过寄存器搬运 → 下一步确认被写的地址范围与步长，尤其是否按 `rcx` 递增。
3. **看到密文直方图与明文直方图只差一个整体平移** → 意味着常量加法且没有链式推进，256 次卡方检验即可定位常量 → 下一步直接枚举 0–255 的常量，找使卡方最小的那个。
4. **看到解码后低字节正确、从某个偏移起全是乱码** → 意味着解码按字处理而进位没有跨字节传播，或反之（应按整段处理时按了字节）→ 下一步把两种语义都实现一遍，看哪一种在首个分歧点之后仍然正确。
5. **看到解码循环按 dword/qword 批量处理（`add [rdi], eax`）** → 意味着一次写入 4/8 字节且字节间有内部进位 → 下一步用 32 位整数模拟，而不是逐字节模拟，否则必错。
6. **看到 `adc`/`sbb` 指令** → 意味着解码显式依赖 CF，任何改变标志位的插入（信号、调试器单步、`int3`）都会破坏链 → 下一步确认 stub 是否用 `pushfq/popfq` 保护标志。
7. **看到两次运行结果不同，或 gdb 单步与直接运行结果不同** → 意味着密钥或进位状态与执行路径耦合（计数器、时间、信号）→ 下一步先跑无调试的基线，再逐步加断点定位耦合点。
8. **看到解码结果末尾附有 4 字节校验值** → 意味着编码器自带完整性校验，也是最好的"解码是否正确"判据 → 下一步直接把校验函数逆出来，比人眼比对可靠得多。
9. **看到题目只禁止 `\x00` 而允许 `\x01`–`\xff`** → 意味着字符集约束很松，加法编码可以直接用原始常量，不必拆分成多条指令 → 下一步优先保证长度与页边界，而不是过度设计。
10. **看到 ARM64 目标上出现 `adds`/`subs` 或 `add v.16b`** → 意味着按向量/带标志位批量处理，语义与 x86 逐字节版本不同 → 下一步确认 `NZCV` 是否被后续条件分支使用，避免"解码正确但分支走错"。
11. **看到解码长度由输入决定、且长度可被改成非 4 的倍数** → 意味着字级 stub 会在尾部越界写 → 下一步构造长度 1/2/3 的用例，观察是否踩坏相邻数据。
12. **看到密文里存在成片的 `0x00` 或 `0xff`** → 意味着常量加法在这段没有发生进位，或明文本身是填充；两种可能对应完全不同的解码路径 → 下一步用明文全 `0x00` 的对照样本反推常量。
13. **看到 stub 先 `clc` 再进入循环** → 意味着解码依赖 CF 且作者知道要初始化，属于"认真写过"的编码器 → 下一步重点核对 `adc` 的次序，而不是怀疑语义。

## 核心知识点

### 加法编码的两种语义：逐字节与大整数

- **逐字节语义**：`c_i = (p_i + k_i) mod 256`，每个字节独立回绕，解码 `sub` 一次即可还原。stub 通常是 `add byte [buf+i], key_i` 的展开或循环，缺点是常量序列 `key_i` 本身就等于密钥流。
- **大整数语义**：把整段缓冲看成一个无符号大整数 `C = P + K (mod 2^(8n))`，进位跨字节传播。解码必须从低位（小端下的低地址）开始减，一位算错会污染其后所有字节——这是"错误传播"特性，天然带完整性；也是 CTF 里最常见的错解来源。
- **x86 字级加法是中间形态**：`add dword ptr [rdi], eax` 在 32 位内传播进位，但不会把第 31 位的进位带到下一个 dword。因此它等价于"每 4 字节一段的大整数加法"，段间独立。
- 三者的判别方法很简单：在首个出现 `p_i + k_i >= 0x100` 的位置之后看下一个字节是否正确；逐字节实现会在这里开始偏移，字级实现会在 4 字节边界处偏移，大整数实现不会。
- 选择建议：CTF 里长度通常 <4 KiB，用大整数语义最省心（Python 原生大整数一行搞定），也最容易在本地复算验证。
- **一眼区分技巧**：把密文与明文逐字节相减，若差值在某个位置之后整体加 1，说明该处发生了进位且解码器按字节处理；若差值始终是同一序列，说明解码器按整段处理且当前样本恰好没有进位。

### 减法链与借位位置定位

- 减法编码 `c_i = (p_i - k_i) mod 256` 与加法同构（取 `k' = 256 - k`），但解码时的借位方向相反：`p_i < k_i` 时向高位借 1，误差向后传播。
- 定位借位点的实用方法：把密文与明文逐字节相减，若某处差值为 `k_i + 1` 而不是 `k_i`，说明该位置向上借了一位；连续多处出现 `+1` 说明借位链在传播。
- 减法链常与"反向解码"搭配：stub 从尾向前 `sub byte [rdi], al`，因为尾部是高位，先减高位在数学上不等价，必须改为 `sbb` 才能保持借位——这点在题面里经常被故意写错，形成"看似能跑、其实只在无借位数据上正确"的陷阱。
- 8 位 `sub` 与 32 位 `sub` 的借位边界不同：`sub al, bl` 只影响 8 位，`sub eax, ebx` 影响 32 位；混用时表现为"每 4 字节重置一次误差"。
- 校验时不要只看最终明文，要看**中间状态的借位标志**：在 gdb 里 `p $eflags` 的 CF 位，与离线模拟的借位序列逐位对比，才能在第一个分歧点停下。

### 无 XOR 循环的 stub 形态

- 常见编码：`add byte [rsi+rcx], al`（`00 04 0e`）、`sub byte [rsi+rcx], al`（`28 04 0e`）、`add dword [rdi], eax`（`01 07`）、`sub dword [rdi], eax`（`29 07`）。
- `0x00` 与 `0x28` 这类 opcode 本身可能就是坏字符（字符串入口必禁 `\x00`），此时改用 `0x01`/`0x29`（32 位形式）或 `0x04`/`0x2c`（`al, imm8` 形式，`04 xx` / `2c xx`），代价是每字节一条指令、stub 变长。
- 循环控制通常用 `lodsb`/`stosb` 或 `add rcx, 1; cmp rcx, len; jne`；`inc/dec` 不改变 CF，恰好适合与 `adc` 链共存，这是老派 shellcode 的惯用手法。
- 寄存器选择直接决定 modrm 字节：`[rsi+rcx]` 的 modrm 是 `0x0e`，`[rdi]` 是 `0x07`，两者都不含 `\x00`；选 `[rax]` 会引入 `0x00`，在字符串入口直接失效。
- 需要自修改时，把 `add [mem], reg` 的目标指向解码区本身，等于"边解码边执行"；此时必须保证已解码部分不被后续写入覆盖，顺序错一位就会执行到半解码指令。

### 常量拆分与坏字符规避

- 若立即数 `k` 含坏字符，拆成 `k = a + b` 后写成 `add al, a; add al, b`（8 位回绕下严格等价）；也可拆成 `sub al, -a` 之类的等价形式，具体看哪条指令的 opcode 不在禁集。
- 拆分不是无损的：多一条指令意味着多 2 字节，且两次操作之间存在中间状态；若中间被信号打断并 dump，会看到"半个常量"，对检测方反而是特征。
- 32 位立即数更麻烦：`add eax, imm32`（`05 xx xx xx xx`）的 4 字节立即数很难全部避开 `\x00`；常见做法是先 `push imm8; pop rax` 构造，再用 `add [mem], al` 逐字节处理。
- 常量拆分也会影响进位：`add al, a; add al, b` 在 8 位下等价于加 `a+b mod 256`，但若后续紧跟 `adc`，两条指令会产生两次进位，语义就变了；拆分只能用于不依赖 CF 的路径。
- 坏字符复核要覆盖三处：stub 指令字节、立即数、被写入的数据。三者任一命中都应在生成阶段报错，而不是等到运行时截断。

### 字长、端序与对齐

- 小端下"低位字节在低地址"，大整数加法正好从低地址开始进位，与 x86 的内存顺序天然一致；在大端平台（部分 MIPS/PowerPC）上必须反转，否则进位方向整体颠倒。
- `add dword ptr [rdi], eax` 的对齐要求：x86 允许非对齐访问，性能略降；ARM64 的 `ldr/str` 对某些形式要求对齐，未对齐会触发异常或由内核修复（取决于 `SCTLR_EL1.A`），跨架构移植时必须显式处理。
- 尾部不足一个字长时，字级 stub 会越界写 1–3 字节；正确做法是把长度向下取整到字长，尾部用 `add byte` 单独处理，或在缓冲区尾部预留 8 字节填充。
- `adc`/`sbb` 链的进位状态是全局的：进入 stub 前应先 `clc`（清 CF）或用 `pushfq; popfq` 保存/恢复，否则上一个函数遗留的 CF 会让首字节就错。
- 验证端序假设的最快方式：构造明文全 `0x00`、密钥全 `0x01` 的用例，看解出的内容是否呈"每 256 字节进位一次"的规律；不规律就说明字长或端序搞错了。

### 进制与多字节读法：从 2 字节到 8 字节

- **2 字节**：`add word ptr [rdi], ax`（`66 01 07`），进位只到第 16 位，超出部分丢弃；适合 "2048 字节以内、每段 2 字节独立" 的题。
- **4 字节**：`add dword ptr [rdi], eax`（`01 07`），是 32 位时代最常见的批量形式，进位在第 32 位处截断。
- **8 字节**：`add qword ptr [rdi], rax`（`48 01 07`），一条指令处理 8 字节，stub 最短，但对齐与尾段问题最突出。
- **读法与端序绑定**：小端下低地址是低位，大整数进位正好从低地址开始；把密文当"十六进制字符串"人工核算时，最左字符对应最高位，正好与内存顺序相反，是手算错误的头号来源。
- **分段读入即断链**：一次只 `read` 4 字节而密钥流跨段，进位无法传播；要么整段读入，要么把大整数常量拆成每段独立的小整数（等价于降低语义强度）。
- **长度不是字长整数倍**：必须向下取整后单独处理尾段；把缓冲区尾部 `memset` 成 `0x00` 再整段加，会让尾部字节变成 `K` 的低位，反而更容易被识别。

| 字长 | 指令形式 | 进位边界 | 典型错解 |
| --- | --- | --- | --- |
| 1 字节 | `add byte [rsi], al` | 无（模 256） | 误以为会向高位进位 |
| 2 字节 | `add word [rdi], ax` | 16 位 | 与逐字节混用导致每 2 字节重置 |
| 4 字节 | `add dword [rdi], eax` | 32 位 | 尾部不足 4 字节时越界写 |
| 8 字节 | `add qword [rdi], rax` | 64 位 | 非对齐访问在 ARM64 上异常 |

### 时效性：当前版本窗口与失效分层

- **固定单常量加法（单字节或双字节，2010 年前后常见）**：已封堵。对 0–255 枚举平移量做卡方检验，在毫秒级即可命中；YARA 对 `add [rsi+rcx], al` 这类 stub 字节序列也有现成规则。
- **滚动常量加法（每字节常量不同）**：条件可用。本质上等价于 XOR 族的密钥流，强度取决于常量序列的周期与不可预测性；周期 ≤ 16 时自相关会直接暴露。
- **大整数进位链**：条件可用，且带错误传播特性。适用前提是解码器能一次性拿到整段缓冲；分片读取会破坏进位语义，被迫退化为逐段独立。
- **`adc`/`sbb` 显式进位链**：条件可用但不稳定。CF 会被信号处理、调试器单步、部分 `popf` 语义破坏；工程上必须 `pushfq` 保护，CTF 里则应假定"单步调试会改变结果"。
- **Linux 6.10+ `mseal(2)`**：2024-07 起，被 seal 的 VMA 拒绝 `mprotect` 权限变更；"先写后改可执行"的两步法在 sealed 区 `EPERM`，与编码方式无关，是环境级约束。
- **Win10 1709+ ACG / Win11 22H2+ XFG**：动态代码生成被拒、间接调用目标需符合原型哈希；加法解码本身不受影响，受影响的是"解码完怎么跳过去"，需要走已注册的合法入口。
- **ARM64 BTI/PAC（Android 12+、Linux 6.x，视编译与硬件）**：`br` 到刚解码完的数据页会缺少 landing pad 而触发分支异常；纯数据编码没问题，入口页属性才是瓶颈。
- **检测侧（2025）**：CrowdStrike 在 2025-06 把 patchless AMSI 与硬件断点关联起来，说明 DR 寄存器监控已进入实战；对自解码而言，这意味着"对缓冲区的批量写"可被 watchpoint 捕获，编码只改变字节、不改变写行为。

## 攻击链与解题流程

### Step 1 判定过滤粒度：禁字节还是禁语义

**目的**：区分"字节黑名单"与"指令/关键字黑名单"，决定是换指令形式还是整体换编码族。
**命令**：
```bash
python3 - <<'PY'
bad = {0x00, 0x0a, 0x0d, 0x20}
print("xor 族命中:", sorted(hex(b) for b in range(0x30, 0x36) if b in bad))
print("add/sub 候选:", [hex(b) for b in (0x00, 0x01, 0x04, 0x28, 0x29, 0x2c) if b not in bad])
PY
```
**失败分支**：若连 `0x01`/`0x29` 都被拦，说明过滤接近"全字节白名单"，放弃指令级绕行，转字符集编码（见 `pwn-shellcode-alphanumeric-x64.md`）。
**判据**：能列出至少一条 opcode 与一条立即数形式同时可用的组合，否则本编码族不适用。

### Step 2 判定解码语义：逐字节、字级还是大整数

**目的**：确定进位边界，避免在首个溢出点之后整体偏移。
**命令**：
```python
def dec_byte(c, k):
    return bytes((x - y) & 0xff for x, y in zip(c, k))
def dec_word(c, k, w=4):
    out = bytearray(c)
    for off in range(0, len(c) - w + 1, w):
        v = int.from_bytes(out[off:off+w], "little")
        out[off:off+w] = ((v - int.from_bytes(k[off:off+w], "little")) & ((1 << (8*w)) - 1)).to_bytes(w, "little")
    return bytes(out)
```
**失败分支**：两种实现给出不同结果时，取"校验值能对上"的那一种；若都没有校验值，用 `capstone` 反汇编两种结果，选指令边界合理的那份。
**判据**：首个 `p_i + k_i >= 0x100` 的位置之后，两种实现的差异方向与预期一致。

### Step 3 处理借位与常量拆分

**目的**：让立即数通过坏字符过滤，同时保持进位语义不变。
**命令**：
```python
k = 0x9c
parts = [(a, (k - a) & 0xff) for a in range(256) if a not in bad and (k - a) & 0xff not in bad]
print("first valid split:", parts[:3])
```
**失败分支**：若无可行拆分，改用 `push imm8; pop rax` 构造常量，或把常量放进密文尾部由解码器读取；不要用"运行时计算常量"掩盖问题，那会引入额外指令与坏字符。
**判据**：拆分后的每条 `add`/`sub` 指令、每个立即数都不在禁集，且按顺序执行的结果与单条指令一致（用 8 位回绕校验）。

### Step 4 生成 stub 并用 Unicorn 验证写入范围

**目的**：在不启动目标进程的前提下确认 stub 只写它该写的字节。
**命令**：
```python
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
from unicorn.x86_const import UC_X86_REG_RSI, UC_X86_REG_RCX
# 只映射 2 页，故意让缓冲区贴近页尾，观察是否越界
mu = Uc(UC_ARCH_X86, UC_MODE_64)
mu.mem_map(0x1000, 0x2000)
mu.mem_write(0x1000, stub + cipher)
mu.emu_start(0x1000, 0x1000 + len(stub))
print(mu.mem_read(0x1000 + len(stub), 16).hex())
```
**失败分支**：若越界写发生在页尾，缩短解码长度或把缓冲区内移；若 Unicorn 报 invalid instruction，多半是 stub 里混入了数据（长度算错）。
**判据**：`mem_read` 得到的明文与离线结果逐字节一致，且页尾 16 字节未被改动。

### Step 5 落地复现并对比两种解码实现

**目的**：产出可重复的 PoC，并留下"语义选择"的证据链供队友复用。
**命令**：
```bash
gdb -q ./chall -ex 'b *decode_end' -ex run -ex 'x/32bx $rsi' -ex 'p/x $eflags'
strace -f -e trace=mmap,mprotect ./chall
```
**失败分支**：本地正确、远程错位时先查页大小与是否 32 位进程（`uname -m`、`file ./chall`），再查 CF 是否被信号处理污染；远程若开了 CET，跳转失败与解码失败的表现不同，要用 `dmesg` 区分。
**判据**：同一输入连续 3 次结果一致，且与离线两种实现对得上。

## 常见变体与绕过

1. **逐字节加法 + 滚动常量**：`k_{i+1} = k_i + d`，stub 只需一条 `add [rsi+rcx], al` 加一次常量推进。适用于禁用 XOR 又需要密钥流；失效条件是 `d` 为偶数时低比特不变，直方图仍呈规律。
2. **大整数加法（整段进位）**：`C = P + K`，K 为一次性大常量。适用于长度 <4 KiB 的缓冲；失效条件是分片读取，进位链被迫断开。
3. **减法链（借位）**：`C = P - K`，与加法同构。适用于需要让密文整体偏高的场景；失效条件是解码方向写反，借位会系统性偏移。
4. **奇偶混合加减**：偶数位 `add`、奇数位 `sub`。适用于拉平直方图；失效条件是两半的常量必须分别可控，参数空间翻倍。
5. **双常量拆分**：`k = a + b`，两条 `add` 代替一条。适用于立即数命中禁集；失效条件是后续依赖 CF 的指令会看到两次进位。
6. **`adc` 显式进位链**：`adc [rsi], al` 把 CF 带进下一次运算。适用于需要严格大整数语义又不想一次读完；失效条件是任何标志位污染都会让整段失效。
7. **32 位字级批量**：`add dword [rdi], eax` 一次 4 字节。适用于追求 stub 短小；失效条件是尾部不足 4 字节时越界写。
8. **与置换组合**：先按表重排字节，再做加法。适用于同时规避模式匹配；失效条件是置换后进位方向与内存顺序不一致，必须重新推导（见 `pwn-shellcode-ror-permutation.md`）。
9. **反向减法**：从尾向前 `sub`。适用于打乱线性扫描；失效条件是高位先减在数学上不等价，必须换成 `sbb` 并保持借位。
10. **SIMD 批量加减**：`paddb`/`psubb` 一次 16 字节，进位在字节内独立（正好等价逐字节语义）。适用于 x86-64 且需要短 stub；失效条件是 16 字节对齐与尾段处理。
11. **ARM64 `adds/subs` + 条件分支**：利用 NZCV 做循环控制，省掉 `cmp`。适用于 ARM64 且追求指令数；失效条件是 `adds` 会覆盖 CF 等价物，后续 `adc` 语义需重新推导。
12. **每段首字节带进位种子**：每 16 字节段头存一个 8 位种子，段内用 `adc` 传播。适用于强制分段又保留部分进位语义；失效条件是种子本身不可加密，否则段头无法自举。
13. **加法 + 取反组合**：`not byte [rdi]` 后再 `add`，等价于减 `k+1`。适用于同时规避"加法特征"与"减法特征"的规则；失效条件是 `not` 与 `add` 的 opcode 都在禁集时无从下手。

## 工具与脚本模板

- `pwnlib.asm.asm`：生成 `add`/`sub` stub 后立刻做坏字符与长度检查，避免手工拼字节。
- `capstone`：反汇编解码结果，确认首个分歧点之后指令仍然合法。
- `unicorn`：模拟 stub，观察写入范围、寄存器终值与页尾是否被踩。
- `gdb`/`pwndbg`：`p/x $eflags` 看 CF，`catch syscall mprotect` 看权限切换。
- `objdump -D -b binary -m i386:x86-64`：无 ELF 时直接反汇编裸缓冲。
- `xxd -g1`：逐字节核对立即数与 opcode 是否落在禁集。
- `python3 -c "int.from_bytes(...)"`：一行完成大整数解码，比手写循环可靠。
- `strace -f -e trace=mmap,mprotect,memfd_create`：确认运行器的页权限操作。
- `readelf -lW`：定位 `.text` 尾部空隙，判断能否原地解码。
- `perf stat -e instructions,branch-misses`：粗略比较 stub 开销，异常的 branch-misses 往往意味着循环边界写错。
- `qemu-aarch64 -d in_asm`：跨架构验证 `adds/subs` 语义，不用真机。
- `yara`：用 `add`/`sub` 的 stub 字节序列写规则自测，确认密文没有被现成规则命中。
- `radare2`/`rizin` 的 `/ad` 指令搜索：在密文中直接搜 `add byte [rsi]` 一类解码器特征，快速判断是否为已知模板。
- `binwalk -E`：仅在需要排除"整体压缩"时使用，加法编码的熵本身就接近 8。
- `python3 -m timeit`：比较大整数解码与逐字节解码的耗时，长度上万时差异明显，用于决定实现方式。
- `gdb` 的 `set $eflags = $eflags & ~1`：手动清 CF，验证"标志位污染"假设是否成立。

```python
#!/usr/bin/env python3
# 加法/减法链自检：逐字节语义 vs 整段进位语义，输出首个分歧点。
# 用法: python3 chain_check.py <cipher_hex> <key_hex> [add|sub]
import sys

def dec_byte(c, k, op):
    return bytes(((x - y) if op == "add" else (x + y)) & 0xFF for x, y in zip(c, k))

def dec_bigint(c, k, op):
    n = len(c)
    C, K = int.from_bytes(c, "little"), int.from_bytes(k[:n], "little")
    V = (C - K) if op == "add" else (C + K)
    return (V & ((1 << (8 * n)) - 1)).to_bytes(n, "little")

def carry_points(c, k, op):
    # 标出发生进位/借位的字节位置，这些位置是两种语义的分歧来源
    out, carry = [], 0
    for i, (x, y) in enumerate(zip(c, k)):
        s = x + y + carry if op == "add" else x - y - carry
        if op == "add":
            carry = 1 if s > 0xFF else 0
        else:
            carry = 1 if s < 0 else 0
        if carry:
            out.append(i)
    return out

def main():
    c = bytes.fromhex(sys.argv[1])
    k = bytes.fromhex(sys.argv[2])
    op = sys.argv[3] if len(sys.argv) > 3 else "add"
    a, b = dec_byte(c, k, op), dec_bigint(c, k, op)
    diff = [i for i in range(len(c)) if a[i] != b[i]]
    print(f"op={op} len={len(c)} first_diff={diff[0] if diff else None} diff_count={len(diff)}")
    print("carry/borrow at:", carry_points(c, k, op)[:16])
    print("byte-wise head :", a[:16].hex())
    print("bigint   head :", b[:16].hex())

if __name__ == "__main__":
    main()
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码后前 N 字节正确，之后整体偏移 1 | 把字级加法当成逐字节，进位未跨字节传播 | 用 `dec_word(w=4)` 与 `dec_byte` 对比首个分歧点 |
| 反向 `sub` 解码在大整数数据上失败 | 高位先减不满足借位方向，需 `sbb` | 构造含借位的用例，看首个错误位置 |
| `adc` 链首字节就错 | 进入 stub 前 CF 未清零，沿用调用者的标志 | stub 入口 `clc`，或 `pushfq/popfq` 包裹 |
| 尾部 1–3 字节变成乱码 | 字级循环越界或残留未解 | 长度取整到字长，尾段单独 `add byte` |
| 常量拆分后结果仍错 | 拆分引入了额外进位，后续 `adc` 多算一次 | 拆分只用于不依赖 CF 的路径 |
| 32 位进程上结果与 64 位模拟不符 | 地址/寄存器宽度不同，`add [rdi]` 被截断 | `file ./chall` 确认位数后重新模拟 |
| ARM64 上解码正确但循环不退出 | `adds` 覆盖了 NZCV，条件分支判断错 | 用 `qemu-aarch64 -d in_asm` 看标志使用 |
| 密文含 `\x00` 但在本地能跑 | 本地 `read` 入口不截断，远程走的是 `strcpy` | 比对两端入口函数，必要时改用非零常量 |
| 大整数解码整体正确，但末尾 8 字节错 | 缓冲区尾部被 `memset` 填充，参与了大整数运算 | 只对 `len` 范围内的字节做整数转换 |
| `paddb` 版本结果与标量版本不同 | SIMD 不跨字节进位，等价逐字节语义而非大整数 | 明确目标语义后再选 SIMD |

## 进阶方向

- **与 XOR 组合**：先加法再异或，两者的进位/密钥流独立，参数空间相乘；验证时要分别固定一个变量（见 `pwn-shellcode-rolling-xor.md`）。
- **与置换组合**：置换改变字节顺序，进位语义随之改变，必须重新推导"哪一端是低位"（见 `pwn-shellcode-ror-permutation.md`）。
- **自修改解码**：把 `add` 的目标指向自身代码，边改边执行；顺序与指令缓存刷新是主要风险。
- **大整数编码的完整性价值**：进位传播天然带错误扩散，可用于"解码失败即静默退出"的设计，减少半解码态被 dump。
- **SIMD/NEON 批量化**：`paddb`/`add v.16b` 把 stub 压到十几条指令，代价是对齐与尾段处理变复杂。
- **检测侧对抗**：加法编码不改变"批量写内存"的行为特征，硬件断点/watchpoint 仍能捕获；研究重点应转向写入节奏而非字节形态。
- **跨架构移植**：大端平台需反转端序，ARM64 需注意对齐与 NZCV，RISC-V 需用 `add`/`sub` 加显式进位模拟 `adc`。
- **错误扩散的正面用法**：重载明文尾部 4 字节做校验，解码错误必然对不上，等于自带完整性检查。
- **长度自描述**：把长度写成"可打印两位十进制"，与加法解码器配合时只需两条 `imul/add`，比二进制长度字段更抗 `\x00` 过滤。
- **写入节奏对抗**：把整段 `add` 拆成多轮、每轮之间插入无意义读取，改变 watchpoint 捕获到的写入模式；代价是 stub 变长、失败分支变多。
- **测试矩阵**：空输入、长度 1/3/7、含借位、不含借位、跨页，五个用例覆盖绝大多数语义错误。

## 参考来源

1. [x86 and amd64 instruction reference（Felix Cloutier）](https://www.felixcloutier.com/x86/index.html)（访问于 2026-12-14）
2. [pwnlib.encoders — Encoding Shellcode](https://docs.pwntools.com/en/stable/encoders.html)（访问于 2026-12-14）
3. [Writing IA32 Restricted Instruction Set Shellcode Decoder Loops（full-disclosure 公告）](https://lists.openwall.net/full-disclosure/2004/11/16/29)（访问于 2026-12-14）
4. [English Shellcode（Mason et al., CCS 2009）PDF](https://www.cs.jhu.edu/~sam/ccs243-mason.pdf)（访问于 2026-12-14）
5. [Writing YARA rules](https://yara.readthedocs.io/en/latest/writingrules.html)（访问于 2026-12-14）
6. [mprotect(2) — Linux manual page](https://www.man7.org/linux/man-pages/man2/mprotect.2.html)（访问于 2026-12-14）
7. [memfd_create(2) — Linux manual page](https://man7.org/linux/man-pages/man2/memfd_create.2.html)（访问于 2026-12-14）
8. [Control-flow Enforcement Technology (CET) Shadow Stack — Linux kernel docs](https://docs.kernel.org/arch/x86/shstk.html)（访问于 2026-12-14）
9. [Exploit protection reference — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)（访问于 2026-12-14）
