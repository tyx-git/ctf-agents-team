---
title: "CTF Pwn - 多态引擎：指令替换与寄存器轮换"
categories: ["pwn"]
topics:
  - "同语义指令替换与寄存器轮换"
  - "变体集列级对齐与模板反推"
  - "字节级与函数级相似度聚类"
  - "CFG/XFG、CET 与调用栈的分层失效"
  - "CTF 输入约束下的变体收敛"
signals:
  - "同一逻辑存在多份字节不同、行为一致的副本"
  - "解码 stub 在 r8–r15 间轮换，add/sub/xor 三选一"
  - "同族样本 YARA 命中率低于 40%"
  - "熵 6.4–7.4，但仍能按 0x48/0x4C 前缀切出指令"
  - "附件含 generator.py、seed 或 mutate 字样"
  - "变体长度抖动 5%–30%，入口偏移随长度漂移"
  - "EDR 首次执行告警、后续变体静默"
load_when: "当样本出现同语义多编码副本、需要判断是引擎生成还是手写 stub，并据此选择聚类、模板反推或逐样本还原路线时加载本文"
---

# CTF Pwn - 多态引擎：指令替换与寄存器轮换

> **适用版本**：Windows 10 22H2 / Windows 11 22H2–25H2（CFG 自 Win8.1、XFG 自 Win11 22H2）；Linux 6.1–6.18 LTS（CET 取决于硬件）；macOS 13–26；以 x86-64 为主
> **最后更新**：2026-12-14
> **覆盖**：解释引擎如何在保持语义的前提下批量产出字节不同的解码 stub，以及拿到变体集后如何反推模板、评估检测面
> **参考**：SilentMoonwalk / Moonwalk++、YARA、PE-sieve
> **边界**：本文只讲“同一语义的多份编码”如何生成与归并；单条 stub 的指令级多态细节见 `pwn-shellcode-rolling-xor.md`，改结构而非改编码的路线见 `pwn-metamorphic-engine.md`，控制流缓解的绕过见 `pwn-windows-cfg-bypass.md`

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

多态引擎的判据不在“有没有加密”，而在“同一逻辑是否存在多个合法编码”。先量三件事：长度、熵、重复。

| 看到什么 | 意味着什么 | 下一步 |
|---|---|---|
| 同一附件出现 3 份以上、行为一致但字节差异 >30% | 引擎批量生成，存在模板 | 走列级多数投票（工具节脚本） |
| stub 里连续出现 `push r8..r15` / `pop` 对称序列 | 寄存器轮换，且作者在意 ABI 保存 | 检查是否漏恢复 callee-saved |
| 等长但字节全异的副本 | 等长替换引擎（xor↔sub、lea↔add） | 逐字节 diff，变列即槽位 |
| 熵 6.4–7.4 且首字节分布集中 | 编码后仍保留指令节奏，不是压缩 | 用 REX 前缀 0x48/0x49/0x4C/0x4D 切边界 |
| YARA 只命中第一版，后续样本不中 | 规则锚在固定字节串上 | `yara -s` 看命中偏移，判断锚点是否常量 |
| 变体长度差 5%–30%，入口偏移跟着变 | 变长替换 + 自描述长度 | 读前 4 字节 LE 长度字段 |
| 附件里有 `generator.py` / `seed` / `mutate` | 直接给了引擎 | 优先逆生成器而不是逆样本 |
| EDR 只报首次执行 | 行为层仅首采到 | 检测侧已转向行为与调用栈 |
| 同一函数在二进制里有 2 份语义相同实现 | 双副本 + 运行时二选一 | 找选择条件（CPUID/时间/全局量） |

落地顺序：先确认“是否有引擎”（多副本），再确认“引擎改的是哪一层”（等长/变长/结构），最后才决定逆模板还是逐样本手工还原。顺序颠倒会在单样本上耗尽时间。

三个可量化指标，建议先算再判断：

- **重复率**：样本两两做 16 字节块级 Jaccard，>0.6 基本同族；<0.2 说明引擎改的是数据段而非 stub。
- **变列率**：等长对齐后变化列占比 10%–25% 是典型寄存器轮换；>40% 更像逐字节加密。
- **长度方差**：标准差/均值 <0.02 是等长替换，0.05–0.3 是变长替换，>0.5 要怀疑混入随机填充。

## 核心知识点

### 语义等价的可替换指令集

x86-64 上“看起来等价”的替换实际受四个约束：EFLAGS 活性、栈偏移、指令长度、字节集（坏字符）。常见替换的真实差异：

| 原指令 | 替换 | 长度变化 | EFLAGS 差异 | 何时不能用 |
|---|---|---|---|---|
| `xor eax,eax` | `sub eax,eax` | 0 | 无，两者都清 CF/OF 并置 ZF | 几乎总能换 |
| `add r,1` | `inc r` | -1 | **inc 不改 CF** | 后续有 `jc/jnc/adc/sbb` |
| `mov r,imm` | `push imm; pop r` | +1~+3 | 无 | 栈不可写或需保 16B 对齐 |
| `lea r,[base+disp]` | `add r,disp` | -1~-3 | **lea 不改 flags** | 后续依赖 flags |
| `test r,r` | `cmp r,0` | 0 | 相同 | 一般可换 |
| `and r,0xff` | `movzx r,r8b` | +1 | and 改 flags | 后续依赖 ZF/SF |
| `xchg a,b` | 三次 `xor` | +2 | 改 flags，且 a==b 时清零 | a、b 可能指向同一寄存器 |
| `jmp short` | `push ret` | +2 | 无 | CET shadow stack 开启 |

真正“随便换”的只有不写 flags 的那几条（mov/lea/push/pop/xchg）。引擎作者通常先做活性分析，只在 flags 死区插入替换；还原时反过来用——**先找 flags 被读取的位置，那里一定没被替换**，可作为骨架锚点。

替换还会改动长度分布，这是比字节更稳的判据：等长替换后长度直方图只有一根柱；只在少数槽位做变长替换时呈双峰；前缀填充会让每个变体整体平移 1–3 字节而内容不变。统计直方图比看单样本快得多，也能立刻区分“引擎”与“打包器”。

### 寄存器轮换与活性分析

轮换的合法集合由 ABI 决定，不由“看起来没用”决定。

- SysV x86-64：参数 `rdi rsi rdx rcx r8 r9`，返回 `rax`，易失 `r10 r11`；`rbx rbp r12–r15` 必须保存恢复。
- Windows x64：参数 `rcx rdx r8 r9`，调用前需预留 0x20 字节 shadow space；`rbx rbp rdi rsi r12–r15` 非易失。
- 两条硬约束：进入 shellcode 时 `rsp` 通常 16B 对齐，轮换多 push 一个寄存器就破坏对齐，后续 `movaps/movdqa` 直接 #GP；`rbp` 被当帧指针时轮换等于自毁。

工程上常用“保守轮换”：只在 `rax rcx rdx r8 r9 r10 r11` 里选，且进入时先 `pushfq` 保存 flags。这牺牲变体数换稳定性，正好解释真实样本的变体空间为何常远小于理论值。

### 变体空间与检测面

理论变体数 = 寄存器选择^k × 指令选择^m；实际有效变体被长度、坏字符、对齐三重裁剪，通常只剩理论的 1/10 到 1/100。检测侧有四层，多态对它们效力完全不同：

1. 字节签名（YARA、ClamAV）：多态直接有效，前提是规则锚在可变字节上。
2. 模糊哈希（ssdeep、TLSH）：对 >200B 样本仍能聚成一簇，多态只降相似度、不改族。
3. 函数级结构（BinDiff、Diaphora）：等长替换几乎不影响结构相似度。
4. 行为与调用栈（ETW-TI、Elastic 的 call stack 富化）：多态完全无效——指令换了，调用序列没变。

| 检测层 | 代表工具 | 多态带来的收益 | CTF 里是否常模拟 |
|---|---|---|---|
| 字节签名 | YARA / ClamAV | 高，改锚点即失效 | 是 |
| 模糊哈希 | ssdeep / TLSH | 中，降相似度但不改族 | 偶尔 |
| 函数结构 | BinDiff / Diaphora | 低，等长替换近似无感 | 少见 |
| 行为与栈 | ETW-TI / call stack | 无 | 2025 后增多 |

2025-11 的可复现实验给出量级：11 个惰性多态变体 × 8 类变异，商业 AV 平均检出 34%，YARA/Sigma 74%，EDR 76%，三层融合约 92%（FPR 3.5%）。结论是**单纯做多态，收益主要落在第一层**——而这一层恰是 CTF 最常模拟的。

### 从变体集反推模板

N 个变体做列级多数投票，是成本最低、最稳的模板反推法：

- 按最短长度截齐，逐列取众数；众数占比 <90% 的列标记为槽位。
- 槽位连续且长度固定 → 寄存器字段（ModRM.reg/rm）或立即数。
- 槽位长度抖动 → 变长替换或冗余前缀填充。
- 槽位落在数据段而非代码段 → 引擎同时改了嵌入数据，投票会失效。

槽位定位后把模板喂给反汇编器即得“骨架”；再用任一变体覆盖槽位，即可验证骨架可执行。对 CTF 而言这一步常常直接暴露“每队 flag 不同”的生成逻辑。

### 时效性：当前版本窗口与失效分层

| 技术 | 引入/窗口 | 当前状态 | 被谁取代或压制 |
|---|---|---|---|
| 字节级多态绕静态签名 | 长期有效 | 条件可用 | 2025 起三层融合（AV 34% / 规则 74% / EDR 76% / 融合 92%） |
| CFG（Win8.1+） | 间接调用目标白名单 | 条件可用 | 新基本块不在 bitmap 内即崩溃 |
| XFG（Win11 22H2+） | 调用点按函数原型哈希校验 | 条件可用 | 替换不改变原型时仍放行，改原型即拒 |
| CET shadow stack | Win10 20H1 起支持，Win11 按硬件默认 | 已封堵（针对 `push ret` 型替换） | 24H2 内核 shadow stack 研究（2025）把边界推到内核 |
| ETW-TI 用户态规避 | 内核侧 provider | 已封堵 | 用户态补丁无效，多态改不了采集 |
| 调用栈检测 | Elastic 2025-06 运营化 | 压制多态 | 2025-12 Moonwalk++ 把战场移到栈与睡眠期 |
| BeaconGate / sleepmask 代理 | Cobalt Strike 4.10（2025-06） | 条件可用 | 需 sleepmask 支持，栈形状仍可被建模 |

必须写清楚：多态引擎的“免杀”是**静态层**的免杀。2025–2026 检测重心已移到调用栈与内存 provenance，指令替换在这一层不产生收益。CTF 若只给 YARA 规则，多态够用；若给行为日志，就得换路线。

窗口判断有一条经验：只要目标环境同时存在（a）EDR 行为规则与（b）内存扫描，多态就只能当“过静态规则”的一层用；两项缺一，才值得把变体数拉满。

### 引擎输出契约与 CTF 收敛

可复用的引擎输出三件套，缺一不可：

1. stub：解码循环，长度固定或自描述。
2. 密文体：流式时长度等于明文，分组时按块补齐。
3. 元数据：长度字段、入口偏移、seed。

元数据建议固定成可解析前缀，避免入口偏移随变体漂移：

```text
+0x00 u32 magic       'PENG'
+0x04 u32 body_len    密文体长度（不含 stub）
+0x08 u16 entry_off   stub 相对体首偏移
+0x0a u16 flags       bit0=32/64 位，bit1=是否带自校验
+0x0c u64 seed        0 表示引擎内随机
```

CTF 真正卡人的是**入口约束**：输入口可能只允许可打印字符、禁 `\x00`、长度上限 200B。此时收敛顺序为：先砍变体空间（固定寄存器集合），再砍编码（换 32 位立即数表示以避开 0x00），最后才考虑两阶段（第一段只把第二段搬进可写页）。反过来做，通常死在长度上。

另外注意幂等性：固定 seed 的引擎同输入同输出，取证价值高；用 `getrandom` 的引擎每样本都不同，只能按模板归一。

## 攻击链与解题流程

### Step 1 确认是否为引擎产物

- **目的**：区分“手写 stub + 单次加密”与“引擎批量生成”，决定逆模板还是逐样本逆。
- **命令**：`for f in samples/*; do python3 -c "import sys;d=open(sys.argv[1],'rb').read();print(len(d),len(set(d)),round(sum(d)/len(d),1))" "$f"; done`
- **失败分支**：只有单样本时无法投票，跳到 Step 3 的单样本对齐；若长度全同而字节全异，按“等长替换”处理，先做逐字节 diff。

### Step 2 定位解码 stub 与入口

- **目的**：找到 stub 起点（常见特征为全寄存器 push/pop、`call $+5`、`fnstenv`），并确认入口偏移。
- **命令**：`objdump -D -b binary -m i386:x86-64 --adjust-vma=0x1000 blob.bin | head -80`
- **失败分支**：若反汇编明显错位，改用 capstone 从每个偏移试解，取“连续合法指令最长”的偏移；仍失败则判为数据段前置，从 `0x48/0x4C` 前缀处重来。

### Step 3 列级对齐与多数投票

- **目的**：从变体集得出模板骨架与可变槽位，确定“引擎改了哪一层”。
- **命令**：`python3 poly_vote.py samples/*`（脚本见工具节，只读样本、结果写 `template.bin`）
- **失败分支**：长度不一致时先用 `difflib.SequenceMatcher` 做 LCS 对齐再投票；若槽位占比 >40%，说明样本不属同族或中间夹了随机填充。

### Step 4 用检测侧复现

- **目的**：验证“变体是否真的绕过规则”，避免自我感觉良好。
- **命令**：`yara -s -r rules.yar samples/ ; ssdeep -b -c -d samples/* | tail -20`
- **失败分支**：规则仍高命中时看 `-s` 的偏移，若命中的是 PE 头/常量表，改模板而非改指令；若命中在槽位附近，说明该槽位仍是强特征，需换编码方式。

### Step 5 收敛到 CTF 可利用形态

- **目的**：满足坏字符、长度、可打印等入口约束，产出可提交的 payload。
- **命令**：`python3 -c "d=open('v.bin','rb').read();print(len(d),[hex(i) for i,b in enumerate(d) if b in (0,9,10,13,0x20,0x25)][:12])"`
- **失败分支**：若变体必然含 0x00，改立即数表示（`mov eax,imm32` → `push imm8; pop rax`）；若长度超限，退到两阶段或换 32 位编码空间。

五步走完后按下面判读，避免在错误分支上继续投入：

- 模板槽位 <25% 且长度方差小 → 等长替换引擎，直接改骨架即可复用。
- 槽位集中在数据段 → 引擎连常量表一起随机化，需先分离代码/数据再投票。
- YARA 命中偏移固定在 `0x00–0x40` → 命中的是头或元数据，不是解码逻辑，改头比重写 stub 便宜。
- 变体间 TLSH 距离 <30 → 同族，检测侧聚类仍有效，别指望多态过模糊哈希。

## 常见变体与绕过

下列十二种是引擎实际会组合的槽位，按“改动代价/失效条件”排序，越靠前越便宜：

- **纯寄存器轮换（等长）**：只改 ModRM 的 reg/rm 字段，长度不变。失效条件是被换入 callee-saved 而返回前未恢复。
- **等长指令替换**：`xor↔sub`、`test↔cmp`。失效条件是分支依赖 CF 或 SF 的细节语义。
- **变长替换**：`lea↔add`、`mov↔push+pop`。失效条件是后续相对跳转的位移未同步重算。
- **冗余前缀填充**：加 REX/段前缀/`66`/`67`。失效条件是会改变操作数宽度或直接 #UD。
- **指令序重排**：交换无依赖指令。失效条件是内存别名或隐式 flags 依赖。
- **短跳转织入**：`jmp +1` 或 `jmp short` 跨过填充。失效条件是 CFG bitmap 不含新块。
- **双副本 + 条件选择**：两套等价 stub 运行时二选一。失效条件是选择条件本身成为强指纹。
- **立即数编码变体**：`imm8` 符号扩展 vs `imm32`。失效条件是长度变化破坏对齐。
- **调用约定变体**：`ret` vs `ret n` 平衡栈。失效条件是栈状态不对齐导致宿主崩溃。
- **等价零化**：`xor eax,eax` / `mov eax,0` / `sub eax,eax`。失效条件是依赖 upper-bits 或 flags。
- **段前缀访问**：用 `fs`/`gs` 前缀读 TLS 替代直接寻址。失效条件是目标进程未初始化对应基址。
- **等价栈操作**：`push imm; pop r` 替代 `mov r,imm`。失效条件是栈处于只读页或需保持对齐。

## 工具与脚本模板

1. **pwntools**：`python3 -c "from pwn import *;print(disasm(asm('xor eax,eax')))"`，用来快速验证替换后的字节。
2. **Keystone**：`ks.asm("sub eax,eax")`，生成变体时比手写字节可靠。
3. **Capstone**：线性扫描 + 指令边界校验，`md.disasm(buf, base)` 逐个偏移试解。
4. **objdump / llvm-objdump**：`objdump -D -b binary -m i386:x86-64 --adjust-vma=0x1000 blob.bin`。
5. **rizin / radare2**：`rizin -q -c 'pi 24' blob.bin`，交互式看 stub 前后文。
6. **YARA**：`yara -s -r rules.yar samples/`，命中偏移是最重要的信息。
7. **ssdeep**：`ssdeep -b -c -d samples/*`，短样本阈值调到 20 以下才有意义。
8. **TLSH**：`python3 -c "import tlsh;print(tlsh.hash(open('a.bin','rb').read()))"`，对 <200B 比 ssdeep 稳。
9. **BinDiff / Diaphora**：函数级相似度，判断“替换是否改变了结构”。
10. **capa**：`capa -vv sample.exe`，看是否命中“解码循环”类规则。
11. **PE-sieve**：`pe-sieve64.exe /shellc /dmode 3`，看内存中是否出现非映像可执行页。
12. **unicorn**：把 stub 单独映射到 `0x1000` 并跑 N 步，验证替换后寄存器/内存轨迹一致。
13. **xxd / hexdump**：`xxd -g1 -l 256 blob.bin`，先肉眼确认 stub 附近有无对齐填充。
14. **radiff2**：`radiff2 -c a.bin b.bin`，统计变体间差异字节数，比 difflib 快。
15. **qemu-x86_64**：`qemu-x86_64 -d in_asm ./blob`，没有原生环境时对比指令轨迹。

```python
#!/usr/bin/env python3
"""poly_vote.py —— 变体集列级多数投票 + 相似度，只读样本。"""
import sys, glob, math, difflib
from collections import Counter


def entropy(b):
    if not b:
        return 0.0
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in Counter(b).values())


def vote(blobs):
    """按最短长度截齐，逐列取众数；一致率 <90% 的列记为槽位。"""
    m = min(len(b) for b in blobs)
    tmpl, slots = bytearray(), []
    for i in range(m):
        col = [b[i] for b in blobs]
        best, cnt = Counter(col).most_common(1)[0]
        tmpl.append(best)
        if cnt < len(col) * 0.9:
            slots.append(i)
    return bytes(tmpl), slots


def main(paths):
    blobs = [open(p, "rb").read() for p in paths]
    print(f"[*] 样本 {len(blobs)} 个，长度 {[len(b) for b in blobs]}")
    tmpl, slots = vote(blobs)
    print(f"[*] 模板 {len(tmpl)}B，槽位 {len(slots)} 个：{slots[:16]}")
    print(f"[*] 模板熵 {entropy(tmpl):.3f}")
    for i in range(1, len(blobs)):
        sim = difflib.SequenceMatcher(None, blobs[0], blobs[i]).ratio()
        ham = sum(x != y for x, y in zip(blobs[0], blobs[i]))
        print(f"    vs#{i}: similarity={sim:.3f} hamming={ham}")
    open("template.bin", "wb").write(tmpl)  # 仅用于人工比对
    print("[*] 模板已写入 template.bin")


if __name__ == "__main__":
    main(sys.argv[1:] or sorted(glob.glob("samples/*")))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
|---|---|---|
| 执行到 `movaps` 处 SIGSEGV | 轮换多 push 一个寄存器，栈未 16B 对齐 | gdb 里 `p $rsp & 0xf`，应为 0 |
| 条件跳转走错分支 | `inc/dec` 替换了 `add/sub`，CF 未更新 | `pushfq` 前后对比 rflags |
| 返回宿主后崩溃 | 轮换用了 callee-saved 未恢复 | 检查 `rbx/rbp/r12–r15` 进出值 |
| YARA 仍命中 | 命中的是数据段常量或 PE 头 | `yara -s` 看命中偏移落在哪一段 |
| 相似度工具全判不同 | 样本 <200B，ssdeep 分块退化 | 换 TLSH 或列级投票 |
| 反汇编整体错位 | 从指令中间字节开始解码 | 逐偏移试解，取合法指令最长者 |
| 变体长度超输入上限 | 变长替换逐条累积 | 统计长度分布，预留 15% 余量 |
| 模板投票得到乱码 | 样本不同族，或引擎每轮改数据段 | 先按长度聚类再投票 |

## 进阶方向

- 与编码层组合：先把 payload 过 `pwn-shellcode-rolling-xor.md` 的编码器，再由多态引擎做 stub 轮换，两层正交、变体数相乘。
- 与缓解面配合：在 CFG/XFG 生效的宿主里，替换只能落在已有合法目标内，见 `pwn-windows-cfg-bypass.md`。
- 语义等价证明：用 angr 对“原块 vs 替换块”做符号执行对比，比人工看 flags 可靠。
- 检测侧建模：把变体集喂给 TLSH 聚类，观察族内距离分布，反推引擎的随机源强度。
- 结构层：当字节层收益见顶，转向 `pwn-metamorphic-engine.md` 的块级重排与不透明谓词。
- 栈层：Moonwalk++ 证明“多态 + 栈伪造 + 内存加密”可组合，单点技术已不足以绕过 2026 年的调用栈富化。
- ARM64 方向：PAC 下替换 `ret` 类等价序列会被签名校验拦截，需要重新收集可用指令集。
- 量化收益：把“变体数 × 单变体成本”与“检测侧单规则维护成本”画成曲线，找到性价比拐点再决定是否继续加层。

## 参考来源

1. Elastic Security Labs，《Call Stacks: No More Free Passes For Malware》（2025-06-12）：调用栈富化与 `proxy_call`/`image_rop` 等标签。https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware （访问于 2026-12-14）
2. klezVirus，《Malware Just Got Its Free Passes Back!》（Moonwalk++，2025-12-15）：栈伪造 + ROP 内存加密绕过 Eclipse。https://klezvirus.github.io/posts/Moonwalk-plus-plus/ （访问于 2026-12-14）
3. Cobalt Strike，《Dynamically Instrumenting Beacon With BeaconGate》（2025-06-05）：sleepmask 代理 API 调用。https://www.cobaltstrike.com/blog/instrumenting-beacon-with-beacongate-for-call-stack-spoofing （访问于 2026-12-14）
4. Swami 等，《Adaptive Detection of Polymorphic Malware: Leveraging Mutation Engines and YARA Rules》（arXiv:2511.21764，2025-11-25）：8 类变异的检出率对比。https://arxiv.org/abs/2511.21764 （访问于 2026-12-14）
5. Vitale 等，《The Polymorphism Maze: Understanding Diversities and Similarities in Malware Families》（ESORICS 2025）：相似度函数与族内聚类。https://www.s3.eurecom.fr/docs/esorics25_vitale.pdf （访问于 2026-12-14）
6. hasherezade，PE-sieve v0.4.1.1 发布：内存中 shellcode/patched 判定字段。https://github.com/hasherezade/pe-sieve/releases/tag/v0.4.1.1 （访问于 2026-12-14）
7. YARA 官方文档，《Writing YARA rules》：字符串锚点与修饰符语义。https://yara.readthedocs.io/en/stable/writingrules.html （访问于 2026-12-14）
8. Microsoft Learn，《Control Flow Guard》：CFG bitmap 与有效间接调用目标。https://learn.microsoft.com/en-us/windows/win32/secbp/control-flow-guard （访问于 2026-12-14）
