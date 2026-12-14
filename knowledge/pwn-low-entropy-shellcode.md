---
title: "CTF Pwn - 低熵与英文文本 Shellcode"
categories: ["pwn"]
topics:
  - "Shannon 熵、可打印率与字节分布的判读边界"
  - "英文/自然语言形态载荷的编码路线与膨胀代价"
  - "解码 stub 的指令预算与自修改页约束"
  - "YARA math.entropy 与 n-gram 文本相似度检测"
  - "CTF 字符集过滤下的载荷构造与验证"
signals:
  - "载荷可打印率高于 95%，字节几乎全落在 0x20–0x7e"
  - "整段熵在 3.8–4.8 bit/byte，明显低于压缩或加密数据"
  - "hexdump 里能直接读出成句英文（空格、逗号、常见三词组合）"
  - "前 24–64 字节是读-变换-写循环，其后是同一字母表的重复字符"
  - "YARA 规则用 math.entropy 与 math.percentage 组合命中该样本"
  - "二进制含大段单字节填充（如 0x41 重复）后紧跟一段跳转 stub"
  - "解码后长度与原始长度呈固定的 1.5–3 倍比例"
  - "入口只做 isprint/strlen/strchr 校验，之后直接进入执行路径"
load_when: "样本载荷呈低熵、可打印或英文文本形态，需要判断它是编码后的可执行代码、纯数据填充还是隐写载体时加载本文"
---
# CTF Pwn - 低熵与英文文本 Shellcode
> **适用版本**：Linux 6.1–6.12（glibc 2.35–2.41）、Windows 10 22H2 与 11 23H2–24H2、YARA 4.3–4.5、Python 3.10–3.13
> **最后更新**：2026-12-14
> **覆盖**：低熵/可打印/英文文本形态载荷的识别、编码代价估算、静态熵与文本相似度检测面，以及 CTF 约束下的解码 stub 设计与验证
> **参考**：English shellcode（CCS'09）、YARA math 模块、PE-sieve 的 shellc/obfus 判定
> **边界**：本文只处理「让载荷看起来像自然数据或英文文本」这一层；位置相关密钥流见 `pwn-shellcode-rolling-xor.md`，扫描器对抗的整体取舍见 `pwn-moneta-evasion.md`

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

- **可打印率 > 95% 且无高位字节** → 不是压缩/加密产物，字节被约束在文本字母表内 → 先按 64 字节窗口画字母表直方图，找出 stub 与正文的分界，别急着反汇编整段。
- **整段熵落在 3.8–4.8** → 与英文自然语言同档，与 LZ/RC4 后的 7.8–8.0 完全不同档 → 先验空格频率与字母频率，再决定是"真文本"还是"词表映射"。
- **熵 ≈ 6.0 且字符集正好 64 个** → Base64（理论上限 log2(64)=6.0）→ 直接解码看是否得到合法指令流或 ELF/PE 头，别在 6.0 上过度分析。
- **熵 ≈ 4.0 且字符集是 16 个 hex 字符** → hex 文本编码（每字节 2 字符，上限 4.0）→ 剥掉非 hex 字符后按 2:1 还原。
- **大小写混排、字母分布接近均匀但不成句** → 大小写位被当作 1 bit 信道（`isalpha` 过滤题的典型）→ 统计翻转位置还原比特流，再按 8 bit 对齐。
- **前几十字节含 `call/pop` 或 RIP 相对 `lea`** → 解码器需要自定位取得载荷基址 → 顺着找写内存的指令（`mov [reg], al`），那里就是解码循环。
- **解码输出里出现密集 0x00** → 多半是 x86-64 指令流（大量 ModRM/SIB 为 0），说明密钥/表基本正确 → 用 capstone 从偏移 0 反汇编，看是否以 `jmp`/`call` 收尾。
- **执行页内容本身就是纯文本且可执行** → 没有解码器，文本即代码（指令集子集编码）→ 只需确认指令边界，别再找 stub。
- **过滤入口只允许 `isprint`/`isalnum`** → 构造侧必须先算字母表容量（见下表），容量不足时只能两阶段加载。
- **`strings` 输出大段通顺英文但上下文是二进制** → 可能是诱饵、overlay 填充或语言模型生成 → 用 tri-gram 对数似然与"空格是否总在同一位置"分离真英文与伪英文。

## 核心知识点

### 熵的置换不变性：为什么固定密钥异或不改变低熵

- 定义：$H=-\sum p_i\log_2 p_i$，按字节统计，取值 0–8 bit/byte；它只看**符号分布**，不看顺序，也不看语义。
- 单字节异或、单字节加减都是字节空间上的**双射**，只是给直方图做了置换，因此 `H(xor(text,k)) == H(text)`。这解释了一个常见误判：把英文 shellcode 异或一个常量后，熵仍是 4.x，频率分析照样能破。
- 真正抬高熵的手段只有三种：压缩（LZ+熵编码把冗余压掉）、长周期密钥（周期 ≥ 载荷长度，等效一次性密钥）、混入高熵填充（但填充是"区域外"的，见下条）。
- 反过来，**低熵在 CTF 里通常是线索而不是障碍**：它意味着存在一个确定性的可逆变换，先找变换再谈执行。
- 填充只能骗"整文件熵"这种粗规则：YARA 的 `math.entropy(offset, size)` 是**按区间**算的，把 4 KB 随机数据垫在头部，代码区仍然低熵。所以熵塑形必须针对"扫描器会看的那个区间"。

### 文本字母表的容量账

| 字母表 | 符号数 | 每符号比特 | 承载 1 KB 载荷所需长度 | 直接当指令用 |
| --- | --- | --- | --- | --- |
| 全字节 | 256 | 8.00 | 1.00 KB | 是 |
| 可打印 ASCII | 95 | 6.57 | ≈1.22 KB | 极窄子集 |
| 字母数字 | 62 | 5.95 | ≈1.35 KB | 极窄子集 |
| 小写+空格 | 27 | 4.75 | ≈1.69 KB | 否 |
| 4096 词词表 | 4096 | 12.0/词 | ≈3.6–4.5 KB | 否 |

- 容量账要在动手前算完：字母表越"自然"，每字节成本越高，而且解码器本身也要占预算。
- 还要额外留出对齐与尾部 `jmp` 的空间；CTF 的输入长度上限经常正好卡在这个总和上。
- 词表路线把"位"换成"词"，膨胀是 3.6 倍起步，但它是唯一能同时通过"看起来像人写的句子"与"熵低"两项检查的路线。

### 英文文本载荷的三条工程路线

- **词表映射**：字节 → 词表项，解码器持表还原。膨胀最高（3.6× 以上），但词序列可以真正像句子；弱点是词表本身是第二段载荷，必须藏在同一输入里，形成"表+体"的双结构。
- **字符级 n-gram 英语化**：只用 `[a-z ]`，用统计模型挑字母使三元组概率贴近语料。膨胀 2–3×，能过简单的语言模型打分；弱点是长程语义不成立，检测侧用 4-gram 或困惑度（perplexity）阈值仍可分离。
- **只做"像字符串"的伪装**：可打印 + 插入空格与常见词，不做语言模型。成本最低，能对抗 `strings` 后的人眼扫读与"可打印率"规则，对抗不了 n-gram。
- 判别特征：英文空格频率约 17–18%，字母频率 e>t>a>o>i>n，句首才大写，逗号后必有空格。伪英文往往空格率偏低、大写位置随机、双字母组合异常。
- CTF 现实：真正值得走语言模型的题很少，多数题只要求 `isprint` 或"不含 `\x00`"；先把过滤条件抄下来，再决定要不要付语言模型的成本。

### 解码 stub 的指令预算与自修改边界

- 最小 x64 解码循环骨架（只给结构，不给字节）：

  ```
  lea  rsi, [rip+body]      ; 编码体地址，RIP 相对，免基址
  lea  rdi, [rsp+buf]       ; 目标缓冲（栈或预留 RW 页）
  mov  ecx, N               ; 长度
  loop: mov al,[rsi]
        xor al,k            ; 或 add/rol/查表
        mov [rdi],al
        inc rsi
        inc rdi
        dec ecx
        jnz loop
  jmp  rdi
  ```

- 这段约 24–40 字节。**关键矛盾**：若要求 stub 本身也落在可打印字母表内，x64 上 `call/pop`（E8/58）、`jmp rel32`（E9）、`lea`（48 8D）都含不可打印字节，纯可打印 x64 解码器几乎不可行；现实做法是"stub 允许少量异类字节，正文全可打印"。
- 这条事实直接决定检测规则怎么写：对整段做可打印校验会被 stub 打破，规则必须允许 σ 个异类字节，或者只对 stub 之后的部分做校验；反过来，攻击方只要把 8–16 个异类字节放在最前面，就能让"全段可打印"这类规则失效。
- 写目标需要可写页，写后执行需要 X：RWX 或"写 RW、`mprotect` 到 RX"两步；在 ACG（`ProcessDynamicCodePolicy`）进程里 `VirtualProtect` 到可执行会失败（`STATUS_DYNAMIC_CODE_BLOCKED`，0xC0000604），路线直接断掉。
- 另一条极端路线是**不用解码器**：直接用指令集子集写出可打印代码（算术/`push`/`pop`/短跳转），代价是指令选择极窄，一般只能完成 `read`+`jmp` 这类极小逻辑。

### 文本形态与执行形态的分离

- 载荷在磁盘/网络上是文本，在执行时是二进制，中间必有**一次性转换点**；这个转换点就是全部可观测性所在。
- 三种转换点：进程内自解码（自修改）、进程外写入（`WriteProcessMemory`/`process_vm_writev`）、解释器/JIT（脚本引擎的代码缓存）。
- 可观测性各不相同：自修改 → 页权限翻转 + 写指令序列；跨进程 → 内核的写内存事件；JIT → 引擎自身的 RWX 区与代码缓存元数据。
- CTF 选择顺序：单进程题优先自修改；有沙箱时先确认 `mmap(PROT_EXEC)` 是否被允许；内核题则考虑能否借已有可执行映射（见 `pwn-wx-two-step.md`）。

### 时效性：当前版本窗口与失效分层

- **English shellcode（CCS 2009）**：引入 2009；有效窗口 2009–2015，对手是"熵 + 可打印率"的静态启发式；当前状态为**教学与 CTF 手法**，作为免杀已被行为归因取代（2023 起调用栈检测成为主战场）；被取代者：调用栈归因与内存状态采样（Elastic 2025 的 call-stack 归因、IBM 2025-03 的反射调用栈检测）。
- **YARA `math.entropy`（3.3.0 引入，文档随 4.4/4.5 更新）**：窗口 2014–至今；当前状态**可用**，但只作为组合规则的一维（熵 + 节区属性 + 导入 + 字符串常量）。单条 `math.entropy(0, filesize) >= 7` 误报率不可接受，厂商已改为区间判定与局部窗口，`math.percentage`/`math.serial_correlation` 常与熵并列使用。
- **可打印/字母数字编码器**：i386 侧成熟（pwntools 的 `pwnlib.encoders` 与 ASCII 编码器）；x64 侧长期处于**条件可用**，受上节指令编码限制；通用替代是"`avoid` 字节编码 + 少量可打印 stub"。
- **2025–2026 检测重心迁移**：从"熵高不高"转向"这段内存是谁的、谁在调 API"。纯低熵伪装单独不再成立，必须与"不翻权限 / 栈干净 / 调用点合法"组合；低熵手法退化为**数据形态伪装层**。
- **Linux 侧窗口**：`memfd_create` 3.17+；`MFD_EXEC`/`MFD_NOEXEC_SEAL` 与 `vm.memfd_noexec` 自 6.3 起收紧"文本落地 → 可执行"的最后一跳；`vm.unprivileged_userfaultfd` 自 5.11 默认 0；`io_uring_disabled` sysctl 6.6+。这些把"把文本写进文件再执行"的老路线逐层关小。
- **失效分层结论**：① 伪装层（低熵/文本）——可用但不充分；② 转换层（解码→执行）——条件可用，取决于 NX/ACG/memfd 策略；③ 归因层（栈与线程）——多数原语已被检测，需要新组合（如 2025-12 的 Moonwalk++ 思路）。

## 攻击链与解题流程

### Step 1：圈定载荷边界与字母表

**目的**：把输入切成 stub / 编码体 / 填充三段，拿到"允许的字节集合"与各段长度，后面所有分析都建立在这个切分上。

**命令**：

```python
# 64 字节滑窗：熵 / 可打印率 / 字母表，找突变点
data = open("payload.bin", "rb").read()
for off in range(0, len(data), 64):
    w = data[off:off+64]
    h = -sum((c/len(w)) * __import__("math").log2(c/len(w)) for c in __import__("collections").Counter(w).values())
    pr = sum(0x20 <= b <= 0x7e for b in w) / len(w)
    print(f"{off:06x} H={h:.2f} print={pr:.2f} first={w[:8].hex()}")
```

**失败分支**：若窗口熵普遍 > 7.5 且无可打印峰，说明不是文本编码，转 `pwn-shellcode-rolling-xor.md` 的密钥流分析；若全段是同一字节，那是对齐填充，直接跳过该区间。

### Step 2：还原解码循环与控制参数

**目的**：确定解码函数的四个参数——源、目标、长度、密钥/表——以及循环外的入口约束（对齐、结束条件）。

**命令**：

```bash
# 从候选起点做线性反汇编，找"读-变换-写-回边"四元组
objdump -D -b binary -m i386:x86-64 --start-address=0 --stop-address=0x120 payload.bin \
  | grep -nE 'mov|xor|add|rol|movzx|jne|jnz|jmp'
```

**失败分支**：反汇编不同步（把数据当指令）→ 用 capstone 从 16 个偏移各试一次，选"指令序列自洽、以 `jmp`/`call` 结尾、无非法指令"的那条；仍不行就上调试器，单步到第一次写入可执行页为止。

### Step 3：离线复现解码，拿到明文

**目的**：在受控环境里得到明文 shellcode，确认解码后真实长度，避免把填充当代码。

**命令**：

```python
# 复现解码语义（以单字节 XOR + 顺序写为例），只做只读计算
src = open("body.bin", "rb").read()
out = bytes(b ^ 0x5a for b in src)          # key 必须来自 Step 2 的实证
print("len", len(out), "head", out[:16].hex())
open("decoded.bin", "wb").write(out)        # 产物用于反汇编，不用于执行
```

**失败分支**：输出含大量无效指令或长度对不上 → 多半是密钥起点差 1 字节、或解码体前面还有一段表；用已知明文反推（明文的 `jmp rel32`、`ret`、`syscall` 附近字节是已知的），或把 stub 丢进 unicorn 单步，观察每次写内存的地址与值。

### Step 4：确认执行路径与权限

**目的**：判断解码结果靠什么拿到执行权——RWX、`mprotect`、已有 RX 映射、还是 JIT 代码缓存——这一步决定载荷能不能真的跑起来。

**命令**：

```bash
# Linux：看目标页权限与是否 file-backed
cat /proc/<pid>/maps | awk '$2 ~ /x/ {print}'
# Windows：PE-sieve 只看内存，不执行
pe-sieve64.exe /pid <pid> /shellc /obfus 3 /dmode 3 /json /out scan.json
```

**失败分支**：目标页始终 RW（NX 生效）→ 改走"写入已有 RX 区"（栈迁移到 `jmp rsp` 类 gadget）或借 JIT；若进程开了 ACG，`VirtualProtect` 到可执行会返回 `STATUS_DYNAMIC_CODE_BLOCKED`，此时低熵路线整体不可行。

### Step 5：重建最小载荷并回归检测面

**目的**：在目标约束（字符集、长度、坏字节）下组装出可执行的等价载荷，同时用静态规则自查，确认没有被自己忽略的检测面。

**命令**：

```python
from pwn import *
context.arch = "amd64"
sc = asm(shellcraft.execve("/bin/sh", 0, 0))
enc = bytes(b ^ 0x5a for b in sc)[:64]
assert all(0x20 <= b <= 0x7e for b in enc), "字符集不满足"
print(len(sc), len(enc))
```

**失败分支**：本地通过、远端失败 → 依次排查 libc/kernel 版本差异、`vm.memfd_noexec` 取值、SELinux 的 `execmod`、以及 ASLR 下 RIP 相对偏移是否被你的 stub 假设死了。

## 常见变体与绕过

- **单字节异或 + 英文密钥**：熵完全不变（置换），检测侧靠频率分析而非熵；失效条件：密钥长度超过载荷长度时统计失效，但那时只剩一次性密钥的成本问题。
- **词表替换**：能过 n-gram，膨胀 3.6× 以上；失效条件：词表与语料不匹配时 bigram 概率塌陷，困惑度阈值一抓就中。
- **大小写位隐写**：在 `isalpha` 过滤下塞 1 bit/字符；失效条件：入口做了大小写归一化（`tolower`）或要求"全大写"。
- **空白字符信道**（空格/制表/换行）：肉眼不可见，能过 `isprint`；失效条件：任何 `trim`/空白压缩/格式化重排都会抹掉。
- **Base64/hex 文本**：熵被字母表钉死在 6.0/4.0，最容易被规则点名；失效条件：目标侧没有解码器，或解码器本身不在允许字符集内。
- **纯可打印 shellcode（无 stub）**：指令即文本，零膨胀；失效条件：只能表达极简逻辑，复杂载荷写不出来。
- **UTF-16 宽字符形态**：高字节恒为 0x00，熵被拉到 ~4.0，视觉上是"英文夹空字节"；失效条件：入口按窄字符处理（详见 `pwn-shellcode-utf16-wide.md`）。
- **压缩 + 固定字典**：用静态字典把熵压回 5 附近，兼顾体积与"像数据"；失效条件：解压后仍要拿到执行权限，转换点没变。
- **分段低熵 + 运行时拼装**：每段都低熵且单独无害，拼装后才成形；失效条件：拼装页的可见性窗口仍在（详见 `pwn-fragmented-mapping.md`）。
- **只对扫描窗口整形**：在载荷前后各垫 4 KB 自然文本，让"取前 N 字节算熵"的规则读到正常值；失效条件：递归扫描或整段 `math.entropy(0, filesize)` 会绕回来。

## 工具与脚本模板

1. `python3 -c "..."` 现场算熵与可打印率，避免为了一个数字装整套工具。
2. `ent payload.bin`（Fourmilab ent）：熵、卡方、序列相关、蒙特卡洛 π，一次给全。
3. `yara -s rules.yar payload.bin`：用 `math.entropy`/`math.percentage` 写规则自查。
4. `capstone`（Python）：多偏移试反汇编，解决"数据被当指令"的同步问题。
5. `unicorn`（Python）：只跑解码 stub，记录每次内存写，不执行解码结果。
6. `objdump -D -b binary -m i386:x86-64`：无 ELF 头时的快速反汇编。
7. `xxd -g1 -c32`：肉眼核对字母表与空格分布，比脚本更快发现"像英文"。
8. `strings -n 4 payload.bin | grep -P '[a-z]{3,} [a-z]{3,}'`：粗筛成句英文。
9. `pe-sieve64.exe /pid <pid> /shellc /obfus 3 /dmode 3`：Windows 侧看"非镜像可执行区"与混淆指标。
10. `hollows_hunter64.exe /obfus 3`：批量进程扫描，`/obfus` 等级越高越偏向"加密/混淆区"。
11. `pwnlib.encoders.encoder.encode(raw, avoid=set(b"\x00\n\r "))`：通用坏字节规避，作为文本编码的备选。
12. `readelf -x .data ./sample`：确认载荷落在哪个节、是否 file-backed。

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""blob_triage.py —— 只读 triage：熵 / 可打印率 / 字母表 / 滑窗

用法:
    python3 blob_triage.py payload.bin [窗口字节数，默认 64]
说明:
    只读取文件并计算统计量，不执行、不修改任何内容。
"""
import collections
import math
import sys

PRINTABLE = frozenset(range(0x20, 0x7F))
ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
HEXCH = frozenset(b"0123456789abcdefABCDEF")


def shannon(buf):
    """按字节频率计算 Shannon 熵，单位 bit/byte。"""
    if not buf:
        return 0.0
    n = len(buf)
    return -sum((c / n) * math.log2(c / n) for c in collections.Counter(buf).values())


def ratio(buf, table):
    """返回 buf 中落在 table 内的字节比例。"""
    if not buf:
        return 0.0
    return sum(1 for b in buf if b in table) / len(buf)


def classify(buf):
    """按熵与字母表给出粗分类，仅作提示，不代替人工判断。"""
    h, p = shannon(buf), ratio(buf, PRINTABLE)
    if h > 7.5:
        return "高熵：压缩/加密/随机，低熵路线不适用"
    if p > 0.95 and h < 5.0:
        return "文本形态：优先试 n-gram 与词表映射"
    if p > 0.95 and 5.0 <= h < 6.3:
        return "可打印编码：Base64/字母数字候选"
    if ratio(buf, HEXCH) > 0.95:
        return "hex 文本：尝试 2:1 还原"
    return "混合：含 stub 或分片，按滑窗继续定位"


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    path = sys.argv[1]
    win = int(sys.argv[2]) if len(sys.argv) > 2 else 64
    with open(path, "rb") as fh:
        data = fh.read()
    print(f"文件 {path} 长度 {len(data)} 熵 {shannon(data):.3f} 可打印率 {ratio(data, PRINTABLE):.3f}")
    print("整体判读:", classify(data))
    for off in range(0, len(data), win):
        chunk = data[off:off + win]
        print(f"[{off:06x}] H={shannon(chunk):.2f} print={ratio(chunk, PRINTABLE):.2f} "
              f"alnum={ratio(chunk, ALNUM):.2f} 判读={classify(chunk)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 异或后熵仍是 4.7，以为"加密失败" | 单字节异或是字节空间双射，熵不变 | 直接比 `H(plain)` 与 `H(cipher)`，相等即正确；改用卡方或频率排序判断 |
| 解出的指令流全是非法指令 | 密钥起点差 1 字节，或解码体前还有一段表 | 用已知明文（`ret`/`syscall`/`jmp`）反推密钥对齐；capstone 从 3 个偏移各试一次 |
| 整段可打印，但 stub 一跑就崩 | 解码器把结果写进只读页，或写入后未刷 I-cache（非 x86） | `mprotect`/`VirtualProtect` 后重试；ARM64 上补 `__builtin___clear_cache` |
| 本地能跑、远端不能跑 | 远端内核 `vm.memfd_noexec` 更严格，或 SELinux `execmod` 拦截 | 读 `/proc/sys/vm/memfd_noexec`；`dmesg` 看 avc denied |
| YARA 规则不命中，误以为"没被检测" | 规则用了 `math.entropy(0, filesize)`，而你只在头部垫了高熵数据 | 用同一规则扫"代码区切片"而非整文件，验证窗口位置 |
| 文本载荷长度暴涨后放不进输入 | 只算了字母表容量，没算解码器与对齐开销 | 用上表反算：目标长度 × bit/符号 + stub 长度 + 尾部 `jmp` |
| 反汇编从中间开始，漏掉入口 | 编码体前有 1–3 字节对齐/填充 | 对 0..15 每个偏移做线性反汇编，取指令数最多且无非法指令者 |
| 把填充当成代码分析 | 大段重复字节被误判为 `nop` sled | 看熵：单字节重复的熵为 0，直接剔除 |

## 进阶方向

- 低熵只是"形态层"，下一层是转换点的可见性：接着读 `pwn-wx-two-step.md`，把"NX/ACG/memfd"三条策略摸清。
- 想系统做扫描器对抗，转 `pwn-moneta-evasion.md`；那里把区域枚举、熵规则、字符串规则放在同一张图里。
- 字母表受限的工程细节：`pwn-shellcode-printable-ascii.md`、`pwn-shellcode-alphanumeric-x64.md`（含 x64 编码器的已知缺陷）。
- 编码 stub 的通用构造与自校验：`pwn-shellcode-rolling-xor.md`；用约束求解器生成载荷见 `pwn-shellcode-z3-constraints.md`。
- 宽字符与大小写两条"看起来像文本"的分支：`pwn-shellcode-utf16-wide.md`、`pwn-shellcode-case-insensitive.md`。
- 载荷不连续时的拼装问题：`pwn-fragmented-mapping.md`；睡眠期的加密窗口：`pwn-sleep-obfuscation-current.md`。
- 若目标是内存扫描器（PE-sieve/Moneta 一类），先读它们的区域模型，再决定"熵整形"值不值得做——多数情况下栈与权限比熵更致命。

## 参考来源

- https://dl.acm.org/doi/10.1145/1653662.1653725 —— English shellcode, CCS'09，低熵文本载荷的概念起点（访问于 2026-12-14）。
- https://joshm.web.engr.illinois.edu/ccs243-mason.pdf —— 上述论文的可读全文，含英文文本编码的统计模型（访问于 2026-12-14）。
- https://yara.readthedocs.io/en/stable/modules/math.html —— `math.entropy`/`math.percentage`/`math.serial_correlation` 的语义与示例（访问于 2026-12-14）。
- https://github.com/hasherezade/pe-sieve/wiki/4.1.-Detect-shellcodes-(shellc) —— PE-sieve 判定 shellcode 的依据与 `/shellc` 语义（访问于 2026-12-14）。
- https://www.forrest-orr.net/post/masking-malicious-memory-artifacts-part-ii-insights-from-moneta —— Moneta 的区域/线程模型，解释扫描器看什么（访问于 2026-12-14）。
- https://kyleavery.com/posts/avoiding-memory-scanners/ —— 规避内存扫描的实践总结，含熵与区域的取舍（访问于 2026-12-14）。
- https://man7.org/linux/man-pages/man2/memfd_create.2.html —— `MFD_EXEC`/`MFD_NOEXEC_SEAL` 与 `vm.memfd_noexec` 的官方语义（访问于 2026-12-14）。
- https://github.com/hasherezade/pe-sieve —— 项目主页，`/obfus` 与 `/dmode` 参数的权威来源（访问于 2026-12-14）。
