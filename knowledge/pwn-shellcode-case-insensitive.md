---
title: CTF Pwn - 大小写不敏感字母表编码
categories: ["pwn"]
topics:
  - "ASCII 大小写位与翻转还原"
  - "字母表编码的信息密度与映射"
  - "大小写不敏感比较的语义缺口"
  - "字母串解码器状态机"
signals:
  - "输入被统一 tolower/toupper 后再比较"
  - "比较函数是 strcasecmp/stricmp/CompareStringOrdinal"
  - "正则使用 /i 或 (?i) 标志"
  - "白名单只允许 isalpha 字母字符"
  - "输入长度固定但大小写可以任意"
  - "哈希或签名在规范化之后的字符串上计算"
  - "同一字符串在不同大小写路径下得到不同结果"
  - "题面提示 case-insensitive / letters only"
load_when: "目标对输入做大小写不敏感校验、只允许字母字符时，需要把 shellcode 编码成字母串并构造还原解码器时加载本文"
---

# CTF Pwn - 大小写不敏感字母表编码

> **适用版本**：x86-64/i386 Linux 与 Windows 用户态；ASCII 大小写位语义自 RFC 20（1969）起未变，pwntools 4.11–4.15 的 `pwnlib.encoders` 可作对照基线。
> **最后更新**：2026-12-14
> **覆盖**：字母表编码的映射与密度、大小写位还原、不敏感比较的语义缺口、解码器状态机。
> **参考**：RFC 20、RFC 4648 §12、cppreference isalpha。
> **边界**：不覆盖完整可打印字符集，见 `knowledge/pwn-shellcode-printable-ascii.md`；不覆盖编码后的内存扫描对抗，见 `knowledge/pwn-moneta-evasion.md`。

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

- **看到 `for (...) buf[i] = tolower(buf[i]);`** → 输入在比较前被规范化成全小写，验证方看到的是小写串 → 下一步确认规范化发生在"比较前"还是"存储后"：前者可以靠大小写差异藏数据，后者差异被彻底抹掉。
- **看到 `strcasecmp(a, b) == 0` / `_stricmp`** → 比较不区分大小写，但两侧可能来自不同来源 → 只要其中一侧可控且另一侧是固定口令，就能用任意大小写组合通过。
- **看到 `CompareStringOrdinal(..., TRUE)`** → Windows 的序数不敏感比较，`TRUE` 表示 ignore case → 它与 `CompareStringEx`/locale 比较语义不同，某些字符在两者下不等价，是绕过点。
- **看到正则带 `i` 标志（`/i`、`(?i)`、`re.IGNORECASE`）** → 白名单是"大小写不敏感"的，例如 `^[a-f]+$` 实际接受 `A-F` → 可用字符数翻倍，直接改变编码密度。
- **看到 `isalpha(c)` 但只允许 `a-z`** → 声称只接受字母、实际把大写也放过了 → 52 个符号的编码空间，比 62 个字母数字少一点但足够承载字节。
- **看到"输入长度必须恰好 N 且全为字母"** → 长度固定意味着膨胀率被锁死，只能选 2 字符/字节这类映射 → 先算 N 是否 ≥ 2×payload。
- **看到哈希/签名在 `lower()` 之后计算** → 规范化发生在完整性校验之前，两个仅大小写不同的串会得到同一个摘要 → 这是"签名覆盖不全"的经典缺口。
- **看到 `tolower` 在非 C locale 下被调用** → 某些 locale（如土耳其语）的 `I`/`i` 映射违反 ASCII 假设 → 大写 `I` 小写化后不是 `i`，会导致校验与执行路径分叉。
- **载荷需要通过"看起来像英文单词"的启发式检查** → 纯随机字母串的熵特征明显 → 需要进一步做词形伪装，见「常见变体与绕过」第 6 条。
- **崩溃发生在解码器内部而不是载荷处** → 极可能是解码器把大小写位当成了数据位 → 先跑一遍「易错点与验证」里的位掩码检查。

## 核心知识点

### ASCII 大小写位：0x20 与两段区间

RFC 20 定义的 ASCII 里，`A`–`Z` 是 0x41–0x5A，`a`–`z` 是 0x61–0x7A，两者严格相差 0x20：

```
'A' = 0x41 = 0100_0001      'a' = 0x61 = 0110_0001
差值 = 0x20 = 0010_0000     → 第 5 位（bit5）就是大小写标志
```

由此得到三个等价还原指令，效果相同、长度不同：

- `xor al, 0x20`：翻转大小写，指令短（2 字节）；
- `or  al, 0x20`：强制小写（幂等，重复执行无害）；
- `and al, 0xDF`：强制大写，同样幂等。

关键推论：**大小写位是"额外的 1 bit"**。如果一个校验器声称不区分大小写，却在另一条路径上按字节精确比较（哈希、`memcmp`、数组下标），那么这 1 bit 就是可用的隐蔽信道。RFC 4648 §12 对此有明确警告：base16/base32 被大小写不敏感处理时，改变大小写可能泄漏信息，或让本应相等的字符串比较失败。

### 字母表编码的映射与密度

只允许 `[A-Za-z]` 时，可用符号 52 个，每字符约 `log2(52) ≈ 5.70 bit`。常见映射：

| 映射方式 | 每字节占用 | 膨胀率 | 解码器复杂度 | 适用场景 |
| --- | --- | --- | --- | --- |
| 单字符 base52 | 2 字符 | 2.0 | 中（查表 + 组合） | 通用，长度宽裕 |
| 双字符对（高低各 26） | 2 字符 | 2.0 | 低（两次取模） | 只需非数字字母，代码最短 |
| 大小写位复用 | 1 字符 | 1.0 | 高（依赖 1 bit 信道） | 长度被卡死且验证方忽略大小写 |
| Base32（A-Z2-7） | 8/5 字符 | 1.6 | 中（有成熟解码器） | 允许数字时更省长度 |

"大小写位复用"是本题型独有的技巧：一个字母的 bit5 承载数据，低 5 位承载索引，于是一个可见字符能带 6 bit，`N` 个字母可表示 `6N` bit。代价是解码器必须先 `and al, 0xDF` 或 `or al, 0x20` 把大小写归一，再取低 5 位——**归一步骤一旦与校验方的归一不一致，数据就错**。

### 解码器：从字母串到字节

最直接的 26×26 → 字节映射（两个字母一个字节）：

```asm
; rsi 指向字母串，rdi 指向输出
decode:
    movzx   eax, byte ptr [rsi]      ; 第一个字母
    or      al, 0x20                 ; 归一到小写
    sub     al, 'a'                  ; 0..25
    imul    eax, eax, 26
    movzx   edx, byte ptr [rsi+1]    ; 第二个字母
    or      dl, 0x20
    sub     dl, 'a'
    add     al, dl                   ; 0..675，取低 8 位即一个字节
    stosb
    add     rsi, 2
    loop    decode
    jmp     rdi
```

三个必须想清楚的点：

1. **取模而不是饱和**：`0..675` 覆盖 0..255 有余，`stosb` 自动取低 8 位，因此 676 个组合里只有 256 个是"有意义的"，其余是冗余。冗余可以当填充，也可以用来做校验位。
2. **归一位置**：解码器必须与校验方用同一套大小写归一规则。校验方用 `tolower`（locale 相关）而解码器用 `or 0x20`（纯 ASCII）时，非 ASCII 输入会分叉。
3. **字母表外字符的拒绝**：RFC 4648 §12 要求解码器拒绝字母表外字符；实现如果不拒绝，`'`、`.`、`_` 会被算成某个索引值，产生静默错误而非明确失败——这在调试时极难发现。

### 大小写不敏感比较的语义缺口

不敏感比较不是"把两边都转小写再比"这么单纯，至少四种实现语义不同：

- **ASCII 归一**（`strcasecmp`、`_stricmp`）：只对 A–Z 做 `+0x20`，非 ASCII 字节行为依赖实现。
- **Locale 感知**（`CompareStringEx`、`strcoll`）：受当前 locale 影响，土耳其语 `I`→`ı`、德语 `ß`→`ss`，长度都可能变。
- **Unicode case folding**：`ß` 折叠成 `ss` 会改变长度，`İ` 折叠成 `i` + 组合点，`K`（开尔文符号 U+212A）折叠成 `k`——**不同码位折叠后相等**，这是跨语言校验器最常见的绕过点。
- **序数不敏感**（`CompareStringOrdinal(..., TRUE)`）：只翻转 ASCII 位，不做 Unicode 折叠，速度快但语义窄。

利用方式分两类：一类是"用等价但不同的字节通过校验"（`K` 与 `k`），另一类是"让校验与使用看到不同的值"（校验按折叠后比较、执行按原始字节取下标）。第二类才是 RCE 向的，第一类多半只能绕过黑名单。

### 时效性：当前版本窗口与失效分层

| 机制/行为 | 引入或变更窗口 | 对字母表编码的影响 | 当前状态 |
| --- | --- | --- | --- |
| ASCII 大小写位（0x20） | RFC 20（1969）至今未变 | `xor/or/and` 三种还原恒成立 | 可用 |
| `tolower` 的 locale 依赖 | C locale 恒为 ASCII；其它 locale 依实现 | 土耳其语等 locale 下归一结果与 ASCII 不同 | 条件可用，需先确认 locale |
| Unicode case folding（`ß`→`ss`、`K`→`k`） | Unicode 标准持续更新，.NET/Java/ICU 实现不同 | 校验与执行可能看到不同长度/码位 | 条件可用，跨语言场景收益高 |
| 大小写不敏感 base 编码 | RFC 4648 §12 明确列为风险 | 改变大小写可泄漏信息或破坏相等比较 | 设计缺陷仍广泛存在 |
| 高熵字母串检测 | 现代 EDR 对"长随机字母串"有熵与 n-gram 特征 | 纯随机字母串比可打印混合串更显眼 | 检测增强，需词形伪装 |
| CET / XFG | CET Win10 20H1 起支持；XFG Win11 22H2+ | 解码后 `ret` 进栈地址受限，`call` 到数据区需原型匹配 | 条件可用 |

分层结论：**"能通过校验"与"能执行"是两件事**。2026 年的实际约束是：字母表编码解决字符层，大小写折叠差异解决校验层，但解码后的可执行内存与调用栈归因仍是独立问题。2022 年那套"大写字母 + `jmp rsp`"的完整链条，在启用 CET 的宿主上已经不成立。

### 长度预算与"单词样"约束

- 固定长度 `N` 时，可用 payload 上限是 `floor((N - stub_len) / 2)`（两字母/字节）。
- 若还要求"像英文单词"，可用字符要限制在词频高的字母组合上，映射表变成"词表查表"，膨胀率通常升到 2.2–2.6。
- 若允许数字，Base32 把膨胀降到 1.6，是长度受限时的最优解；代价是解码器要多处理 `2`–`7` 与 padding。

## 攻击链与解题流程

**Step 1：确认归一化发生在哪一层**

**目的**：区分"只比较时忽略大小写"和"存储前就转小写"，前者有 1 bit 信道，后者没有。

**命令**：

```bash
objdump -d --no-show-raw-insn ./chall | grep -B3 -A10 'tolower\|strcasecmp\|stricmp'
ltrace -e 'tolower+strcasecmp' ./chall < sample.txt
```

**失败分支**：若两个符号都没命中，说明归一在别的模块（可能是 Python/Java 层），改用 `strace -e read,write` 看进程实际收到的字节；若看到 `buf[i] = tolower(...)` 直接写回原缓冲区，判定为"存储即归一"，1 bit 信道不可用，转纯字母表编码。

**Step 2：量出可用字符集与长度上限**

**目的**：确定是 52 符号还是 26 符号、是否允许数字，以及固定长度能塞多少字节。

**命令**：

```bash
python3 - <<'PY'
import string
alphabet = string.ascii_letters          # 52
print(len(alphabet), len(alphabet) ** 2) # 676 >= 256，两字母够
print(26 ** 2, 32 ** 2)                  # 仅小写或 Base32 的对比
PY
```

**失败分支**：若长度上限 < 2 × payload 且不允许数字，只能走"大小写位复用"（1 字符/6 bit）或改用两阶段读入；若校验方实际只接受小写，52 符号退化为 26，两字母对仍然够（676 ≥ 256），但解码器要去掉 `or 0x20`。

**Step 3：构造编码器与解码器并闭环**

**目的**：先在本机验证"字母串 → 字节 → 执行"的正确性，再谈进目标。

**命令**：

```bash
python3 - <<'PY'
from pwn import asm, context
context.clear(arch='amd64')
stub = asm('''
    mov rcx, 16
next:
    movzx eax, byte ptr [rsi]
    or    al, 0x20
    sub   al, 0x61
    imul  eax, eax, 26
    movzx edx, byte ptr [rsi+1]
    or    dl, 0x20
    sub   dl, 0x61
    add   al, dl
    stosb
    add   rsi, 2
    loop  next
    jmp   rdi
''')
print(len(stub), any(b > 0x7e for b in stub))
PY
```

**失败分支**：若 stub 里出现非字母字节，说明解码器本身过不了"全字母"校验（多数题只校验 payload 不校验 stub，先确认范围）；若 `imul` 被汇编成更长的形式，换成 `lea eax,[rax+rax*4]; shl eax,1` 之类的等价序列。

**Step 4：处理大小写归一与位掩码**

**目的**：保证解码器与校验方对同一字符串的归一结果一致，避免"校验通过但解码错位"。

**命令**：

```bash
python3 -c "
s='AzBy'
print([hex(ord(c)|0x20) for c in s], [hex(ord(c)&0xdf) for c in s])
print([hex(ord(c.lower())) for c in s])
"
gdb -q -batch -ex 'b *decode' -ex 'r' -ex 'x/16cb $rsi' ./chall
```

**失败分支**：若 `|0x20` 与 `.lower()` 结果不同（非 ASCII 输入），说明校验方用了 Unicode 折叠，解码器必须换成 `and 0xdf` 再对特殊码位单独处理；若 `x/16cb` 显示实际字节与预期不同，检查传输层是否做了 `toupper`。

**Step 5：端到端验证与熵面检查**

**目的**：确认 getshell，并评估字母串的"可疑度"是否触发启发式检测。

**命令**：

```bash
(echo -n "$(python3 enc.py)" ; sleep 1) | ./chall
python3 -c "
import math,collections
s=open('enc.txt').read()
c=collections.Counter(s); n=len(s)
print('entropy', -sum(v/n*math.log2(v/n) for v in c.values()))
"
```

**失败分支**：若熵接近 `log2(52)` 且 n-gram 完全不似英文，静态检测可能直接拦截，改走词形伪装或 Base32；若进程在解码后立刻退出，检查 `jmp rdi` 的目标是否可执行（`maps` 里是否 `rwx`）。

## 常见变体与绕过

1. **纯小写两字母对**：校验方只收 `[a-z]`，26×26=676 足够映射 256 个字节值，解码器最短。
2. **大小写混排 + `or 0x20` 归一**：校验方不区分大小写，编码器可自由混排，视觉上更像正常文本。
3. **大小写位当第 6 bit**：每字符承载 6 bit，膨胀降到 1.0，代价是解码器必须精确复刻校验方的归一规则。
4. **Base32 字母数字混合**：允许 `A-Z2-7` 时膨胀降到 1.6，长度受限场景的首选，注意 padding 与 `=` 是否被接受。
5. **Unicode 折叠等价绕过**：用 `K`（U+212A）代替 `k`、`ß` 代替 `ss`，绕开只做 ASCII 归一的黑名单；跨语言校验器上效果最好。
6. **词形伪装**：把字节映射到高频英文双字母组合（`th`、`he`、`in`），让字符串通过"像单词"的启发式检查，膨胀约 2.2–2.6。
7. **大小写交替编码（Case-toggling）**：用每个字母的大小写承载 1 bit，其余部分用合法文本填充，本质是隐写而非编码，适合载荷极小的情况。
8. **固定长度填充**：长度必须恰好 N 时，用冗余映射（676−256=420 个未使用组合）填空，既满足长度又不改变解码结果。
9. **与其他字符集串联**：外层全字母过校验，内层用可打印或 hex 过字节校验，两级解码器串联，参考 `knowledge/pwn-shellcode-printable-ascii.md`。
10. **校验/执行分叉**：让校验走 `strcasecmp`（折叠后相等），执行走 `memcmp`/哈希（原始字节不同），制造 TOCTOU 式不一致。

## 工具与脚本模板

- **`strcasecmp`/`_stricmp`/`CompareStringOrdinal`**：三类不敏感比较的实现差异是本题型的核心，先确认用的是哪一个。
- **`ltrace -e 'tolower+toupper+strcasecmp'`**：最快看到"归一发生在哪一层"的手段。
- **`gdb` + `pwndbg`**：`x/32cb $rsi` 看字母串原始字节，`p (char)tolower(...)` 对照 libc 结果。
- **`python3` 的 `str.lower()`/`str.casefold()`**：`casefold` 才是 Unicode 折叠，`lower` 不是；两者结果不同就是可利用点。
- **`iconv`**：跨编码验证大小写折叠后的码位变化。
- **`pwntools asm/disasm`**：把解码器骨架汇编成字节并检查是否引入非字母字节。
- **`cross-toolchain` 的 `objdump -M intel`**：确认 `imul`/`lea` 的编码长度，压缩 stub。
- **`CyberChef` 的 "To Upper case"/"To Lower case" 与 "From Base32"**：快速人工验证映射。
- **`rabin2 -zz`**：静态找二进制里的口令/白名单常量，判断是否只收字母。
- **`checksec`**：先确认 NX/PIE/CET，决定解码目标地址。
- **`hashcat`/`john` 的规则引擎**：离线验证"大小写变体是否被当成等价"的假设（例如口令校验场景）。

可跑的自检脚本（只读，不生成 payload）：

```python
#!/usr/bin/env python3
"""字母表编码自检：映射合法性、膨胀率、归一一致性。"""
import sys
import string

LOWER = string.ascii_lowercase


def encode(raw: bytes) -> str:
    out = []
    for b in raw:
        out.append(LOWER[b // 26])
        out.append(LOWER[b % 26])
    return "".join(out)


def decode(text: str) -> bytes:
    vals = [ord(c) | 0x20 for c in text]
    if any(not (0x61 <= v <= 0x7A) for v in vals):
        raise ValueError("字母表外字符，严格解码器应拒绝（RFC 4648 §12）")
    return bytes(((vals[i] - 0x61) * 26 + (vals[i + 1] - 0x61)) & 0xFF
                 for i in range(0, len(vals) - 1, 2))


def check(text: str) -> None:
    print(f"长度={len(text)} 膨胀率=2.0 全字母={text.isalpha()}")
    print(f"ASCII 归一一致={text.lower() == ''.join(chr(ord(c) | 0x20) for c in text)}")
    # 大小写位可用性：折叠后仍能还原原始大小写，说明 1 bit 信道成立
    folded = text.casefold()
    print(f"casefold 长度={len(folded)}（与原文不同即存在折叠长度变化）")


if __name__ == "__main__":
    data = sys.stdin.buffer.read()
    text = encode(data)
    check(text)
    assert decode(text) == data, "往返失败"
    print("[+] 往返成功")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码后字节整体偏移 | 解码器 `sub 'a'` 前没做大小写归一，大写字母算出负数 | `x/16cb $rsi` 看是否混入大写，单步看 `al` 值 |
| 校验通过但执行崩溃 | 校验用 Unicode 折叠、执行用原始字节，两边看到的长度不同 | `casefold()` 与 `lower()` 分别比一遍，看长度是否变化 |
| 映射越界写坏相邻字节 | 26×26 取模后漏了 `& 0xFF`，写入 >255 的值 | 在解码器后 `x/32bx $rdi`，看是否有超出预期的值 |
| 土耳其语 locale 下校验失败 | `tolower('I')` 返回 `ı` 而非 `i` | 设 `LC_ALL=C` 复跑，差异即 locale 依赖 |
| 全字母串被静态检测拦截 | 随机字母串熵接近 5.7 bit，n-gram 不像英文 | 算熵与字符频率，对照正常英文文本 |
| 长度固定但载荷放不下 | 忘了冗余组合不能压缩，2 字符/字节是硬下限 | `floor(N/2) - stub` 与 payload 长度对比 |
| Base32 解码失败 | padding `=` 或数字 `0/1` 被字母表外校验拒绝 | 用 `iconv`/`base64` 工具对照解码结果 |
| `jmp rdi` 报 `SIGSEGV` | 解码目标在只读页，或栈不可执行 | `grep rwx /proc/<pid>/maps`，`checksec` 看 NX |

## 进阶方向

- **隐写与编码的边界**：大小写位天然是 1 bit/字符的隐写信道，把它与"正常文本"结合，可以让载荷在日志、聊天记录里完全隐形——这类技巧的检测面与编码完全不同。
- **跨语言折叠差异**：同一字节流在 Python `casefold`、Java `toLowerCase(Locale.ROOT)`、.NET `ToLowerInvariant`、ICU 下结果可能都不一样，构造"校验方与执行方不一致"是长期有效的思路。
- **与 Base32/Base64 的取舍**：长度受限时优先 Base32（1.6x），字符集受限时用字母对（2x），需要过 shell/JSON 层时优先 base32hex（无 `0/1` 歧义）。
- **检测侧**：现代引擎对高熵字母串、异常 n-gram 有专门特征；把编码串伪装成英文/标识符能显著降低可疑度，但这属于对抗检测而非绕过字符校验，两条线要分开评估。
- **与 CET/XFG 组合**：编码解决的是"能不能送进去"，执行还受硬件栈保护与间接调用校验约束，见 `knowledge/pwn-cet-shadow-stack.md` 与 `knowledge/pwn-windows-cfg-bypass.md`。

## 参考来源

- RFC 20《ASCII format for network interchange》（A–Z 与 a–z 相差 0x20，大小写位定义）——https://www.rfc-editor.org/rfc/rfc20 （访问于 2026-12-14）
- RFC 4648 §12《Security Considerations》（大小写不敏感的 base16/base32 会泄漏信息、破坏相等比较；解码器应拒绝字母表外字符）——https://www.rfc-editor.org/rfc/rfc4648 （访问于 2026-12-14）
- cppreference `isalpha`（受 locale 影响的字母判定，非 ASCII 入参行为）——https://en.cppreference.com/w/c/string/byte/isalpha （访问于 2026-12-14）
- Python 文档《Built-in Types — str.lower / str.casefold》（`casefold` 才是 Unicode 折叠，`lower` 不是）——https://docs.python.org/3/library/stdtypes.html#str.casefold （访问于 2026-12-14）
- Unicode 官方 CaseFolding 数据（`ß`→`ss`、`K`(U+212A)→`k` 等折叠映射的权威来源）——https://www.unicode.org/Public/UCD/latest/ucd/CaseFolding.txt （访问于 2026-12-14）
- pwntools `pwnlib.encoders` 文档（`encode` 的 `avoid` 参数可用于排除非字母字符，作为编码器对照基线）——https://docs.pwntools.com/en/stable/encoders.html （访问于 2026-12-14）
- cppreference `isprint`（可打印范围与 C locale 语义，用于与纯字母集合对比）——https://en.cppreference.com/w/c/string/byte/isprint （访问于 2026-12-14）
- SSTIC 2025《Analyzing the Windows kernel shadow stack mitigation》（2025-06-05；Win11 24H2 上内核 shadow stack 默认未启用）——https://www.sstic.org/2025/presentation/windows_kernel_shadow_stack_mitigation/ （访问于 2026-12-14）
