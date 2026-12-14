---
title: CTF Pwn - Hex 字符集与数字编码
categories: ["pwn"]
topics:
  - "十六进制字符集与信息密度"
  - "解析器侧 hex 还原路径"
  - "nibble 合成解码器"
  - "长度与分隔符解析差异"
signals:
  - "输入只接受 [0-9A-Fa-f] 十六进制字符"
  - "程序用 sscanf(\"%2x\") 或 strtoul(s, NULL, 16) 解析"
  - "载荷经 CryptStringToBinary / xxd -r / bytes.fromhex 还原"
  - "输入长度必须为偶数"
  - "十六进制串带 0x 前缀或空格分隔"
  - "注册表 REG_BINARY 以十六进制显示或写入"
  - "题面提示 hex only / base16"
  - "编码后明文可读，需要判断是否只过字符校验"
load_when: "目标只接受十六进制字符、需要把 shellcode 编码成 hex 串并利用解析器或自建解码器还原时加载本文"
---

# CTF Pwn - Hex 字符集与数字编码

> **适用版本**：Windows Vista–11（`CryptStringToBinary` 行为稳定）、glibc 2.28+ 的 `strtoul`/`sscanf`；示例面向 x86-64/i386 与 Python 3.9+。
> **最后更新**：2026-12-14
> **覆盖**：hex 字符集与密度、解析器侧还原、nibble 合成解码器、长度与分隔符陷阱。
> **参考**：CryptStringToBinary、RFC 4648、cppreference isxdigit。
> **边界**：不覆盖任意可打印字符集，见 `knowledge/pwn-shellcode-printable-ascii.md`；不覆盖解码后的回调式执行，见 `knowledge/pwn-shellcode-callback-execution.md`。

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

- **看到 `sscanf(buf, "%2x", &byte)` 循环** → 解析器自己负责把两个 hex 字符合成一字节，**不需要你写解码器** → 这是 hex 题型最大的优势，下一步只要确认循环边界与目标缓冲区是否可写可执行。
- **看到 `strtoul(buf, NULL, 16)`** → 基数 16 的整串解析，会跳过前导空白、容忍 `0x` 前缀、遇到非 hex 字符即停 → 停在哪一位决定载荷被截断的位置。
- **看到 `CryptStringToBinaryA(..., CRYPT_STRING_HEX, ...)`** → Windows 的 hex 解码 API，`CRYPT_STRING_HEX` 系列对空白与分隔符的处理与 `CRYPT_STRING_HEXRAW` 不同 → 先确认 flags，再决定串里能否带空格。
- **看到 `bytes.fromhex(s)` / `binascii.unhexlify`** → Python 侧严格：只允许 hex 字符与 ASCII 空白，长度必须偶数 → 奇数长度直接抛异常，不会静默补齐。
- **看到 `xxd -r -p` / `printf '%b'`** → 命令行侧的 hex 还原，`-p` 是纯 hex（无地址列），会把空白当分隔但不容忍其它字符。
- **看到输入长度被强制为偶数** → 明确按 nibble 对齐的入口，说明解码端假定"每两字符一字节" → 奇数长度会被截断或报错。
- **看到注册表里 `REG_BINARY` 值以 `01 00 02 00` 形式出现** → 十六进制只是显示形式，真实数据是二进制；写入时用 `REG_BINARY` 可携带任意字节，见 `knowledge/pwn-shellcode-staged-loader.md`。
- **看到 `isxdigit()` 校验但后续用 `%s` 打印** → 校验只保证字符集，不保证长度或语义 → 载荷能否生效取决于解析器，不取决于校验器。
- **载荷在 HTTP 里以 `%41%42` 形式出现** → URL 百分号编码也是 hex，但它由 URL 解析器还原，与本机解析器是两层 → 别把两层混成一次解码。
- **崩溃点在解析之后、执行之前** → 说明 hex 还原成功但目标内存不可执行 → 转 `mprotect`/ROP，不要再调编码器。

## 核心知识点

### hex 字符集与信息密度

十六进制的字符集是 `0-9A-Fa-f`（22 个符号），解码时每字符贡献 4 bit，**两个字符恰好一字节，膨胀率固定 2.0，且不需要 padding**（RFC 4648 对 base16 明确规定无需填充）。这带来两个直接结论：

- **膨胀可预测**：`目标字节数 = 输入字符数 / 2`，没有 base64 那种 4/3 加 padding 的取整问题。
- **熵不增加**：RFC 4648 §12 明确指出 base 编码不增加熵，hex 串在统计上与随机字节的十六进制转储同分布——**它只解决字符集，不提供任何隐蔽性**。日志里出现一长串 hex，肉眼和规则都能识别。

与相邻方案的对比：

| 编码 | 字符集大小 | 每字节占用 | 需要 padding | 解析器普遍性 |
| --- | --- | --- | --- | --- |
| base16 / hex | 22（解码用 16） | 2 字符 | 否 | 极高（`%x`、`fromhex`、`xxd -r`） |
| base32 | 32 | 8/5 字符 | 是 | 中 |
| base64 | 64 | 4/3 字符 | 是 | 高 |
| 可打印两字节 | 95 | 2 字符 | 否 | 无（需自建解码器） |

### 两条还原路径：解析器侧 vs 自建解码器

**路径 A：解析器自带还原（优先）**

目标程序用 `sscanf("%2x")`、`strtoul(..., 16)`、`CryptStringToBinary`、`bytes.fromhex` 之类把 hex 串转成字节，攻击者只需提供字符。此时 hex 串的用途是"过字符白名单"或"过 WAF"，执行侧完全由目标程序负责。

判断标志：漏洞函数拿到的缓冲区里已经是被还原的二进制（`gdb` 里 `x/32bx` 看到真实字节而非 ASCII）。

**路径 B：自建 nibble 解码器**

目标只做字符校验，不负责还原，需要自己写 stub：

```asm
; rsi 指向 hex 串，rdi 指向输出
decode:
    lodsb                       ; 第一个字符
    call  nibble                ; al = 0..15
    shl   al, 4
    mov   dl, al
    lodsb                       ; 第二个字符
    call  nibble
    or    al, dl                ; 合成一字节
    stosb
    loop  decode
    jmp   rdi

nibble:                         ; 输入 al，输出 al = 0..15
    or    al, 0x20              ; 归一到小写
    cmp   al, '9'
    jbe   .digit
    sub   al, 'a' - 10          ; a-f
    ret
.digit:
    sub   al, '0'
    ret
```

路径 B 的 stub 通常 25–35 字节，明显短于可打印编码器的查表 stub，这是 hex 在"极小缓冲区"场景下的隐性优势。

### nibble 合成与大小写归一

hex 是**大小写不敏感**的：`4A`、`4a`、`4A` 在绝大多数解析器里等价。这既是便利也是坑：

- 归一化指令 `or al, 0x20` 只对 ASCII 字母有效，对数字 `0-9` 是幂等的（`'0'|0x20 == '0'`），所以可以无条件执行。
- 分支判定必须用 `cmp al, '9'; jbe digit`，不能用 `cmp al, 'a'; jb digit`——因为归一后 `a`–`f` 与 `0`–`9` 的序关系是 `0`(0x30) … `9`(0x39) < `a`(0x61) … `f`(0x66)，用 `'9'` 做界更稳。
- 若目标解析器接受大写但你的 stub 只处理小写（或反之），会出现"校验通过、解码出垃圾"的现象，这类 bug 在 `gdb` 里表现为输出字节恒为固定偏移值。

RFC 4648 §12 提到的风险在此同样成立：大小写不敏感处理下，改变大小写可能导致本应相等的字符串比较失败，也可能成为隐蔽信道（见 `knowledge/pwn-shellcode-case-insensitive.md`）。

### 长度、前缀与分隔符的解析差异

不同解析器对同一个 hex 串的理解并不一致，这是最容易踩的一类坑：

| 输入形态 | `sscanf("%2x")` 循环 | `strtoul(s,16)` | `bytes.fromhex` | `xxd -r -p` |
| --- | --- | --- | --- | --- |
| `41424344` | 逐两字符还原 | 整串解析，遇非 hex 停 | 还原 4 字节 | 还原 4 字节 |
| `0x4142` | 首轮读 `0x` 得 0 | 跳过 `0x`，得 0x4142 | 抛 `ValueError` | 把 `0x` 当非法字符 |
| `41 42`（空格） | 读到空格时失败 | 在空格处停止 | 允许 ASCII 空白 | 允许空白分隔 |
| `414`（奇数） | 最后一轮读 1 字符 | 正常解析为 0x414 | 抛异常 | 补一个 `0` 还原 |
| `41:42` | 首轮失败 | 在 `:` 处停止 | 抛异常 | 把 `:` 当分隔 |

结论：**先确认解析器，再决定串的形态**。给 `strtoul` 传 `0x` 前缀是安全的，给 `sscanf("%2x")` 传就会把 `0x` 读成一个 0 字节；给 `fromhex` 传空格安全，给 `xxd -r -p` 传 `0x` 会得到错误字节。

### 时效性：当前版本窗口与失效分层

| 机制/行为 | 引入或变更窗口 | 对 hex 路线的影响 | 当前状态 |
| --- | --- | --- | --- |
| `CryptStringToBinary` 的 `CRYPT_STRING_HEX` 系列 | Windows XP–11 长期稳定 | `CRYPT_STRING_HEXRAW` 不做分隔符处理，`CRYPT_STRING_HEX` 容忍空白 | 可用，需按 flags 区分 |
| `bytes.fromhex` / `binascii.unhexlify` | Python 3 全程 | 严格校验字符集与偶数长度，奇数直接抛错 | 可用，行为稳定 |
| `strtoul` 基数 16 | C89 至今 | 跳过前导空白、容忍 `0x`、遇非法字符停止 | 可用，注意截断点 |
| 十六进制明文可见性 | 长期 | hex 串无隐蔽性，静态规则可直接命中 | 检测容易，仅用于过字符校验 |
| CET shadow stack | Win10 20H1 起支持；SSTIC 2025 指出 Win11 24H2 默认未启用 | 解码后 `ret` 进栈地址会 `#CP`，改 `jmp`/`call reg` | 条件可用 |
| XFG | Win11 22H2+ | `call` 到数据区需原型哈希匹配 | 条件可用 |
| 内存扫描（RWX / 调用栈归因） | Elastic 2025、IBM 2025-03 | 解码后的执行段仍会被归因，hex 不改变这一点 | 检测增强 |

分层结论：hex 是**字符层**最廉价的解法，2026 年依然有效；但"hex 串 + 执行栈上数据"这套组合在启用 CET 的宿主上需要改成 `jmp`/`call reg`，且无法规避内存段与调用栈检测。把 hex 当成"免杀"手段是常见误解——它只过白名单。

### 编码器设计：从字节到 nibble 流

编码器只需三件事：

1. **字节拆 nibble**：`hi = b >> 4`、`lo = b & 0x0f`，按 `0123456789abcdef` 映射成字符。
2. **长度对齐**：输出长度恒为 `2N`，天然偶数；若目标要求奇数长度或带前缀，额外补 `0` 或 `0x`。
3. **形态选择**：连续串（`41424344`）、带 `0x` 前缀、带空格分隔、带换行分块（`xxd` 风格），按解析器选。

一个容易忽略的点：**hex 串若被写进注册表或配置文件，往往还会被再解析一次**（例如 `REG_BINARY` 的显示形式是 `01 00`），此时空格是显示层加的，不应当写进真实数据。

## 攻击链与解题流程

**Step 1：确认解析入口与还原责任方**

**目的**：判断 hex 是由目标程序还原（路径 A）还是需要自己写 stub（路径 B），这决定后续所有工作量。

**命令**：

```bash
objdump -d --no-show-raw-insn -M intel ./chall | grep -B3 -A12 'sscanf\|strtoul\|strtol\|fromhex'
gdb -q -batch -ex 'b *vuln' -ex 'r <<< 41424344' -ex 'x/16bx $rsp' ./chall
```

**失败分支**：若 `x/16bx $rsp` 显示的是 ASCII `34 31 34 32...`（即 "4142"），说明程序没还原，走路径 B；若显示 `41 42`，说明已还原，直接跳到 Step 4 处理执行与对齐。若符号被剥，改用 `ltrace -e 'sscanf+strtoul'`。

**Step 2：量出字符集、长度与可用空间**

**目的**：确定能写多长的 hex 串、解析器容忍哪些字符，以及还原后能放多少字节。

**命令**：

```bash
python3 - <<'PY'
import string
chars = string.hexdigits          # 0-9a-fA-F
print(len(chars), len(set(chars.lower())))   # 22 / 16
for n in (16, 32, 64):
    print(n, "hex ->", n // 2, "bytes")
PY
python3 -c "print(open('payload.bin','rb').read().hex())"
```

**失败分支**：若可用长度 < `2 × payload`，hex 路线直接出局，转 Base32（1.6x）或两阶段；若解析器只容忍小写，编码器统一输出小写即可，不要试图用大写省事。

**Step 3：构造 hex 串与（必要时）解码器**

**目的**：把任意 shellcode 变成合法 hex 串，并在需要时自建 nibble 合成 stub。

**命令**：

```bash
python3 - <<'PY'
from pwn import asm, context
context.clear(arch='amd64')
stub = asm('''
    mov rcx, 32
next:
    lodsb
    or    al, 0x20
    cmp   al, 0x39
    jbe   digit
    sub   al, 0x57
    jmp   store
digit:
    sub   al, 0x30
store:
    shl   al, 4
    mov   dl, al
    lodsb
    or    al, 0x20
    cmp   al, 0x39
    jbe   digit2
    sub   al, 0x57
    jmp   join
digit2:
    sub   al, 0x30
join:
    or    al, dl
    stosb
    loop  next
    jmp   rdi
''')
print(len(stub), stub.hex())
PY
```

**失败分支**：若 stub 自身含非 hex 字符（多数题只校验数据不校验 stub，先确认），需要改为全 hex 表示或换路径 A；若 `sub al, 0x57` 的偏移算错（`'a' - 10 = 0x57`），表现为 `a`–`f` 解码成 0x2a 之类的错值，单步验证即可发现。

**Step 4：对齐、拼接与执行准备**

**目的**：让 hex 串与还原缓冲区在目标进程里精确对齐，且还原后的区域可执行。

**命令**：

```bash
gdb -q -batch -ex 'b *vuln+0x50' -ex 'r < hex.txt' -ex 'x/64bx $rsp' -ex 'info registers rdi rsi rcx' ./chall
checksec --file=./chall
```

**失败分支**：若 `rdi` 指向 `.rodata` 或只读映射，还原写入会 `SIGSEGV`，改到栈/堆或先 `mprotect`（见 `knowledge/pwn-wx-two-step.md`）；若 `rcx` 用字符数当循环次数，循环次数应为 `字符数 / 2`，差 2 倍是最常见错误。

**Step 5：端到端验证与可检测性评估**

**目的**：确认 getshell，并明确该载荷在静态/动态检测下的可见度，避免把"过白名单"误当"免杀"。

**命令**：

```bash
cat hex.txt | ./chall
grep -E 'rwx' /proc/$(pgrep -n chall)/maps
python3 -c "
import re,sys
s=open('hex.txt').read().strip()
print('odd', len(s)%2, 'hexonly', bool(re.fullmatch(r'[0-9A-Fa-f]+', s)))
"
```

**失败分支**：若进程立即退出且 `maps` 无 `rwx`，说明执行段不可写，转 ROP；若日志/EDR 对长 hex 串有规则命中，说明该路线只适合"字符校验"型题目，不适合宣称"免杀"。

## 常见变体与绕过

1. **纯小写 hex**：`0-9a-f`，最通用的形态，`fromhex`/`xxd -r -p` 都接受。
2. **纯大写 hex**：`0-9A-F`，部分白名单只收大写；解码 stub 里 `or 0x20` 归一后行为不变。
3. **大小写混排**：校验方大小写不敏感时可用，实质上多了一条 1 bit 信道，见 `knowledge/pwn-shellcode-case-insensitive.md`。
4. **`0x` 前缀形态**：`strtoul`/`CryptStringToBinary` 接受，`fromhex` 拒绝；前缀只影响解析器，不改变数据。
5. **空格/换行分块**：`xxd` 风格每行 16 字节，`bytes.fromhex` 与 `CRYPT_STRING_HEX` 容忍空白，`sscanf("%2x")` 不容忍。
6. **`%XX` URL 形式**：URL 解析器负责还原，属于另一层；若目标同时做 URL 解码与 hex 校验，两层顺序决定成败。
7. **base16 大写字母表（RFC 4648）**：标准 base16 用 `0-9A-F`，与"小写 hex"在严格实现里不等价，decode 时要按标准表。
8. **奇数长度补齐**：部分 `xxd -r` 实现会补 `0`，`fromhex` 直接抛错；利用补齐差异可以让同一个串在两侧还原出不同字节。
9. **自定义 nibble 字母表**：把 `0-9A-F` 换成任意 16 个字符（如 `ghijklmnopqrst`），校验器只要"16 个符号"就过，解码端按自定义表还原。
10. **hex 嵌套编码**：外层 hex 过白名单，内层是另一种编码（可打印/UTF-16），两层解码串联，长度预算要按 `2 × 内层膨胀` 算。

## 工具与脚本模板

- **`sscanf("%2x")` / `strtoul(s, NULL, 16)`**：最常见的两个 C 侧解析入口，行为差异见「核心知识点」第 4 节。
- **`CryptStringToBinary`（`CRYPT_STRING_HEX` / `CRYPT_STRING_HEXRAW`）**：Windows 侧标准解码，注意 flags 对空白与分隔符的处理不同。
- **`bytes.fromhex` / `binascii.unhexlify`**：Python 侧严格解码，用来验证串是否真的合法。
- **`xxd -r -p` / `xxd -p`**：命令行双向转换，`-p` 为纯 hex 模式。
- **`gdb` + `pwndbg`**：`x/64bx $rsp` 判断是否已还原，`info registers rcx` 确认循环次数单位。
- **`pwntools asm/disasm`**：把 nibble 解码 stub 汇编成字节并检查长度。
- **`objdump -d -M intel`**：定位解析循环与还原后的缓冲区。
- **`checksec`**：确认 NX/PIE/CET，决定还原目标地址。
- **`CyberChef` 的 "From Hex"/"To Hex"**：人工快速验证，支持分隔符选项。
- **`rabin2 -zz` / `strings -a`**：静态找二进制里的 hex 常量与解析调用点。
- **`tcpdump -X` / `xxd`**：对比客户端写出与实际到达的字节，抓传输层二次解析。

可跑的自检脚本（只读，不生成 payload）：

```python
#!/usr/bin/env python3
"""hex 编码自检：字符集、偶数长度、解析器形态差异。"""
import re
import sys

HEX_RE = re.compile(r"[0-9A-Fa-f]+")


def inspect(text: str) -> None:
    stripped = text.strip()
    print(f"长度={len(stripped)} 偶数={len(stripped) % 2 == 0}")
    print(f"纯hex={bool(HEX_RE.fullmatch(stripped))}")
    for name, ok in (
        ("bytes.fromhex", _ok(lambda: bytes.fromhex(stripped))),
        ("0x 前缀容忍", stripped.startswith("0x")),
    ):
        print(f"{name}={ok}")
    # 模拟 strtoul(...,16)：遇到非法字符即停止
    stop = next((i for i, ch in enumerate(stripped)
                 if ch not in "0123456789abcdefABCDEFxX"), None)
    print(f"strtoul 停止位={stop}（None 表示解析到结尾）")


def _ok(fn) -> bool:
    try:
        fn()
        return True
    except (ValueError, TypeError):
        return False


if __name__ == "__main__":
    data = sys.stdin.read()
    inspect(data)
    raw = bytes.fromhex(data.strip()) if len(data.strip()) % 2 == 0 else b""
    print(f"还原字节数={len(raw)} 膨胀率=2.0")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 还原后少一个字节 | 输入奇数长度，解析器截断或补位行为与预期不同 | 打印 `len(s)`，用 `fromhex` 与 `xxd -r -p` 各跑一次对比 |
| 首字节被解析成 0 | `sscanf("%2x")` 把 `0x` 前缀读成了 `0` | 去掉 `0x` 前缀，或改用 `strtoul` 路线 |
| 数据在空格处被截断 | `sscanf("%2x")` 不接受空白分隔，`fromhex` 接受 | 换解析器或去掉空格，用 `xxd -r -p` 验证 |
| 解码器把 `a`–`f` 解错 | `sub al, 0x57` 偏移算错，或漏了 `or 0x20` 归一 | 单步跑 `nibble`，看 `al` 在 `0x61` 时是否得 0x0a |
| 循环次数差 2 倍 | `rcx` 用了字符数而不是字节数 | `info registers rcx` 与 `len(s)/2` 对比 |
| `fromhex` 抛 `ValueError` | 串里有非法字符或奇数长度 | 用正则 `[0-9A-Fa-f]+` 全匹配一遍 |
| 写入 `SIGSEGV` 于只读页 | 还原目标在 `.rodata`/未映射区 | `info proc mappings` + `checksec` |
| 长 hex 串被规则命中 | hex 无隐蔽性，明文可见 | 熵与字符分布分析，或直接对照规则库 |

## 进阶方向

- **解析器差异利用**：同一份 hex 串在 `sscanf`、`strtoul`、`CryptStringToBinary`、`fromhex` 下可能还原出不同字节（前缀、分隔符、奇数长度），构造"校验方与执行方不一致"是跨层利用的基础。
- **与 URL/JSON 嵌套**：`%41` 与 `\u0041` 都是"数字编码"，层数越多，校验与还原的错位机会越大。
- **长度压缩**：hex 是 2x，Base32 是 1.6x，若题目允许字母数字，优先 Base32；若严格要求只 hex，考虑两阶段把长度问题绕开。
- **检测侧现实**：hex 串在日志里毫无隐蔽性，现代规则对长 hex 常量、`fromhex` 调用链、RWX 段都有覆盖，因此 hex 只应作为"过白名单"手段，不应作为"免杀"主张。
- **与硬件缓解交互**：还原后的执行仍受 CET/XFG 约束，见 `knowledge/pwn-cet-shadow-stack.md` 与 `knowledge/pwn-windows-cfg-bypass.md`。

## 参考来源

- Microsoft Learn《CryptStringToBinaryW》（`CRYPT_STRING_HEX` 系列：十六进制串到字节数组的解码与格式标志）——https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptstringtobinaryw （访问于 2026-12-14）
- RFC 4648（base16 每 octet 两字符、无需 padding；§12 指出 base 编码不增加熵、大小写不敏感处理的比较风险）——https://www.rfc-editor.org/rfc/rfc4648 （访问于 2026-12-14）
- cppreference `isxdigit`（十六进制数字判定，C locale 下为 0-9/A-F/a-f）——https://en.cppreference.com/w/c/string/byte/isxdigit （访问于 2026-12-14）
- Microsoft Learn《Registry value types》（`REG_BINARY` 可存任意二进制，`REG_SZ` 为 NUL 结尾串，写入长度须含结尾 NUL）——https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-value-types （访问于 2026-12-14）
- Python 文档《Built-in Types — bytes.fromhex》（严格 hex 解码：只允许十六进制字符与 ASCII 空白，长度须偶数）——https://docs.python.org/3/library/stdtypes.html#bytes.fromhex （访问于 2026-12-14）
- pwntools `pwnlib.encoders` 文档（`encode` 与 `avoid` 语义，用于与传统 hex 编码对比膨胀率）——https://docs.pwntools.com/en/stable/encoders.html （访问于 2026-12-14）
- CTFtime Writeup 34583（US Cyber Open：base16/hex 字符集约束下的 shellcode 编码题型参考）——https://ctftime.org/writeup/34583 （访问于 2026-12-14）
- SSTIC 2025《Analyzing the Windows kernel shadow stack mitigation》（2025-06-05；Win11 24H2 上内核 shadow stack 默认未启用）——https://www.sstic.org/2025/presentation/windows_kernel_shadow_stack_mitigation/ （访问于 2026-12-14）
