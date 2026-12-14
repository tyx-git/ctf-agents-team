---
title: CTF Pwn - 可打印 ASCII 编码
categories: ["pwn"]
topics:
  - "可打印 ASCII shellcode 编码模型"
  - "isprint 与正则白名单入口识别"
  - "自解码 stub 与栈对齐"
  - "元字符层的二次解析破坏"
signals:
  - "输入校验只接受 0x20-0x7e 的可打印字节"
  - "程序调用 isprint/strchr/正则白名单过滤输入"
  - "载荷需要经 shell、printf、URL 或 JSON 透传"
  - "过滤之后仍要求执行任意代码，且缓冲区不足 128 字节"
  - "漏洞入口是 argv、环境变量或协议文本字段"
  - "目标禁止出现 NUL 与任何高位字节"
  - "题面提示 printable only / ascii only"
  - "编码后长度膨胀导致可用溢出长度不够"
load_when: "目标对输入做可打印字符过滤、需要把任意 shellcode 压进 0x20-0x7e 字符集并构造解码器时加载本文"
---

# CTF Pwn - 可打印 ASCII 编码

> **适用版本**：pwntools 4.11–4.15（`pwnlib.encoders`、`pwnlib.shellcraft.i386.ascii_shellcode`），Python 3.9+；解码器示例面向 Linux x86-64/i386 与 Windows 用户态进程。
> **最后更新**：2026-12-14
> **覆盖**：可打印字符约束的来源、编码模型、自解码 stub 构造、元字符二次解析与工具链。
> **参考**：pwntools encoders 文档、cppreference isprint、RFC 4648。
> **边界**：不覆盖编码后的投递与内存权限切换，见 `knowledge/pwn-shellcode-staged-loader.md` 与 `knowledge/pwn-wx-two-step.md`。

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

- **看到 `for (i = 0; i < n; i++) if (!isprint(buf[i])) return -1;`** → 服务端只放行 0x20–0x7e，注意 C 的 `isprint` 把空格 0x20 也算可打印（C locale 下 0x20–0x7e 为真，0x7f 与 0x80 以上为假）→ 下一步先反汇编确认过滤函数对 0x7f、0x20 的边界处理，再决定能否用空格当填充。
- **看到正则 `^[!-~]+$` 或 `^[A-Za-z0-9]+$`** → 等价可打印但不含空格，甚至只剩字母数字 → 先枚举白名单真实范围，量出字符集大小与每个字符能承载的比特数。
- **看到 `strchr(badchars, c)` 逐个过滤** → 过滤的是"坏字符集合"而不是范围，坏字符通常是 `\x00 \x0a \x0d \x20 \x2f` 这类 → 需要按并集算可用字符，而不是照搬题面。
- **载荷要经过 `system("...")` 或 `printf(buf)`** → 可打印不等于可安全传输，`$` `` ` `` `\` `"` `'` `;` `|` `&` `%` 会在第二层被解释 → 必须把 shell/格式化层的元字符一起加入 badchars。
- **载荷要贴进 JSON、YAML、URL query 或 HTTP header** → 层数更多：JSON 会吃掉 `"` 与 `\`，URL 会吃掉 `%`、`+`、`&` → 优先选只用 `[A-Za-z0-9]` 的编码，或把编码放在最后一跳。
- **题目给了 `.text` 可写或 `mprotect` 调用** → 解码器可以自写自解，编码只负责通过字符检查 → 直接进编码模型，不必再考虑二次解析。
- **缓冲区很小（< 64 字节）但过滤宽松** → 两字节膨胀后仍然放不下完整载荷 → 走两阶段：第一段只做"读入 + 跳转"，见 `knowledge/pwn-shellcode-staged-loader.md`。
- **目标 32 位 x86 且 pwntools 可用** → 可以直接用 `i386.ascii_shellcode` 编码器，但要注意该编码器在非 i386 架构会抛 `RuntimeError: Not supported architecture` → 64 位题必须自写 stub。
- **崩溃点落在解码循环之后而不是之前** → 说明编码通过了过滤，但解码器的长度/对齐算错 → 直接进 Stpe 4 的对齐排查，不要回头改编码器。
- **题目只要求 getshell，不限制长度** → Base64 加一次解码往往比自研两字节编码更省时间，先算 4/3 与 2x 哪个更划算。

## 核心知识点

### 三类字符集约束的精确语义

字符过滤看起来相似，实际是三套不同集合，混用会白做一轮：

| 过滤写法 | 真实集合 | 每字符比特数 | 典型出现位置 |
| --- | --- | --- | --- |
| `isprint()` / `[ -~]` | 0x20–0x7e，含空格 | ≈6.5 | C 服务端逐字节校验 |
| `[!-~]` / 正则 `\x21-\x7e` | 0x21–0x7e，不含空格 | ≈6.5 | Web 表单、命令行参数 |
| `isalnum()` / `[A-Za-z0-9]` | 62 个符号 | ≈5.95 | 严格白名单，见 `knowledge/pwn-shellcode-case-insensitive.md` |
| `isxdigit()` / `[0-9A-Fa-f]` | 22 个符号 | ≈4.46 | 十六进制解析入口，见 `knowledge/pwn-shellcode-hex-charset.md` |

关键细节：C 标准只对 `EOF` 与 `unsigned char` 范围有定义，把 `char` 直接传给 `isprint` 时负数入参是未定义行为。目标程序若这么写，`0x80` 以上字节在某些 libc 上反而能过——这是可以主动测试的缝隙。

### 编码模型：字典法与算术法

要让任意字节序列变成合法字符序列，主流两条路线：

- **字典法（两字节代表一字节）**：为 0x00–0xff 每个值挑一个两字节组合，把 payload 变成大写字母/符号对，解码器做查表或 `sub`/`xor` 还原。优点是编码器可以离线暴力搜索，缺点是长度固定膨胀 2x。
- **算术法（julianor bypass-msb）**：用 `and/xor/sub` 组合把任意字节拼出来，pwntools 的 `i386.ascii_shellcode` 就是这条路线的实现，必需字符包含 `- % T X P`，`slop=20`、`max_subs=4` 控制搜索预算。它的失败模式很具体：`avoid` 里包含必需字符时抛 `RuntimeError`；词汇表里找不到两字节按位与非零的组合时抛 `ArithmeticError`。

无论哪种，编码器输出都只是"能过过滤的数据"，不是 shellcode 本身，必须拼一个解码器。长度预算公式：

```
总长度 = 解码器字节数 + 2 × payload 字节数（字典法）
总长度 = 解码器字节数 + payload 字节数 × 膨胀率（算术法，通常 1.2–2.0）
```

### 自解码 stub 的骨架

最小解码器只做三件事：定位编码数据、逐字节还原、跳转。x86-64 下的骨架（占位符 `<ENC>`、`<LEN>`、`<K>` 由编码器填入，不直接可用）：

```asm
; rdi = 可写缓冲区（编码数据已写入）
; 逐两字节还原：取第一个字节，减去常数 K，写回
decode:
    lea     rsi, [rdi]          ; 源
    mov     rcx, <LEN>          ; 编码字节数 / 2
.next:
    lodsb                       ; al = 编码字节
    sub     al, <K>             ; 还原
    stosb                       ; 写回
    lodsb                       ; 跳过配对字节
    loop    .next
    jmp     rdi                 ; 跳到已解码区域
```

三条硬约束：

1. **stub 自身也必须可打印**，否则整段就过不了过滤；实践上 stub 用等价的 `push imm32` + `ret`、`xor` 小立即数构造，不要用会引入高位字节的指令。
2. **解码目标必须是可写内存**：栈、`.bss`、`mmap` 皆可；`.text` 需要 `mprotect`，见 `knowledge/pwn-wx-two-step.md`。
3. **`jmp rdi` 在 CET shadow stack 下是安全的（不是 `ret`）**，但如果栈上放了返回地址并 `ret` 过去，在启用硬件强制栈保护的进程里会直接 `#CP`。

### 元字符层：编码通过不等于传输成功

可打印字符里有一批"在第二层有语义"的符号，必须当坏字符处理：

- **shell**：`$` `` ` `` `\` `"` `'` `;` `|` `&` `(` `)` `<` `>` 空格与换行。
- **printf 格式串**：`%` 会被当作转换说明起始，`%n` 甚至能改写内存；用 `printf("%s", buf)` 才安全。
- **URL**：`%` 是转义引导符，`+` 表示空格，`&` `=` 是分隔符。
- **JSON/YAML**：`"` 与 `\` 必须转义，YAML 还额外把 `:` `-` 开头当结构。
- **正则**：`.` `*` `+` `?` `(` `)` `[` `]` `{` `}` `^` `$` `|` 在拼接进 `preg_match` 时改变语义。

判断方法：把编码后的字符串分别喂给 `printf '%s'`、`python3 -c 'import json,sys;json.loads(...)'`、`urllib.parse.unquote` 各跑一次，看是否原样返回。

### 时效性：当前版本窗口与失效分层

| 机制/工具 | 引入或变更窗口 | 对可打印编码的影响 | 当前状态 |
| --- | --- | --- | --- |
| `pwnlib.encoders` / `i386.ascii_shellcode` | pwntools 4.x 至今（4.15.1 文档口径） | 仅 i386，amd64 直接抛异常 | 可用，需自写 64 位 stub |
| Intel CET shadow stack | Win10 20H1 起受支持；Win11 默认策略依硬件；SSTIC 2025 指出 Win11 24H2 上内核态默认未启用 | 解码后 `ret` 进栈地址会 `#CP`，改用 `jmp`/`call` 到寄存器 | 条件可用 |
| CFG / XFG | CFG Win8.1+，XFG Win11 22H2+（函数原型哈希） | 解码器若 `call` 到数据区，XFG 下原型不匹配即终止 | 条件可用 |
| 内存扫描与调用栈归因 | Elastic 2025 调用栈行为归因、IBM 2025-03 反射调用栈检测 | 编码只躲字符过滤，不躲 RWX 段扫描与栈上执行归因 | 检测持续增强，绕过成本上升 |
| 硬件断点与 AMSI 关联检测 | CrowdStrike 2025-06-17 | 与字符集无关，但说明"只做编码"已不足 | 与本文正交 |

结论分层：**字符层过滤**用编码解决，2026 年仍然有效；**行为层检测**（RWX、调用栈、熵）编码无效，必须换路线。不要把 2023 年"编码即可免杀"的结论直接搬到 2026 年。

### 膨胀预算与最小可行长度

先算再写，避免解到一半发现放不下：

- 溢出可用字节 = `offset_to_ret + 8`（x86-64）或 `offset_to_ret + 4`（i386），加上栈上预留的缓冲区空间。
- 字典法需要 `stub + 2N`；Base64 需要 `stub + ceil(4N/3)`；`alphanumeric` 常见 2–3x。
- stub 自身通常 20–40 字节，且必须落在可打印集合内，压缩手段是复用寄存器里已有的值。

经验阈值：可用长度 < 96 字节时，字典法基本放不下完整 `execve("/bin/sh")`，应改为两阶段或直接 ROP。

## 攻击链与解题流程

**Step 1：确认过滤层的真实语义**

**目的**：把"题面说的可打印"变成可执行的字符集与字节级判定，避免照抄题面做出过宽或过窄的编码。

**命令**：

```bash
objdump -d --no-show-raw-insn -M intel ./chall | grep -A40 '<check_input>'
python3 -c "print([hex(x) for x in range(0x20,0x7f)])"
printf 'A\x20B\x7fC' | ./chall   # 逐字节试探边界
```

**失败分支**：若反汇编里没有明显比较指令，说明过滤在库函数内（`isprint` 走 locale 表），改用 `ltrace -e isprint` 或用 `gdb` 在 `__ctype_b_loc` 下断点；若程序直接崩溃而非拒绝，说明过滤发生在 `strcpy` 之后，需按崩溃点反推。

**Step 2：量出可用字符空间与长度预算**

**目的**：确定能承载多少比特、膨胀率上限，以及 stub 能占多少字节。

**命令**：

```bash
python3 - <<'PY'
allow = set(range(0x20, 0x7f))
bad = set(b'\x00\x0a\x0d\x20\x2f\"\'\\%$`')
usable = sorted(allow - bad)
print(len(usable), ''.join(chr(c) for c in usable))
PY
```

**失败分支**：若可用字符数 < 40，字典法几乎必然凑不出 0x00–0xff 的完整映射，改用算术法或换 `alphanumeric`；若可用长度 < `stub + 2N`，立刻转向两阶段，别在编码器上继续调参。

**Step 3：构造并单测解码器 stub**

**目的**：先让"编码 → 解码 → 执行"在本机闭环，再谈进目标进程。

**命令**：

```bash
python3 - <<'PY'
from pwn import asm, context, run_assembly
context.clear(arch='amd64')
stub = asm('''
    mov rsi, rdi
    mov rcx, 8
next:
    lodsb
    sub al, 0x41
    stosb
    lodsb
    loop next
''')
print(len(stub), stub.hex())
PY
gdb -q -batch -ex 'r' -ex 'x/20i $rip' ./decoder_test
```

**失败分支**：若 stub 里出现 `0x00` 或高位字节，改指令选择（`mov rsi,rdi` 换成 `push rdi; pop rsi`）；若 `sub al, imm8` 的立即数是坏字符，改用两次 `xor` 或 `add` 负数。

**Step 4：拼接载荷、处理对齐与入口**

**目的**：让 stub 与编码数据在栈上连续、`rdi`/`rsi` 指向正确起点，且没有截断。

**命令**：

```bash
python3 -c "import sys;sys.stdout.buffer.write(b'A'*72+b'\n')" | ./chall
gdb -q -batch -ex 'b *main+120' -ex 'r < payload.bin' -ex 'x/64bx $rsp'
```

**失败分支**：`x/64bx $rsp` 显示数据被 `0x00` 截断，说明传输层用了 `strcpy`/`strlen`，需在编码里彻底排除 0x00；若 `rdi` 偏移 1 字节错位，说明栈上有对齐填充，改 `lea rdi, [rsp+8]` 之类的显式定位。

**Step 5：端到端验证与检测面检查**

**目的**：确认 getshell 且没有触发明显的执行面告警，形成可复用结论。

**命令**：

```bash
(echo -n "$(python3 enc.py)" ; cat) | ./chall
ls -l /proc/$(pgrep -n chall)/maps | grep -E 'rwx|stack'
```

**失败分支**：若 `maps` 显示栈不可执行，编码再对也没用，转 `mprotect`/ROP；若进程被立刻杀死且日志有 `SIGSYS`/`SIGSEGV` 于非预期地址，检查是否踩了 shadow stack 或 XFG，回到「时效性」表逐项对照。

## 常见变体与绕过

1. **pwntools `i386.ascii_shellcode`**：32 位题的默认解，`AsciiShellcodeEncoder(slop=20, max_subs=4)`，注意 `avoid` 不能包含 `- % T X P`，否则抛 `RuntimeError`；amd64 上直接不可用。
2. **自研两字节 MSB 绕过**：为每个字节挑"高位清零"的两字节组合，解码器只做 `and al, 0x7f` 与 `sub`，比通用编码器更快收敛。
3. **Base64 + 解码 stub**：膨胀 4/3，字符集天然可打印，代价是要实现解码器（比查表长），适合可用长度 > 200 字节的题。
4. **单字符集排除法**：只把 `\x00 \x0a \x20` 当坏字符，其余原样发送，最省长度；适用于过滤只查这几个字节的题。
5. **空格 vs 非空格的切换**：`isprint` 放过 0x20，正则 `[!-~]` 不放；同一题两个入口语义不同时，选更宽的那个。
6. **多级编码**：外层只用字母数字过 WAF，内层 printable 过 C 校验，解码器串两层；每层都要重算膨胀。
7. **借助已有寄存器**：不写完整 stub，复用程序已放在 `rax`/`rdi` 的地址，只写 10–15 字节还原循环，专治极小缓冲区。
8. **NUL-free ROP 迁移**：放弃 shellcode，改用纯 gadget 链，`pwn-shellcode-printable-ascii.md` 的编码需求消失，转 `knowledge/pwn-wx-two-step.md` 里的链式思路。
9. **argv/环境变量入口**：从 stdin 换到 `execve(argv[1])`，过滤函数往往不同（很多程序只校验 stdin），值得单独试一次。
10. **大小写折叠传输**：传输层做了 `tolower` 时，把编码后的字母统一大写发送，解码器端再 `xor 0x20` 还原，详见 `knowledge/pwn-shellcode-case-insensitive.md`。

## 工具与脚本模板

- **pwntools `pwnlib.encoders`**：`encode(raw_bytes, avoid, expr, force)`，内置 `alphanumeric`（仅 `[A-Za-z0-9]`）、`printable`（非空格可打印）、`line`、`null`、`scramble`，适合快速试错。
- **`pwnlib.shellcraft.i386.ascii_shellcode`**：i386 专用字母/符号编码器，`slop`/`max_subs` 是搜索预算旋钮。
- **`pwnlib.asm` / `disasm`**：把 stub 汇编成字节并回读，验证是否混入坏字符。
- **`objdump -d -M intel`**：确认过滤函数的比较边界与调用点。
- **`gdb` + `pwndbg`/`gef`**：`x/64bx $rsp`、`find` 定位编码数据起点，`catch syscall write` 观察实际发出的字节。
- **`xxd` / `hexdump -C`**：肉眼比对"以为发出的"与"实际发出的"。
- **`ltrace -e isprint`**：过滤在 libc 内时最快确认手段。
- **`msfvenom -b '\x00\x0a' -e x86/alpha_mixed`**：现成字母数字编码器，注意输出是 32 位且体积偏大。
- **`ROPgadget --only "pop|ret"`**：走到 ROP 迁移时的 gadget 枚举。
- **`checksec --file=./chall`**：先看 NX/PIE/CET 标记，决定是否需要 `mprotect`。
- **`python3 -c "import sys; print(all(chr(b).isprintable() for b in data))"`**：Python 的 `isprintable()` 语义与 C 不同（空格算可打印），只用于粗筛。

可跑的自检脚本（只读，不落地 payload）：

```python
#!/usr/bin/env python3
"""可打印编码自检：检查字符集、估算膨胀、给出 stub 预算。"""
import sys

PRINTABLE = set(range(0x20, 0x7F))
# 第二层元字符：shell / printf / URL / JSON 会二次解释的符号
META = set(b"$`\\\"';&|()<>%+= \n\r\t")


def classify(data: bytes) -> None:
    bad_print = sorted({b for b in data if b not in PRINTABLE})
    bad_meta = sorted({b for b in data if b in META})
    print(f"长度={len(data)} 非可打印字节={[hex(b) for b in bad_print]}")
    print(f"元字符命中={[hex(b) for b in bad_meta]}")


def budget(n: int, stub: int = 32) -> None:
    print(f"原始={n}  字典法={stub + 2 * n}  base64={stub + (4 * n + 2) // 3}  "
          f"可用余量需 >={stub + 2 * n}")


if __name__ == "__main__":
    raw = sys.stdin.buffer.read()
    classify(raw)
    budget(len(raw))
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 本地能打通，远程被拒绝 | 远程 libc/过滤实现与本地不同，`isprint` 的 locale 或白名单范围不一致 | 用 `ltrace` 抓远程侧等价实现，或把 `\x7f`/`\x20` 单独发一遍做二分 |
| 发出的字节与预期不符 | 传输层做了 URL/JSON 反转义，`%` 与 `\` 被吃掉 | `xxd` 对比客户端写出与 `tcpdump -X` 抓到的字节 |
| 解码后执行崩溃在中间 | 膨胀后长度超过缓冲区，后半段被覆盖 | `x/128bx $rsp` 看编码数据是否连续完整 |
| `jmp rsp` 报 `SIGSEGV` | 栈不可执行，编码与执行是两件事 | `checksec` + `/proc/<pid>/maps` 看 `rwx` |
| 解码器自己就含坏字符 | 选用的指令编码里带 `0x00` 或高位字节 | 对 stub 单独跑一遍字符集检查，不只看 payload |
| `ascii_shellcode` 抛 `RuntimeError` | 非 i386 架构或 `avoid` 与必需字符冲突 | 换 `context.arch='i386'`，或从 `avoid` 里删掉 `- % T X P` |
| 长度算对但偏移错 8 字节 | x86-64 返回值/保存寄存器导致的栈偏移 | `b *vuln+offset` 后在 `x/8gx $rsp` 逐格确认 |
| 上了 CET 的机器直接 `#CP` | 用 `ret` 跳到了栈上的解码数据 | 改 `jmp`/`call reg`，或确认进程未启用硬件栈保护 |

## 进阶方向

- **检测面反推**：现代 EDR 对"可写且可执行"的内存段、异常调用栈（返回地址不在任何模块映射内）非常敏感；Elastic 2025 的调用栈归因与 IBM 2025-03 的反射调用栈检测说明，字符层通过只是第一步。
- **与 CFG/XFG 的交互**：XFG 在 Win11 22H2+ 对间接调用做函数原型哈希校验，解码器的 `call [reg]` 需要指向原型匹配的合法入口，纯数据区调用会被拦。
- **压缩而非膨胀**：在极小缓冲区场景，把"解码器"做成 3–5 条指令 + 依赖寄存器里的已有地址，比任何通用编码器都有效。
- **跨架构等价问题**：ARM64 上同样有字符集约束，但指令长度固定 4 字节、`svc #0` 的立即数受限，编码策略不能照搬 x86，参见 `knowledge/pwn-arm64-pac-mte.md`。
- **把编码当协议设计**：若题目允许自定义协议字段，直接在协议层选一个天然可打印的编码（Base32/Base64url），比事后补编码器更省事。

## 参考来源

- pwntools `pwnlib.encoders` 文档（`encode`/`alphanumeric`/`printable`、`avoid` 语义、4.15.1 版本口径）——https://docs.pwntools.com/en/stable/encoders.html （访问于 2026-12-14）
- cppreference `isprint`（C locale 下 0x20–0x7e 为真，含空格；越界入参为未定义行为）——https://en.cppreference.com/w/c/string/byte/isprint （访问于 2026-12-14）
- Python 内置类型文档 `str.isprintable()`（与 C `isprint` 语义不同，仅用于粗筛）——https://docs.python.org/3/library/stdtypes.html#str.isprintable （访问于 2026-12-14）
- RFC 4648（字符集与编码膨胀，§12 指出 base 编码不增加熵）——https://www.rfc-editor.org/rfc/rfc4648 （访问于 2026-12-14）
- RFC 20（ASCII 字符集定义，A-Z 与 a-z 相差 0x20）——https://www.rfc-editor.org/rfc/rfc20 （访问于 2026-12-14）
- SSTIC 2025《Analyzing the Windows kernel shadow stack mitigation》（2025-06-05，Aulnette/Jullian；内核 shadow stack 在 Win11 24H2 默认未启用）——https://www.sstic.org/2025/presentation/windows_kernel_shadow_stack_mitigation/ （访问于 2026-12-14）
- Connor McGarr《Investigating Kernel Mode Shadow Stacks on Windows》（2025-02-03，Hardware-enforced Stack Protection 开关与兼容性）——https://connormcgarr.github.io/km-shadow-stacks/ （访问于 2026-12-14）
- CTFtime Writeup 21191（Defenit CTF 2020 Base64 Encoder，字符集限制下的编码器题型参考）——https://ctftime.org/writeup/21191 （访问于 2026-12-14）
