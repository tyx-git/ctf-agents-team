---
title: CTF Pwn - UTF-16 宽字符 Shellcode
categories: ["pwn"]
topics:
  - "UTF-16 编码结构与代理对合法性"
  - "宽字符 API 与注册表/COM 入口"
  - "隔字节 shellcode 的解码器构造"
  - "BOM 和字节序陷阱"
signals:
  - "输入经 MultiByteToWideChar 或 mbstowcs 转成宽字符"
  - "程序使用 wcslen/wcscmp/wprintf 等 W 系列 API"
  - "载荷落入注册表 REG_SZ、COM BSTR 或宽命令行参数"
  - "内存中每个输入字节后面紧跟一个 0x00"
  - "题目要求输入是合法 UTF-16 字符串"
  - "出现 BOM 或大小端不确定的宽字符数据"
  - "宽字符缓冲区长度以字符数而非字节数计算"
  - "非 ASCII 字节在转换后被替换成 U+FFFD"
load_when: "目标把输入当 UTF-16 宽字符串处理、需要构造隔字节 shellcode 或利用宽字符转换差异时加载本文"
---

# CTF Pwn - UTF-16 宽字符 Shellcode

> **适用版本**：Windows Vista–11（Unicode 4.1 语义）、glibc 2.28+ 的 `mbstowcs`/`wcsrtombs`；示例同时给出 x86-64 与 i386 的隔字节解码器。
> **最后更新**：2026-12-14
> **覆盖**：UTF-16 结构、宽字符入口识别、隔字节编码与解码、代理对与 BOM 陷阱。
> **参考**：Microsoft MultiByteToWideChar、Unicode UTF/BOM FAQ、BSTR 规范。
> **边界**：不覆盖窄字节可打印约束，见 `knowledge/pwn-shellcode-printable-ascii.md`；不覆盖编码后的加密投递，见 `knowledge/pwn-shellcode-encrypted-loader.md`。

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

- **看到 `MultiByteToWideChar(CP_ACP, 0, buf, -1, wbuf, n)`** → 输入先按当前 ANSI 代码页解码成 UTF-16，再进业务逻辑 → 下一步确认代码页（`CP_ACP`/`CP_UTF8`）与 `WC_ERR_INVALID_CHARS` 是否置位，前者决定非 ASCII 字节是否原样保留。
- **看到 `wcslen(wbuf)` 后按字符数分配** → 长度单位是"字符"不是"字节"，`wcslen` 返回 16 位单元个数 → 溢出点往往在 `malloc(wcslen(s)*sizeof(wchar_t))` 的整数回绕上，先算 2N 与 N 的差。
- **看到 `%ls` / `wprintf` / `fwprintf`** → 格式化层对宽字符有独立语义，`%ls` 会按当前 locale 再编码一次 → 把 locale 与 `setlocale` 调用一起看。
- **看到注册表 `REG_SZ` 被读入再执行** → 值是 NUL 结尾的 Unicode 串（ANSI/Unicode 取决于调用的 A/W 版本），写入时长度必须含结尾 NUL → 载荷里不能有裸 `0x00` 提前截断，见 `knowledge/pwn-shellcode-staged-loader.md` 的分段思路。
- **看到 BSTR / `SysAllocString` / `SysAllocStringLen`** → BSTR 是"4 字节字节长度前缀 + UTF-16 数据 + 结尾 NUL"，长度前缀可含内嵌 NUL → 这是唯一能天然携带 `0x00` 的宽字符载体，优先考虑。
- **内存 dump 里出现 `41 00 42 00 43 00`** → 典型的 UTF-16LE ASCII 串，说明输入被转成了宽字符 → 直接进「隔字节解码」路线，不要试图原样执行。
- **输入含 `0x80` 以上字节后被替换为 `EF BF BD`** → 转换失败被替换成 U+FFFD，说明编码不是 UTF-8 或未置 `WC_ERR_INVALID_CHARS` → 改用 BMP 内合法码位承载数据。
- **字符串比较用 `wcscmp` 但漏洞在 `strcpy`** → 窄宽混用是常见 bug 源，溢出点可能在转换之后 → 用 `gdb` 在转换函数返回处看两套缓冲区的长度是否一致。
- **题目给的输入文件带 `FF FE` 开头** → 文件是带 BOM 的 UTF-16LE，读取方可能把 BOM 当成第一个字符 → 偏移量整体错 1 个字符（2 字节），先确认解析器是否跳过 BOM。
- **崩溃地址落在奇数地址** → 宽字符解码器用了 `add rsi,1` 而不是 `add rsi,2` → 典型隔字节步长错误，见「易错点与验证」。

## 核心知识点

### UTF-16 的结构：变长、代理对与 BOM

UTF-16 不是"每字符固定两字节"这么简单，三条事实决定了编码空间：

- **BMP 内码位（U+0000–U+FFFF）占 2 字节**，超出 BMP 的补充平面用一对代理（高代理 D800–DBFF + 低代理 DC00–DFFF）拼成 4 字节。
- **孤代理非法**：单独的 D800–DBFF 或 DC00–DFFF 在严格解码器下会被拒绝或替换；Vista 之前 Windows 会"编码/解码"孤代理，Vista 起按 Unicode 4.1 处理，严格执行配对。
- **BOM 只是字节序标记**：`FF FE` 表示 UTF-16LE，`FE FF` 表示 UTF-16BE，`EF BB BF` 是 UTF-8 的 BOM。BOM 不是必需的；缺失时字节序由解码器约定。如果把 BOM 当数据，第一个字符会变成 U+FEFF，长度和偏移全部偏 1。

对 payload 的直接含义：**每 2 字节是一个码位单元**，读取方若按 UTF-16 解码，你写进去的"一个字节"会变成"一个字符"，低字节是你的数据、高字节是 `0x00`（ASCII 范围）。执行时 `0x00` 会成为 `add [rax], al` 之类的指令，必须先剥掉。

### 宽字符入口的三种形态

| 入口形态 | 转换 API | 内存布局 | 攻防要点 |
| --- | --- | --- | --- |
| ANSI → 宽 | `MultiByteToWideChar(CP_ACP/CP_UTF8, …)` | 每个 ASCII 字节后跟 `0x00` | 代码页决定 0x80–0xFF 是否原样保留 |
| 宽 → 窄 | `WideCharToMultiByte(CP_UTF8, …)` | 宽字符被压成 1–4 字节窄串 | 若目标缓冲区按字符数分配，窄串可能溢出 |
| 直接宽输入 | `GetCommandLineW` / `CommandLineToArgvW` / `ReadConsoleW` | 输入天然是 UTF-16 | 用户可控部分以宽字符形式直达栈 |

补充两类常见载体：

- **注册表**：`REG_SZ` 是 NUL 结尾的 Unicode 或 ANSI 串（取决于 A/W 调用），`REG_BINARY` 才是任意二进制；把 payload 写进 `REG_SZ` 就必须保证不含内嵌 `0x00`，否则读回时被截断。
- **COM BSTR**：`SysAllocStringLen` 分配的对象以 4 字节长度前缀开头（单位是字节，不含结尾 NUL），后面才是 UTF-16 数据。长度前缀允许内嵌 `0x00`，所以 BSTR 是少数能"携带 0x00 又不被截断"的宽字符载体。

### 把载荷变成合法宽字符串

三条可行路线，按可用长度与过滤强度选：

1. **隔字节编码（最常用）**：把 payload 的每个字节当作低字节，高字节填 `0x00`（或填任意能过过滤的值），得到 2N 字节的 UTF-16LE 串。解码器只需按步长 2 取低字节。优点是编码器几乎零成本，缺点是膨胀固定 2x、且 `0x00` 高字节在传输层可能被 C 字符串函数截断。
2. **BMP 内码搬运**：把 payload 两字节打包成一个 U+0100–U+FFFF 之外的合法码位（避开代理区 D800–DFFF 与 U+0000），每个字符承载 2 字节数据。膨胀仍是 2x，但高字节不再是 `0x00`，能过"禁止 NUL"的过滤——这是最实用的折中。
3. **代理对搬运**：用合法代理对承载 4 字节，理论上膨胀不变但解码器要多做一次位拼接，实现复杂度高，只在需要伪装成"正常 emoji/生僻字文本"时才有价值。

必须规避的码位：`U+0000`（提前截断）、`D800–DFFF`（孤代理非法）、`U+FEFF`（被当 BOM）、`U+FFFD`（被当替换符，说明解码已失败）、以及换行/分隔类 `U+000A`、`U+000D`、`U+2028`、`U+2029`。

### 隔字节解码器的骨架

x86-64 最小骨架（占位符由编码器填入，不直接可用）：

```asm
; rsi 指向 UTF-16LE 编码数据，rdi 指向可写输出
decode:
    movzx   eax, word ptr [rsi]   ; 取一个 UTF-16 单元
    stosb                         ; 只写低字节，高字节丢弃
    add     rsi, 2                ; 步长必须是 2
    loop    decode                ; rcx = 字符数
    jmp     rdi
```

三条约束：

1. **步长与计数单位一致**：`rcx` 是字符数不是字节数；用字节数做循环会越界读，用字符数做步长 1 的加法则会错位。
2. **解码方向**：就地解码可行（`rdi` 与 `rsi` 同起点），但源比目标快 2 倍，就地写不会覆盖未读数据，这是省空间的关键技巧。
3. **结尾 NUL**：`wcslen` 长度不含结尾 NUL，但内存里的 NUL 会紧跟数据；若把 NUL 当数据解码，会多写一个 `0x00`，通常无害但要计入偏移。

### 时效性：当前版本窗口与失效分层

| 机制/行为 | 引入或变更窗口 | 对 UTF-16 路线的影响 | 当前状态 |
| --- | --- | --- | --- |
| Unicode 4.1 严格语义 | Windows Vista 起 `MultiByteToWideChar` 按 4.1 处理 UTF-8/UTF-16 | 孤代理与非法序列被拒绝，早期"用孤代理藏数据"的技巧失效 | 已封堵 |
| `WC_ERR_INVALID_CHARS` | Vista 起仅对 `CP_UTF8`（及 54936）有效，其它代码页传该标志返回 `ERROR_INVALID_FLAGS` | 想严格校验必须走 `CP_UTF8`，`CP_ACP` 下非法字节被静默替换 | 可用，需选对代码页 |
| Windows 内部 UTF-16 字符串 | Windows/.NET/Java 长期以 UTF-16 为内部表示 | 宽字符入口在 2026 年仍是真实攻击面（注册表、COM、Win32 API） | 可用 |
| 内核 shadow stack | SSTIC 2025 指出 Win11 24H2 上默认未启用；Win10 20H1 起受支持 | 解码后用 `ret` 跳到栈地址在启用时 `#CP`，改 `jmp rdi` | 条件可用 |
| XFG | Win11 22H2+ | 解码器 `call` 到数据区需要原型哈希匹配 | 条件可用 |
| 内存扫描（RWX/调用栈归因） | Elastic 2025、IBM 2025-03 | 宽字符伪装骗不过内存段的执行归因 | 检测增强 |

分层结论：**"宽字符合法"只解决输入校验层**，2026 年仍需回答"解码后这段内存凭什么可执行、调用栈归因怎么答"。只做 UTF-16 编码、不做后续权限与调用栈处理的方案，在启用 CET/EDR 的宿主上收益很低。

### 长度、奇偶与截断

- **奇数字节输入**：UTF-16 解码器读到最后一个字节时缺高字节，严格实现报错、宽松实现补 `0x00` 或 `0xFF`，两种行为都会改变长度 → 编码后务必凑偶数。
- **`wcslen` vs `len * 2`**：`wcslen` 返回 16 位单元数，字节长度是 `2 * wcslen + 2`（含结尾 NUL），少算 2 字节是最常见的差一错误。
- **`WideCharToMultiByte` 的 `cbMultiByte=0`**：传 0 只返回所需字节数、不写缓冲区，这是安全的两步式用法；但很多程序先按"字符数"分配再传 `cbMultiByte`，于是窄串溢出。
- **`cchWideChar=-1`**：表示源串以 NUL 结尾、输出也包含结尾 NUL；若同时按 `wcslen` 分配目标缓冲区，就会少 1 个单元。

## 攻击链与解题流程

**Step 1：确认转换链与代码页**

**目的**：搞清楚输入在到达溢出点之前被转换了几次、用的哪个代码页，避免按错误的字节布局写编码。

**命令**：

```bash
objdump -d --no-show-raw-insn ./chall | grep -B2 -A12 'MultiByteToWideChar\|mbsrtowcs\|mbrtowc'
ltrace -e 'MultiByteToWideChar*' ./chall < sample.txt
```

**失败分支**：若符号被静态链接剥掉，改用 `gdb` 在 `KERNEL32!MultiByteToWideChar` 与 `msvcrt!mbstowcs` 双下断；若两个都没命中，说明输入直接就是宽字符（`GetCommandLineW` 路线），转 Step 2 的宽输入形态检查。

**Step 2：定位宽缓冲区与长度计算**

**目的**：找到溢出点所在的缓冲区、它的分配单位与可写长度，确定编码后能放多少字节。

**命令**：

```bash
gdb -q -batch -ex 'b *vuln+0x40' -ex 'r' -ex 'info proc mappings' -ex 'x/64wx $rsp' ./chall
python3 -c "print(2*len(open('sample.txt','rb').read())+2)"   # 宽字符字节长度
```

**失败分支**：若 `x/64wx $rsp` 里看不到 `xx 00 yy 00` 模式，说明宽缓冲区不在栈上（堆或全局），改 `heap`/`p &wbuf` 下 `watch`；若长度计算显示目标比输入还小，说明溢出点不在转换处而在之后的 `wcscpy`。

**Step 3：选择编码路线并自测合法性**

**目的**：把任意 shellcode 变成"严格解码器也接受"的宽字符串，先在本机闭环。

**命令**：

```bash
python3 - <<'PY'
data = open('sc.bin','rb').read()
# 路线 2：两字节打包进 BMP 码位，避开代理区与 NUL
bad = set([0x0000, 0xFEFF, 0xFFFD] + list(range(0xD800, 0xE000)))
units = [int.from_bytes(data[i:i+2].ljust(2, b'\x90'), 'little') for i in range(0, len(data), 2)]
enc = b''.join(u.to_bytes(2, 'little') for u in units if u not in bad)
open('enc.bin','wb').write(enc)
print('units', len(units), 'bytes', len(enc))
PY
iconv -f UTF-16LE -t UTF-8 enc.bin | iconv -f UTF-8 -t UTF-16LE | cmp - enc.bin
```

**失败分支**：`cmp` 不相等说明有码位在往返转换中被改变（命中代理区或被当 BOM）；`iconv` 报 `Invalid or incomplete multibyte` 说明存在孤代理或奇数字节，回到编码器排除这些码位。

**Step 4：构造解码器并对齐入口**

**目的**：让"跳过每个高字节"的解码循环精确覆盖编码区，且跳转目标指向解码后的可写内存。

**命令**：

```bash
python3 - <<'PY'
from pwn import asm, context
context.clear(arch='amd64')
print(asm('''
    mov rcx, 64
next:
    movzx eax, word ptr [rsi]
    stosb
    add rsi, 2
    loop next
    jmp rdi
''').hex())
PY
gdb -q -batch -ex 'b *vuln+0x60' -ex 'r' -ex 'x/40i $rip' -ex 'info registers rsi rdi rcx' ./chall
```

**失败分支**：若 `rdi` 指向只读页，解码写入直接 `SIGSEGV`，改到栈或先 `mprotect`（见 `knowledge/pwn-wx-two-step.md`）；若循环次数不对，检查 `rcx` 是字节数还是字符数——这是最高频错误。

**Step 5：端到端验证与行为面检查**

**目的**：确认 getshell，并确认解码后的执行没有踩到 CET/XFG 或明显的内存扫描规则。

**命令**：

```bash
cat enc.bin | ./chall
grep -E 'rwx' /proc/$(pgrep -n chall)/maps
python3 -c "import subprocess;print(subprocess.run(['./chall'],input=open('enc.bin','rb').read(),capture_output=True).returncode)"
```

**失败分支**：若返回 `-11` 且 `dmesg` 显示 `segfault at <栈地址>`，优先怀疑栈不可执行或 shadow stack；若 `maps` 里有 `rwx` 段但进程仍被终止，检查 XFG 与间接调用目标。

## 常见变体与绕过

1. **ASCII 隔字节（高字节固定 0x00）**：最省事的 UTF-16LE 编码，代价是任何 `strlen`/`strcpy` 会把数据截断，只适用于宽接口。
2. **BMP 内码搬运（高字节非零）**：把两字节打包成一个非代理码位，能过"禁止 NUL"的过滤，是实战首选。
3. **代理对搬运**：用合法高低代理承载 4 字节，膨胀不变但解码器要多做位拼接，适合需要伪装成正常补充平面文本的场景。
4. **UTF-16BE**：把字节序反过来，`FE FF` 是 BOM；解码器改成 `movzx eax, word ptr [rsi]` 后 `shr eax, 8`，或直接按大端取高字节。
5. **ANSI 代码页混淆**：`CP_ACP` 下 0x80–0xFF 被解释成当前代码页字符，转换后码位不等于原字节；故意利用这一点可以让同一个字节流在转换后变成不同数据。
6. **BSTR 载体**：用 `SysAllocStringLen` 承载含内嵌 `0x00` 的数据，长度前缀是字节数，绕开 C 字符串截断。
7. **注册表 `REG_SZ` 落盘**：payload 写进注册表键值，进程启动时读回；注意读回长度必须含结尾 NUL，否则被截断。
8. **`%ls` 格式化注入**：宽字符格式串里让 `%ls` 指向攻击者数据，触发再次转换与越界读，属于宽字符特有的信息泄露路线。
9. **窄宽混用溢出**：`WideCharToMultiByte` 按字符数分配窄缓冲区，非 ASCII 字符膨胀成 2–4 字节，产生堆溢出，比隔字节编码更"原生"。
10. **与可打印编码串联**：外层 UTF-16 过宽字符校验，内层用可打印编码过字节校验，两层解码器串联，见 `knowledge/pwn-shellcode-printable-ascii.md`。

## 工具与脚本模板

- **`MultiByteToWideChar` / `WideCharToMultiByte`**：转换链的核心，注意 `cbMultiByte=0` 与 `cchWideChar=-1` 的语义差异。
- **`iconv -f UTF-16LE -t UTF-8`**：本地验证编码合法性最快的手段，往返比较能抓出非法码位。
- **`python3` 的 `str.encode('utf-16-le', 'strict')`**：严格模式会把孤代理与非法码位变成 `UnicodeEncodeError`，适合当编码器的自检。
- **`gdb` + `pwndbg`**：`x/64wx $rsp` 看 `xx 00 yy 00` 布局，`watch` 追宽缓冲区写入。
- **WinDbg `!address` / `dt _UNICODE_STRING`**：Windows 侧确认 `UNICODE_STRING` 的 `Length`（字节）与 `MaximumLength` 是否一致。
- **`pwntools asm/disasm`**：把解码器骨架汇编成字节，确认步长与计数。
- **`xxd -g1` / `hexdump -C`**：肉眼确认奇数位是否出现 `00` 间隔。
- **`pwsh -c "[Text.Encoding]::Unicode.GetBytes(...)"`**：.NET 侧快速生成 UTF-16LE 数据，与 C 侧结果对照。
- **`rabin2 -zz`**：静态扫二进制里的宽字符字符串，常能直接看到 `L"..."` 常量与错误消息。
- **`strings -el`**：从二进制/内存 dump 里提取 UTF-16LE 可读串，确认目标是否真的走宽字符路径。
- **`checksec`**：先看 NX/PIE/CET，决定解码目标落在哪。

可跑的自检脚本（只读，不生成 payload）：

```python
#!/usr/bin/env python3
"""UTF-16 编码自检：合法性、膨胀率、危险码位。"""
import sys

SURROGATES = range(0xD800, 0xE000)
DANGEROUS = {0x0000: "NUL 会截断", 0xFEFF: "会被当 BOM",
             0xFFFD: "替换符，说明解码已失败",
             0x000A: "换行", 0x000D: "回车", 0x2028: "行分隔", 0x2029: "段分隔"}


def inspect(raw: bytes) -> None:
    if len(raw) % 2:
        print(f"[!] 奇数字节 {len(raw)}，严格解码器会报错")
    units = [int.from_bytes(raw[i:i + 2], "little") for i in range(0, len(raw) - 1, 2)]
    hits = [(hex(u), DANGEROUS[u]) for u in units if u in DANGEROUS]
    sur = [hex(u) for u in units if u in SURROGATES]
    print(f"单元数={len(units)} 字节数={len(raw)} 膨胀率=2.0")
    print(f"危险码位={hits}")
    print(f"代理区命中={sur}（需成对出现，孤代理非法）")
    # 用 Python 严格解码器做最终裁决
    try:
        raw.decode("utf-16-le", "strict").encode("utf-16-le", "strict")
        print("[+] 严格往返成功")
    except UnicodeError as exc:
        print(f"[-] 严格往返失败: {exc}")


if __name__ == "__main__":
    inspect(sys.stdin.buffer.read())
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 解码后指令错位、崩溃在奇数地址 | 步长写成 1 而不是 2，或源指针加了字节数 | `gdb` 单步看 `rsi` 增量，或 `p/x $rsi` 前后对比 |
| 循环次数不足，只解码了前半段 | `rcx` 取了字节数却按字符数循环 | `info registers rcx` 与 `wcslen` 返回值比对 |
| 严格解码器报 `Invalid or incomplete multibyte` | 出现孤代理或奇数字节 | `iconv` 往返一次，或用脚本的 `strict` 往返 |
| 第一个字符丢失 | BOM 被当数据或被跳过 | `xxd -g1` 看开头是否 `FF FE`/`FE FF`，偏移整体 ±1 字符 |
| 数据在 `0x41 00` 之后被截断 | 传输/存储用了 `strcpy`/`REG_SZ`，`0x00` 提前终止 | 改用 BSTR/`REG_BINARY`，或走 BMP 内码让高字节非零 |
| `wcslen` 分配少 2 字节 | 忘了结尾 NUL 也要占 1 个单元 | 打印 `2 * wcslen + 2` 与 `malloc` 实参对比 |
| 非 ASCII 字节变成 `EF BF BD` | 编码失败被替换成 U+FFFD，且没置 `WC_ERR_INVALID_CHARS` | 传 `CP_UTF8` 并置严格标志后重跑 |
| 转换函数返回 0 且 `GetLastError` 为 `ERROR_INVALID_FLAGS` | 对非 UTF-8 代码页传了 `WC_ERR_INVALID_CHARS` | 换 `CP_UTF8`，或去掉该标志 |

## 进阶方向

- **宽字符作为协议面**：Windows 上大量攻击面（注册表、COM、任务计划、服务配置）都以 UTF-16 存储，宽字符编码能力直接决定这些入口能否投递。
- **编码与检测的对抗**：宽字符伪装能让内容看起来像"正常本地化文本"，但内存扫描看的是执行属性与调用栈，Elastic 2025 与 IBM 2025-03 的归因方法说明"看起来正常"不等于"行为正常"。
- **跨运行时差异**：.NET 的 `string`、Java 的 `String`、Python 的 `str` 内部表示各不相同，同一个字节流在不同运行时里可能被规范化成不同码位，这是跨层利用的机会点。
- **与 CET/XFG 的组合**：解码后的执行必须回答"这段内存怎么变成可执行、间接调用目标原型是否匹配"，见 `knowledge/pwn-cet-shadow-stack.md` 与 `knowledge/pwn-windows-cfg-bypass.md`。
- **ARM64 上的等价约束**：宽字符转换在 ARM64 Windows/Linux 上同样存在，但指令固定 4 字节、`svc` 立即数受限，解码器要重写，见 `knowledge/pwn-arm64-pac-mte.md`。

## 参考来源

- Microsoft Learn《MultiByteToWideChar》（Vista 起按 Unicode 4.1；`WC_ERR_INVALID_CHARS` 仅对 `CP_UTF8`/54936 有效；`cbMultiByte=0` 返回所需字节数）——https://learn.microsoft.com/en-us/windows/win32/api/stringapiset/nf-stringapiset-widechartomultibyte （访问于 2026-12-14）
- Unicode FAQ《UTF-8, UTF-16, UTF-32 & BOM》（BOM 字节值、代理区 D800–DBFF/DC00–DFFF、孤代理非法、UTF-16 为变长编码）——https://www.unicode.org/faq/utf_bom.html （访问于 2026-12-14）
- Microsoft Learn《Registry value types》（`REG_SZ` 为 NUL 结尾 Unicode/ANSI 串，`REG_MULTI_SZ` 双 NUL 结尾，长度须含结尾 NUL）——https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-value-types （访问于 2026-12-14）
- Microsoft Learn《BSTR》（4 字节长度前缀 + UTF-16 数据，长度单位是字节，可含内嵌 NUL）——https://learn.microsoft.com/en-us/previous-versions/windows/desktop/automat/bstr （访问于 2026-12-14）
- Microsoft Learn《SysAllocString function (oleauto.h)》（BSTR 分配与拷贝语义）——https://learn.microsoft.com/en-us/windows/win32/api/oleauto/nf-oleauto-sysallocstring （访问于 2026-12-14）
- Python 文档《codecs — Codec registry and base classes》（`BOM_UTF16_LE`/`BOM_UTF16_BE` 常量与 BOM 语义）——https://docs.python.org/3/library/codecs.html#codecs.BOM_UTF16_LE （访问于 2026-12-14）
- SSTIC 2025《Analyzing the Windows kernel shadow stack mitigation》（2025-06-05；Win11 24H2 上内核 shadow stack 默认未启用，启用后即使有内核读写也难以在线关闭）——https://www.sstic.org/2025/presentation/windows_kernel_shadow_stack_mitigation/ （访问于 2026-12-14）
- Connor McGarr《Investigating Kernel Mode Shadow Stacks on Windows》（2025-02-03，Hardware-enforced Stack Protection 的用户态开关与兼容性）——https://connormcgarr.github.io/km-shadow-stacks/ （访问于 2026-12-14）
