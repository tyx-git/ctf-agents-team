---
title: "CTF Pwn - URL/JSON/XML 元字符安全编码"
categories: ["pwn"]
topics:
  - "元字符分层：URL 保留字符、form-urlencoded、JSON 转义、XML 实体"
  - "避开 % & = + < > \" ' 的编码表构造与可行域判定"
  - "转义顺序与二次解码：从客户端编码到 sink 的链路还原"
  - "栈上还原：解码器三段不变量与长度自描述"
  - "Web 入口到二进制的膨胀代价与检测面"
signals:
  - "输入经 URL 查询串、JSON body 或 XML 字段投递后才进入 memcpy/strcpy"
  - "过滤规则里出现 % & = + < > 的显式黑名单"
  - "提交 %41 回显为 A，或 %2541 回显为 %41"
  - "WAF 403 而本地 curl 200，差异出现在编码层"
  - "长度校验按字符数，拷贝却按解码后的字节数"
  - "载荷中出现 0x25/0x26/0x3d/0x2b/0x3c/0x3e/0x22/0x27 即被截断"
  - "服务端日志把 payload 打印成被转义或去掉控制字符的形式"
load_when: "当目标通过 Web 表单、JSON 或 XML 入口投递 shellcode，且过滤了 URL/JSON/XML 元字符、需要判断可行编码方案与解码链时加载本文"
---

# CTF Pwn - URL/JSON/XML 元字符安全编码

> **适用版本**：Linux 6.12/6.18 LTS 与 7.x；Windows 10 22H2、Windows 11 23H2–26H2；Python 3.13+ 的 urllib/json、Node.js 22+ 的 URL/JSON 实现；libxml2 2.13+；pwntools 4.15.1
> **最后更新**：2026-12-14
> **覆盖**：把二进制载荷塞进 URL/JSON/XML 通道时，元字符集合的推导、可行域判定、转义顺序与栈上还原
> **参考**：RFC 3986、RFC 8259、WHATWG URL Standard
> **边界**：本文只讨论「元字符可行域 + 转义顺序」，字节级约束求解见 `pwn-shellcode-z3-constraints.md`；解码后需要改页权限时见 `pwn-smc-self-decoder.md`；若允许全集可打印字符，优先看更宽的 `pwn-shellcode-printable-ascii.md`

**目录**

1. [识别与 Triage](#识别与-triage)
2. [核心知识点](#核心知识点)
3. [攻击链与解题流程](#攻击链与解题流程)
4. [常见变体与绕过](#常见变体与绕过)
5. [工具与脚本模板](#工具与脚本模板)
6. [易错点与验证](#易错点与验证)
7. [进阶方向](#进阶方向)
8. [参考来源](#参考来源)

## 识别与 Triage

先判断「谁在解码、解几次、在哪一层拒收」，再决定编码表。下表按观测到的现象直接给出下一步动作。

| 看到什么 | 意味着什么 | 下一步 |
| --- | --- | --- |
| 输入在 `&` 或 `=` 处被截成两段 | 上游按 `application/x-www-form-urlencoded` 解析查询串 | 改用 path 段或 JSON 载体，或把分隔符字节排除出载荷 |
| 提交 `%41` 回显 `A` | 服务端至少做了一次 percent-decode | 提交 `%2541`：变 `A` 说明两层，仍 `%41` 说明只有一层 |
| `+` 变成空格 | 该入口把 `+` 当空格（form 语义） | 把 `+` 加入黑名单；若在 path 中测试则无此现象 |
| JSON body 里 `"` 被写成 `\"` | 载荷位于 JSON 字符串值内 | 只需避开 `"` 与 `\`，`<` `&` 在纯 JSON 层是合法的 |
| XML 字段里 `<` 报 parse error | 输入落在元素内容而非属性 | `<` 与 `&` 必须排除，或用实体让解析器代劳 |
| 长度按字符数校验 | 多字节 UTF-8 会让字节数大于字符数 | 用 4 字节字符构造边界，确认拷贝长度来源 |
| WAF 403 但本地 curl 200 | 差异在 header、编码或规范化层 | 用 `--trace-ascii` 抓原始字节，逐字节比对两次请求 |
| 日志里出现 `%25` | 链路存在两层编码，日志记录的是第一层结果 | 按「两次解码」重算编码表 |
| 返回 400 且提示非法 UTF-8 | 网关要求请求体是合法 UTF-8 | 载荷必须整体为合法 UTF-8，或改用 base64 预层 |
| 返回 413/414 | 膨胀率过高触发长度上限 | 降层数或改数字数组/压缩载体 |
| `\u0000` 之后内容丢失 | JSON 层的 null 被当 C 字符串终止 | 确认落库字段真实长度，避免解码出 0x00 在关键偏移 |

## 核心知识点

### 元字符集合是三层约束的并集，不是一张固定表

- URL 层（RFC 3986）：`gen-delims` = `: / ? # [ ] @`，`sub-delims` = `! $ & ' ( ) * + , ; =`；查询串里 `&` `=` 是分隔符，`%` 是转义引导符，`+` 在 form 语义下表示空格。
- JSON 层（RFC 8259 §7）：只有 `"`、`\` 和 U+0000–U+001F 必须转义，其余字符可以直接出现。
- XML 层：元素内容必须转义 `<` 与 `&`；属性值另外必须转义引号；CDATA 内只有 `]]>` 需要处理。
- 三者取并集得到清单里的九个字符：`% & = + < > " '`（`"` 与 `'` 分开计）。真正决定成败的是「并集 + 你的解码器 stub 自身也要落在允许集内」。

### 可行域判定：先算能不能编，再算怎么编

- 解码器本身是字节序列，它也必须满足黑名单；因此可行域是「数据字节可行域 ∩ stub 字节可行域」。
- 经验判据一：允许集里是否存在两字节 `a`、`b` 使 `a & b == 0`（清零原语）；没有则无法在 stub 里构造 0。
- 经验判据二：是否存在可承载立即数的指令字节。x86-64 上 `push imm8`（`6a`）、`pop rdx`（`5a`）、`xor r/m8, imm8`（`80 /6`）、`imul r32, r/m32, imm8`（`6b`）都是常见落脚点。
- 经验判据三：允许集里至少有 16 个「能被当作单字节指令且不崩溃」的字节，否则 stub 长度会爆炸。
- 判据不成立时不要硬编：换入口（header、文件名、multipart 字段名）、换层（base64 预层）、换载体（path 段而非 query）。

### 转义顺序：谁先解码，决定你写什么

- 典型链路是「客户端编码 → 网关规范化 → 框架 decode → 应用第二次 decode → sink」，每多一层，`%` 就要多写一级：`%` → `%25` → `%2525`。
- JSON 内写 `\u0025` 得到 `%`；XML 内写 `&#37;` 得到 `%`；这两条是「让解析器替你解码」的合法路径，而不是绕过。
- `+` 的语义随位置变化：在 query 里是空格，在 path 里是字面加号。同一个字节串在两个位置的解释不同，是 CTF 里最常见的「本地通、线上不通」根因。
- 顺序错误的典型表现：先做字符串替换再 percent-encode，会把刚编码出的 `%` 再编码一次，得到 `%25` 前缀的双重膨胀。

### 长度账本：把膨胀率算进栈预算

- 栈溢出的可用字节是硬上限，编码膨胀必须在下笔前算清：percent 3×、`\uXXXX` 6×、`&#xNN;` 6×、数字数组约 4×。
- 以 256 字节栈空间为例，percent 编码后只有约 85 字节原始数据可用，扣掉 stub 与长度头后剩不到 60 字节——这通常不足以放下一段完整 payload。
- 因此本类题的艺术在于「解码器只做最少的事」：一次异或 + 一次写回，循环边界用寄存器而非内存，长度头用 2 字节而非 4 字节。
- 反过来，若堆或 mmap 出来的缓冲区远大于栈，膨胀率就不是约束，此时应优先选「审计友好、易排错」的单层编码。
- 长度账本要写在纸上而不是凭感觉：原始字节数 × 膨胀系数 + stub 字节数 + 对齐填充 ≤ 可用空间，任一项估算错误都会表现为「覆盖到了返回地址但内容被截断」。

### 栈上还原：解码器的三条不变量

- 不变量一（定位）：必须能算出载荷起点。`call/pop` 或 `lea reg, [rip+disp]` 二选一，后者在 PIE 与 ASLR 下更稳。
- 不变量二（长度）：要么头部自描述（推荐 2 字节小端长度），要么由寄存器保存外部长度；绝不能靠扫描终止符——0x00 往往正是被禁的字节。
- 不变量三（写回）：目标区间必须可写、且与 stub 不重叠；若目标页是 RX，必须先 `mprotect`/`VirtualProtect` 再写，写完刷新指令缓存（详见 `pwn-smc-self-decoder.md`）。
- 三条不变量任一缺失，表现都是「本地跑通、目标段错误」，且崩溃地址通常落在数据段而非代码段，这是区分「解码错误」与「权限错误」的关键线索。

### 时效性：当前版本窗口与失效分层

- **可用**：RFC 3986（2005-01 发布，至 2026 年仍是 URI 语法标准，未被废止）与 WHATWG URL Standard（Living Standard）在 `%` 归一化和非法百分号序列上的分歧长期存在；这条差异是「WAF 与应用看到不同字节」的稳定来源。
- **可用**：JSON 的 RFC 8259（2017-12）仍现行，§8.1 强制网络传输使用 UTF-8；Python `json.dumps` 默认 `ensure_ascii=True` 会输出 `\uXXXX`，Node 的 `JSON.parse` 对孤立代理项行为不统一——2024–2026 年这仍是绕过字符串过滤的入口。
- **条件可用**：XML 实体展开。W3C XML 1.0 第五版（2008-11）仍是现行推荐；但 libxml2 自 2.9 起默认不加载外部实体（需显式开启实体替换），.NET 自 Core 起 `DtdProcessing` 默认 `Prohibit`。因此 `&#xNN;` 数字字符引用在多数默认配置下仍会被还原，而外部实体基本不可用。
- **条件可用**：NFKC 归一化。只对做了 Unicode 规范化的入口有效（全角 `％` → `%`），对直接字节比较的过滤器无效。
- **已封堵**：`%00` 截断。现代框架普遍长度感知，不再把 `%00` 当字符串终止；依赖它的「截断型」写法在 2026 年的主流栈上基本失效。
- **已失效**：`%uXXXX` 作为通用解码。它属于旧 IIS/ASP.NET 的特定配置行为，不是 URL 标准的组成部分，不能当作跨栈原语。
- **被谁取代**：「先规范化、再单次解码」的统一处理链取代了「层层解码」的旧假设，所以多层编码从「绕 WAF 技巧」退化为「构造合法输入的手段」；判断层数成了第一步而不是最后一步。

### 膨胀率与检测面

- percent 编码最坏 3×，`\uXXXX` 6×，`&#xNN;` 6×，数字数组每字节约 4×；膨胀直接换算成 413/414、栈空间不足与日志截断三类失败。
- 检测侧看三件事：单参数中 `%` 的密度、参数长度与 Content-Length 的偏离、以及「解码后才是非法字节」的比例。高密度 `%` 是最廉价的规则。
- 降低检测面的做法不是继续编码，而是换载体：把载荷放进不参与 WAF 内容检查的字段（header、文件名、multipart 字段名），让元字符问题整体消失。

## 攻击链与解题流程

### Step 1 —— 确认解析链与截断点。

**目的**：用四种等价写法定位「哪一层先动手」，得到解码层数与分隔符语义。

**命令**：

```bash
for p in 'A%26B' 'A%2526B' 'A+B' 'A%2BB'; do
  curl -s -o /dev/null -w "$p -> %{http_code}\n" --get --data-urlencode "q=$p" http://TARGET/
done
```

**失败分支**：四种写法返回完全一致，说明入口不是 query；转去测 JSON body 与 path 段。若只有含 `%26` 的请求 403，说明 WAF 在解码后匹配，需要把编码层上移一级。

### Step 2 —— 用单字符探测确定黑名单还是白名单。

**目的**：把「过滤器」从猜测变成可枚举的集合，避免盲试。

**命令**：

```python
import string, requests
for c in string.printable[:94]:
    r = requests.get("http://TARGET/api", params={"q": "AAA" + c + "AAA"}, timeout=3)
    if r.status_code != 200:
        print(repr(c), r.status_code)
```

**失败分支**：全部 200，说明过滤发生在 sink 前或只在解码后；改用会触发解析错误的字符（`'`、`<`）观察差异化响应。若全部 403，先确认探测本身没触发频率限制。

### Step 3 —— 构造候选载荷并断言元字符安全。

**目的**：在写进请求之前就证明产物不含九个字符，避免把调试成本带到线上。

**命令**：

```python
FORBIDDEN = set(b"%&=+<>\"'")
blob = bytes([0x90, 0x31, 0xc0, 0x25, 0x41])   # 任意候选
bad = [i for i, b in enumerate(blob) if b in FORBIDDEN]
print("violations:", bad)                        # 期望为空
```

**失败分支**：断言不通过且换编码后仍不通过，说明该允许集下不存在单层解；退到两层——第一层只用 `[A-Za-z0-9]`，第二层在目标上由 `base64`/`hex` 还原。

### Step 4 —— 在目标架构上复核 stub 语义。

**目的**：确认「字节安全」没有换来「指令错位」，这是本类题最常见的隐性失败。

**命令**：

```python
from pwn import asm, disasm, context
context.update(arch="amd64", os="linux")
stub = asm("lea rsi, [rip]; mov ecx, 8; xor byte ptr [rsi], 0x41; inc rsi; loop $-8")
print(disasm(stub))
```

**失败分支**：反汇编出现偏移错位（`loop` 目标落在指令中间），说明数据段被当指令解码；在数据前插 `jmp short` 跳过，或把循环计数改到寄存器以免依赖 `loop` 的相对偏移。

### Step 5 —— 端到端回放并核对服务端看到的原始字节。

**目的**：排除客户端、代理、网关之间的二次转义，确认「我发的」等于「它收的」。

**命令**：

```bash
curl -s --trace-ascii trace.txt --data-binary @payload.json http://TARGET/api
grep -n '=> Send data' -A3 trace.txt | head -20
```

**失败分支**：`trace.txt` 与服务端日志字节不一致，说明中间有代理改写；用 `nc TARGET 80` 手写请求直连对比，或把载荷包进 base64 后重放，用「包裹后是否仍失败」区分编码问题与内容检测。

## 常见变体与绕过

1. **纯 unreserved 字符集**：只用 `[A-Za-z0-9._~-]`，膨胀 0、无任何元字符；代价是所有二进制字节必须靠第二层解码器还原，stub 体积上升。
2. **path 段投递**：path 中 `+` 不再是空格，可保留 `+`，但 `%` `&` `=` 仍受约束；适合 query 被严格过滤而 path 被放行的路由。
3. **JSON 字符串内**：只需避开 `"` 与 `\`，`<` `&` `=` 可以出现；若下游还有 HTML 渲染，则退回九字符集。
4. **JSON 数字数组**：把字节写成 `[144,49,192,...]`，完全绕开字符串转义，代价是每字节约 4× 膨胀，且要求应用真的把数组拼回字节。
5. **XML 数字字符引用**：写 `&#x90;` 让解析器还原，天然满足「只用 ASCII 数字与符号」；失效条件是解析器禁用实体替换。
6. **XML CDATA**：`<![CDATA[` 段内只有 `]]>` 需避开，可近似透明传输；失效条件是应用 strip 掉 CDATA 或再次转义。
7. **multipart/form-data**：约束从 URL 变成 boundary 与 header 语义，`%` 不再特殊；失效条件是服务端对字段做二次 urldecode。
8. **base64 预层 + percent**：先 base64 再 percent-encode，膨胀 4/3×3；失效条件是应用不解 base64，或解码后仍按字符串处理。
9. **Unicode 全角/兼容字符**：利用 NFKC 把全角 `％`、`＆` 归一化为 ASCII；只在做过归一化的入口可用，未归一化时是纯噪声。
10. **Header 载体**：`Cookie`、`X-*` 头只受 HTTP 字段值约束（禁 CR/LF），`%` 无特殊含义；失效条件是网关只透传白名单 header。
11. **查询串参数名投递**：把载荷放进参数名而非参数值（`?<payload>=1`），部分框架只对值做过滤；失效条件是网关对整行做规范化。
12. **重复键 / 参数污染**：`?q=safe&q=payload` 让前端校验第一个、后端取最后一个；失效条件是框架取首值或合并为数组。
13. **编码与实际字节混用**：一半原始字节一半 `%NN`，让基于整串匹配的规则失效；失效条件是对解码后字节做统一扫描。

## 工具与脚本模板

| 工具/命令 | 用途 |
| --- | --- |
| `curl --trace-ascii` | 抓请求原始字节，定位客户端与网关的差异 |
| `curl --data-urlencode` | 强制按 URL 语义编码，避免手写 `%` 出错 |
| `python -m urllib.parse` | `quote` / `unquote` / `unquote_to_bytes` 三层对照 |
| `jq .` | 快速判定 JSON 是否合法，定位转义错误位置 |
| `xmllint --noout` | 判定 XML 良构性，区分「我写错」与「它不吃」 |
| `pwntools asm/disasm` | stub 汇编与反汇编复核 |
| `xxd` / `hexdump -C` | 逐字节比对编解码前后 |
| `mitmproxy` | 看代理链上真实字节，排除中间件改写 |
| `wafw00f` | 识别 WAF 厂商，决定是否走规范化差异路线 |
| `qemu-x86_64 -strace` | 在无目标环境时验证 stub 是否只做预期系统调用 |
| `unicorn` | 指令级模拟，统计 stub 的实际写入区间 |
| `radamsa` | 生成编码变体，用于批量回归 |

可直接运行的检查脚本（只做可行域与产物校验，不生成武器化载荷）：

```python
#!/usr/bin/env python3
# meta_safe_check.py —— 元字符可行域与产物校验
import sys

FORBIDDEN = set(b"%&=+<>\"'")          # 清单里的九个元字符
INS_CAPABLE = set(range(0x20, 0x7f))   # 粗判：可打印字节更可能构成合法 stub

def check_blob(blob: bytes) -> list:
    """返回违规字节的下标列表；空列表表示通过。"""
    return [i for i, b in enumerate(blob) if b in FORBIDDEN]

def feasibility(alphabet: set) -> dict:
    """判定允许集是否具备三条最小原语。"""
    zero_pair = [(a, b) for a in alphabet for b in alphabet if a & b == 0]
    return {
        "size": len(alphabet),
        "zero_and_pair": zero_pair[:3],
        "has_zero_and": bool(zero_pair),
        "ins_capable": len(alphabet & INS_CAPABLE),
        "verdict": "ok" if zero_pair and len(alphabet & INS_CAPABLE) >= 16 else "degrade",
    }

def percent_roundtrip(data: bytes) -> bytes:
    """模拟一层 percent 解码后再一层解码，观察是否还原。"""
    from urllib.parse import unquote_to_bytes
    one = unquote_to_bytes(data)
    return unquote_to_bytes(one)

if __name__ == "__main__":
    sample = bytes([0x90, 0x31, 0xc0, 0x25, 0x41, 0x3d, 0x26])
    print("violations:", check_blob(sample))
    allowed = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
    print("feasibility:", feasibility(allowed))
    print("double-decode:", percent_roundtrip(b"%2541%2526"))
    print("size arg:", sys.argv[1] if len(sys.argv) > 1 else "n/a")
```

批量回归时用它对比「同一载荷在不同编码层下的产物」，把差异定位到具体字节：

```python
# layer_diff.py —— 同一载荷在三种编码下的字节对照
from urllib.parse import quote_from_bytes
blob = bytes(range(0x41, 0x4b))
views = {
    "raw": blob,
    "percent": quote_from_bytes(blob).encode(),
    "json": ('"' + "".join(chr(b) for b in blob) + '"').encode(),
}
for name, v in views.items():
    bad = [hex(b) for b in v if b in b"%&=+<>\"'"]
    print(f"{name:8s} len={len(v):3d} bad={bad}")
```

## 易错点与验证

| 错误现象 | 根因 | 验证方法 |
| --- | --- | --- |
| 本地 `%2541` 还原成 `A`，线上仍是 `%41` | 线上只有一层解码 | 同一请求发两次，比较响应长度与回显字节 |
| 解码后首字节是 0x00 且后续内容丢失 | JSON 的 `\u0000` 被当 C 字符串终止 | `xxd` 看落库字段真实长度，而非日志字符串 |
| `+` 在 path 可用、query 失效 | form 语义把 `+` 解成空格 | 同一 payload 分别走 path 与 query 各一次 |
| 长度校验通过但拷贝越界 | 校验按字符数、拷贝按字节数 | 用 4 字节 UTF-8 字符构造边界样本 |
| WAF 放行但应用 500 | 应用层二次解码产生非法 UTF-8 | 抓应用日志里的 raw body，逐字节比对 |
| `&#65;` 没有被还原成 `A` | 解析器禁用实体或未开实体替换 | 单独发一个只含实体的最小样本观察回显 |
| 反汇编错位、执行到数据段 | 数据未跳过就被线性解码 | 在数据前插 `jmp short` 后重新反汇编 |
| 载荷在日志里"消失" | 控制字符被日志清洗 | 用 base64 包裹后对比包裹前后的日志长度 |
| 同一载荷在 path 通过、在 body 被拒 | 两条链路的解码器实现不同 | 两条链路各发一次，抓原始请求与响应头 |
| 全长校验通过但服务端只收到前半段 | 上游在 `&` 或 `#` 处截断 | 在载荷中插入单个 `#` 观察截断位置 |

## 进阶方向

- 把九字符黑名单直接交给约束求解器，求等价指令序列：见 `pwn-shellcode-z3-constraints.md`。
- 解码完成后的页权限问题（W^X、两段式 mprotect）独立成题：见 `pwn-smc-self-decoder.md`。
- 研究 RFC 3986 与 WHATWG URL 在 `%` 归一化上的分歧，构造「WAF 看到 A、应用看到 B」的输入，这是本主题最稳的差异面。
- 调研主流框架的默认解码次数（Django/Flask 的 WSGI 解析、Express 的 qs、Spring 的 `UriComponentsBuilder`），把「解码层数」变成可查表的事实。
- 检测侧研究：以 `%` 密度、参数长度偏离、解码后非法字节比例三项特征做低成本规则。
- 与 `pwn-nested-decoder.md` 衔接：把「编码层数」当成嵌套解码器的一层，统一用层间长度自描述描述整条链。

## 参考来源

- RFC 3986 — Uniform Resource Identifier (URI): Generic Syntax，IETF，2005-01（访问于 2026-12-14）：https://www.rfc-editor.org/rfc/rfc3986.html
- RFC 8259 — The JavaScript Object Notation (JSON) Data Interchange Format，IETF，2017-12（访问于 2026-12-14）：https://www.rfc-editor.org/rfc/rfc8259.html
- WHATWG URL Standard（Living Standard，2026 年仍持续更新）（访问于 2026-12-14）：https://url.spec.whatwg.org/
- W3C XML 1.0 Fifth Edition，2008-11-26（访问于 2026-12-14）：https://www.w3.org/TR/xml/
- OWASP Cross Site Scripting Prevention Cheat Sheet（上下文相关的转义顺序参考）（访问于 2026-12-14）：https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- CWE-78: Improper Neutralization of Special Elements used in an OS Command（访问于 2026-12-14）：https://cwe.mitre.org/data/definitions/78.html
- pwntools 4.15.1 文档 — pwnlib.encoders（访问于 2026-12-14）：https://docs.pwntools.com/en/stable/encoders.html
