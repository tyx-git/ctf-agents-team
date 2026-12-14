---
title: "CTF Misc - Games, VMs & Constraint Solving Part 4"
categories:
  - misc
  - web
topics:
  - "XSLT"
  - "JavaScript tricks"
  - "OEIS"
  - "bytebeat"
signals:
  - "XSLT"
  - "xsltproc"
  - "OEIS"
  - "bytebeat"
  - "javascript trick"
load_when: "题目涉及 XSLT、奇技淫巧 JS、数列识别或 bytebeat。"
---
# CTF Misc - Games, VMs & Constraint Solving (Part 4)

> **适用版本**: Python 3.8+, Selenium, XSLT processors
> **最后更新**: 2026-05-19

Additional CTF-era challenges extracted from 2018+ writeups. For earlier parts, see [games-and-vms.md](games-and-vms.md), [games-and-vms-2.md](games-and-vms-2.md), and [games-and-vms-3.md](games-and-vms-3.md).

## Table of Contents
- [XSLT as Turing-Complete VM for Binary Search (35C3 2018)](#xslt-as-turing-complete-vm-for-binary-search-35c3-2018)
- [JavaScript MAX_SAFE_INTEGER Successor Equality (35C3 2018)](#javascript-max_safe_integer-successor-equality-35c3-2018)
- [Binary Search Oracle in Comparison-Only DSL (35C3 2018)](#binary-search-oracle-in-comparison-only-dsl-35c3-2018)
- [Blind SQLi via Script-Engine Timeout Error (35C3 2018)](#blind-sqli-via-script-engine-timeout-error-35c3-2018)
- [OEIS Sequence Lookup Automation for Recurrence Puzzles (X-MAS CTF 2018)](#oeis-sequence-lookup-automation-for-recurrence-puzzles-x-mas-ctf-2018)
- [QR Code Reassembly from Format-String Structural Constraints (Square CTF 2018)](#qr-code-reassembly-from-format-string-structural-constraints-square-ctf-2018)
- [Matrix Exponentiation for Fibonacci-Like Recurrence (Pwn2Win 2018)](#matrix-exponentiation-for-fibonacci-like-recurrence-pwn2win-2018)
- [Tribonacci Recurrence for Frog Jump Counting (FireShell 2019)](#tribonacci-recurrence-for-frog-jump-counting-fireshell-2019)
- [Selenium + Tesseract for Dynamic Font CAPTCHA (Square CTF 2018)](#selenium--tesseract-for-dynamic-font-captcha-square-ctf-2018)
- [Brainfuck Decodes Piet Image URL — Multi-Layer Polyglot (RITSEC 2018)](#brainfuck-decodes-piet-image-url--multi-layer-polyglot-ritsec-2018)
- [Bytebeat Synth Code Recognition for Hidden Audio (RITSEC 2018)](#bytebeat-synth-code-recognition-for-hidden-audio-ritsec-2018)

---

## XSLT as Turing-Complete VM for Binary Search (35C3 2018)

**Pattern:** Challenge only executes XSLT templates. `<xsl:choose>`, `<xsl:call-template>` with recursion, and `<xsl:variable>` form a full Turing-complete runtime with a stack. Encode a binary-search oracle: `<drinks>` elements hold the stack, `<plate>` elements are instructions, `<course>` blocks act as labels.

```xml
<xsl:template name="step">
  <xsl:param name="lo"/><xsl:param name="hi"/>
  <xsl:variable name="mid" select="($lo + $hi) div 2"/>
  <xsl:choose>
    <xsl:when test="$target = $mid">...found...</xsl:when>
    <xsl:when test="$target &lt; $mid">
      <xsl:call-template name="step">
        <xsl:with-param name="lo" select="$lo"/>
        <xsl:with-param name="hi" select="$mid"/>
      </xsl:call-template>
    </xsl:when>
    ...
  </xsl:choose>
</xsl:template>
```

**Key insight:** Any "pure template" language with named recursion and conditionals is a VM. Build a primitive (binary search, bit extraction, state accumulator) out of its native constructs before trying to escape the sandbox.

**References:** 35C3 CTF 2018 — Juggle, writeup 12803

---

## JavaScript MAX_SAFE_INTEGER Successor Equality (35C3 2018)

**Pattern:** Challenge asserts `x !== x + 1`. For `x = Number.MAX_SAFE_INTEGER + 1 === 9007199254740992`, IEEE 754 rounding makes `x + 1 === x` true, so the assertion passes and the check is bypassed.

```js
let x = 9007199254740992; // 2^53
console.log(x === x + 1); // true
```

**Key insight:** Any numeric invariant that compares `n` to `n + 1` fails at the float boundary. Test with `2^53`, `Infinity`, `NaN`, and `-0 === 0` combinations when a JS check looks like it's making assumptions about arithmetic.

**References:** 35C3 CTF 2018 — Number Error, writeup 12828

---

## Binary Search Oracle in Comparison-Only DSL (35C3 2018)

**Pattern:** Challenge DSL only exposes comparisons against a secret value. Convert it into a full oracle by subtracting decreasing powers of two (`2^30, 2^29, ..., 2^0`) from an initial guess, adding whenever the comparison reports "less than" and subtracting when "greater than".

```python
guess = 0
for shift in range(30, -1, -1):
    guess += 1 << shift
    if oracle(guess) > 0:     # guess too high
        guess -= 1 << shift
```

**Key insight:** Any boolean comparator gives you binary search in `O(log N)` queries. The same trick collapses any comparison-based leak — regex match, timing channel, HTTP status code — into the full value.

**References:** 35C3 CTF 2018 — Juggle, writeup 12803

---

## Blind SQLi via Script-Engine Timeout Error (35C3 2018)

**Pattern:** Server evaluates `eval` of a user-supplied snippet with a tight timeout. Wrap the payload in `if charAt(FLAG, pos) == '?' then pause(10000) end` — correct characters hang until the timeout triggers an error; wrong characters return instantly. Treat the timeout as a truthy bit.

```lua
-- blind timing oracle in Lua eval sandbox
for c in printable do
    send(("if charAt(FLAG, %d) == '%s' then pause(10000) end"):format(i, c))
    if response_time > 5 then flag = flag .. c; break end
end
```

**Key insight:** Script-eval services with timeouts are stateful oracles: any long-running expression leaks a boolean via the wall-clock difference between timeout and instant return.

**References:** 35C3 CTF 2018 — dev/null, writeups 12830, 12871

---

## OEIS Sequence Lookup Automation for Recurrence Puzzles (X-MAS CTF 2018)

**Pattern:** Server asks for the next term in a mathematical sequence. Automate the lookup: query https://oeis.org/search?q=1,1,2,5,14, parse the first result with pyquery, extract the `Next term`, send it back. Wrap around a MD5 captcha brute force for PoW-protected services.

```python
import requests
from pyquery import PyQuery as pq
r = requests.get('https://oeis.org/search', params={'q': ','.join(map(str, seq))})
doc = pq(r.text)
next_term = doc('pre').eq(1).text().split(',')[len(seq)]
```

**Key insight:** Any integer-sequence puzzle is solved in one HTTP request via OEIS. The hard part is the wrapper (captcha, PoW, socket framing) — automate that once and the math stops being the bottleneck.

**References:** X-MAS CTF 2018 — A Weird List of Sequences, writeup 12683

---

## QR Code Reassembly from Format-String Structural Constraints (Square CTF 2018)

**Pattern:** Challenge ships shredded 1-pixel columns of a QR code. Instead of brute-forcing `21!` permutations, anchor on QR invariants: the three finder patterns, the timing pattern between them, the fixed dark module, and the 15-bit format string at column 8 has only 32 valid values (EC level × mask pattern). Filter slices by structural constraints, then permute only the remaining few.

```python
wanted_formats = load_32_valid_qr_formats()
for col in slices:
    if col[:7] in wanted_formats_column_8:
        candidate_cols.append(col)
for perm in itertools.permutations(candidate_cols):
    if decode_qr(np.stack(perm)):
        return perm
```

**Key insight:** Format-specific constraints collapse permutation spaces. QR Version 1 has only 32 possible format strings; anchor on them to prune before brute-forcing.

**References:** Square CTF 2018 — C3: Shredded, writeup 12331

---

## Matrix Exponentiation for Fibonacci-Like Recurrence (Pwn2Win 2018)

**Pattern:** Challenge asks for the `N`-th term of a recurrence `a_{n+1} = f(a_n, a_{n-1})` with `N` up to `10^12`. Naive iteration is impossible. Write the update as a 2×2 matrix product `[a_{n+1}; a_n] = M * [a_n; a_{n-1}]` and compute `M^N` in `O(log N)` with binary exponentiation.

```python
MOD = 10**9 + 7
def matmult(a, b):
    return ((a[0]*b[0] + a[1]*b[2]) % MOD, (a[0]*b[1] + a[1]*b[3]) % MOD,
            (a[2]*b[0] + a[3]*b[2]) % MOD, (a[2]*b[1] + a[3]*b[3]) % MOD)
def matpow(M, n):
    R = (1,0,0,1)
    while n:
        if n & 1: R = matmult(R, M)
        M = matmult(M, M); n >>= 1
    return R
```

**Key insight:** Any linear recurrence over a ring is reducible to matrix exponentiation. Use it whenever the challenge exposes a giant `N` for a classical-looking sequence — Fibonacci, Tribonacci, Lucas, linear Pisano, RNG counters.

**References:** Pwn2Win CTF 2018 — Too Slow, writeup 12501

---

## Tribonacci Recurrence for Frog Jump Counting (FireShell 2019)

**Pattern:** A proof-of-work handshake asks how many ways a frog can reach step `N` if it can jump 1, 2, or 3 steps. That is `f(N) = f(N-1) + f(N-2) + f(N-3)` — the Tribonacci sequence. Precompute modulo the server's modulus; for large `N`, combine with matrix exponentiation above.

```python
def tribonacci(N, MOD=13371337):
    a, b, c = 0, 0, 1
    for _ in range(N):
        a, b, c = b, c, (a + b + c) % MOD
    return c
```

**Key insight:** "Number of ways to climb N stairs with step sizes {1..k}" is always a linear recurrence. Memoize up to the server's max `N`, cache across requests, and keep the tribonacci identity in mind when the challenge text mentions "frog".

**References:** FireShell CTF 2019 — Frogs, writeup 12961

---

## Selenium + Tesseract for Dynamic Font CAPTCHA (Square CTF 2018)

**Pattern:** A CAPTCHA generates math expressions with a random glyph font and rerenders every 5 seconds. Full-window screenshots via Selenium feed Tesseract OCR; clean up Tesseract's common confusions (`x`→`*`, `{`→`(`) before `eval()`.

```python
from selenium import webdriver
from PIL import Image
import pytesseract, io
d = webdriver.Chrome()
d.get(URL); d.execute_script("document.body.style.zoom='450%'")
img = Image.open(io.BytesIO(d.get_screenshot_as_png()))
expr = pytesseract.image_to_string(img).replace('x','*').replace('{','(').replace('}',')')
d.execute_script(f"document.getElementsByName('answer')[0].value={eval(expr)}")
d.find_element_by_tag_name('form').submit()
```

**Key insight:** Dynamic CAPTCHAs are often too short-lived for manual solves but trivial for a 1-second Selenium + Tesseract loop. When OCR alone fails, pair it with a cmap reference library (see ctf-osint/web-and-dns.md).

**References:** Square CTF 2018 — C8, writeups 12160, 12178

---

## Brainfuck Decodes Piet Image URL — Multi-Layer Polyglot (RITSEC 2018)

**Pattern:** Recognise the three most common esolangs stacked together: Brainfuck source outputs a YouTube URL, the video's thumbnail border is a Piet program whose execution prints the flag. Use `bf` → `yt-dlp` → strip border pixels → `npiet` pipeline.

```bash
bf puzzle.bf                          # prints youtube.com/watch?v=XXXX
yt-dlp -x --write-thumbnail "$URL"    # grabs JPG thumbnail
python crop_border.py thumb.jpg > piet.png
npiet piet.png                        # prints the flag
```

**Key insight:** Multi-layer esolangs are recognisable by eye: Brainfuck is `+-<>.,[]`, Piet is colored block grids, Whitespace is invisible. If a challenge description mentions multiple "weird" formats, pipeline the decoders in order.

**References:** RITSEC CTF 2018 — writeup 12224

---

## Bytebeat Synth Code Recognition for Hidden Audio (RITSEC 2018)

**Pattern:** A short C-like one-liner is bytebeat — a generative music format where `t` is a monotonic sample counter. Paste into an online interpreter (http://wry.me/bytebeat/) to hear it; the resulting tune is a recognizable song whose title is the flag.

```c
/* Bytebeat example: output byte = low 8 bits of this expression */
(t * ((t >> 12 | t >> 8) & 63 & t >> 4))
```

**Key insight:** Recognise bytebeat by (a) a `t` variable, (b) bitshifts mixed with modulo, (c) output of size 8-bit unsigned integer. `%`, `|`, `&`, `^`, `>>`, `<<` on `t` are the bytebeat signature. No decoding needed — just play it.

**References:** RITSEC CTF 2018 — writeups 12261, 12268

---

## 时效性与失效分层

- **分层口径**：L1 规范/算法层（IEEE 754 边界、XSLT 1.0 语义、矩阵快速幂这类由定义决定的东西）｜L2 实现/库层（libxslt 与 Saxon 的版本、Selenium 4.x 的 driver 获取方式、ffmpeg 的裸 PCM 支持）｜L3 工具/环境层（浏览器是否还带 XSLT、OCR 引擎、网络接口限速）｜L4 题型/出题层（纯模板/纯 DSL 题在今天还出不出了）；越靠数学越不过期，越靠浏览器实现越可能被一次版本更新整段删掉。
- **L1｜IEEE 754 的 `MAX_SAFE_INTEGER` 边界**：仍然成立。2^53 等于 9007199254740992，`x === x + 1` 在它上面仍为 true，35C3 2018 的 `Number Error` 断言绕过靠的就是这条；BigInt（ES2020 起）没有改变 Number 之间的比较语义，写成 `9007199254740992n` 反而会绕过失败。
- **L1｜XSLT 1.0 作为图灵完备 VM**：仍然成立（规范层）。`xsl:call-template` 的命名递归加上 `xsl:choose` 就能编码状态机，libxslt 1.1.39（2023-11）与 Saxon-HE 12（2023）里语义一致；正文用 `<drinks>` 当栈、`<course>` 当标签的做法不依赖实现。
- **L1｜盲注时间 oracle（eval + 超时）**：仍然成立。判定与语言无关，只要服务端对用户片段设了 wall-clock 超时，长表达式与即时返回的差值就是布尔位；Lua 5.4（2020）的 `os.clock` 精度足以区分 10 秒挂起与瞬时返回。
- **L1｜矩阵快速幂与 Tribonacci**：仍然成立。Fibonacci 类递推用 2×2 矩阵幂降到 O(log n)，Python 内建的 `pow(a, b, m)` 也是 O(log b)，正文的 Pwn2Win/FireShell 两题在今天照做即可，没有版本敏感点。
- **L3｜浏览器对 XSLT 的支持**：已失效。Chrome 从 142/143 起对 XSLT 打弃用警告，Chrome 158（2026-11-17）正式移除 `XSLTProcessor` 与 `<?xml-stylesheet?>` 处理，靠浏览器渲染触发转换的题在最新版上只会看到裸 XML；替代是本地 `xsltproc` 或 Firefox，先把转换搬到命令行再谈解题。
- **L2｜xsltproc 与 lxml 的 XSLT 1.0 限制**：仍然成立。libxslt 1.1.39 只实现 XSLT 1.0，`xsl:function`、`xsl:for-each-group`、`xsl:sequence` 这些 2.0/3.0 特性会直接报未定义指令；题面若真用了 2.0 语法，得换 Saxon-HE 12 或 Python 的 `saxonche` 包，别在 xsltproc 上反复改样式表。
- **L2｜Selenium 4.x 与 Tesseract 5.4 的截图-OCR 链**：窗口收窄。Selenium 4.6（2022-10）起由 Selenium Manager 自动下载匹配的 driver，正文那种手动 `executable_path` 的写法在 4.10 之后已废弃，Chrome 大版本一升就对不上；Tesseract 5.4（2024-04）的 LSTM 对扭曲字体仍够用，但要先二值化并加 `--psm 7`，纯噪点背景得先用 Pillow 抹掉背景再送进去。
- **L2｜用 ffmpeg 播 bytebeat**：仍然成立。ffmpeg 6.1（2023-11）与 7.1（2024-09）仍支持 `-f u8 -ar 8000 -i -` 从管道读裸 PCM；容器里通常没有 `/dev/snd`，离线解题更常见的是先落成 wav 再用波形图看周期性，而不是真的出声。
- **L3｜OEIS 查询自动化**：窗口收窄。OEIS 的 JSON 查询接口要求带 User-Agent 且限速在每秒一次左右，无 UA 的脚本会被直接拒；离线替代是本地数列库，或者对已知递推直接用矩阵幂与特征方程，别把解题关键路径压在网络查表上。
- **L4｜题型**：仍然成立但内核换了。35C3 2018 那批"纯 DSL / 纯模板"题在 2023 年后以"沙箱逃逸 + 约束求解"的形态延续，纯 OEIS 查表题基本绝迹；看到"只能提交模板""只能用比较运算"这类限制，先想 VM 化再想绕过。
- **验证**：`xsltproc --version` 与 `python -c "import lxml.etree as e; print(e.LIBXSLT_VERSION)"` 确认 XSLT 实现，`ffmpeg -version | head -1` 确认 PCM 路径，最后在目标浏览器里打开一个带 `<?xml-stylesheet?>` 的 XML，能渲染成表说明该浏览器仍支持 XSLT，看到裸 XML 就按已失效处理。

